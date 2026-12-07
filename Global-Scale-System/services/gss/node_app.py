"""Nó participante. Cada processo serve uma réplica de um fragmento regional (PostgreSQL próprio).

Replicação (par primário/secundário por região):
  * cada mudança de estado do WAL/contas é gravada no `outbox` na MESMA transacção local;
  * logo após o commit o nó envia o outbox ao par (replicação síncrona "best effort");
  * se o par estiver em baixo, o outbox acumula e é entregue pelo ciclo de fundo;
  * ao voltar, o nó executa anti-entropia (diff bidireccional de contas e WAL) e fica `in_sync`.
Aplicar uma operação é idempotente e monótono (PREPARED < COMMITTED|ABORTED), logo a
reaplicação e a ordem de chegada não duplicam nem perdem saldo.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from datetime import datetime, timezone

import httpx
import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from gss.db import connect, init_node
from gss.dfsutil import describe, write_node_audit
from gss.security import decode_token, hmac_payload, issue_token, sha256_payload, verify_digest, verify_hmac
from gss.seed import peer_of
from gss.settings import Settings

log = logging.getLogger("gss.node")
bearer = HTTPBearer(auto_error=False)
ACCOUNT_COLS = "id, holder, region, city, currency, kind, balance_cents, held_cents, opening_cents"
REGION_DIGIT = {"EU": "1", "AM": "2", "AF": "3", "AS": "4"}


class Envelope(BaseModel):
    payload: dict
    sha256: str = Field(min_length=64, max_length=64)
    hmac: str | None = None


class NodeState:
    def __init__(self, settings: Settings):
        self.s = settings
        self.peer_id = peer_of(settings.node_id)
        self.fault = {"mode": "none", "delay_ms": 0}
        self.started = time.time()
        self.push_lock = threading.RLock()
        self.sync_lock = threading.Lock()
        self.peer_down_until = 0.0
        self.sync_state = "syncing"
        self.last_sync_at: str | None = None
        self.last_sync_applied = 0
        self.total_applied = 0
        self.conflicts: list[str] = []
        self.peer_reachable = False

    def service_token(self) -> str:
        return issue_token(self.s.node_id, "service", self.s.node_id, self.s.jwt_secret, ttl_hours=0.25)

    def peer_call(self, method: str, path: str, payload: dict | None = None, timeout: float = 2.5) -> dict:
        url = self.s.url_of(self.peer_id) + path
        body = None
        if payload is not None:
            body = {"payload": payload, "sha256": sha256_payload(payload), "hmac": hmac_payload(payload, self.s.jwt_secret)}
        with httpx.Client(verify=self.s.ca_file, timeout=timeout) as client:
            r = client.request(method, url, json=body, headers={"Authorization": "Bearer " + self.service_token()})
        if r.status_code >= 400:
            raise RuntimeError(f"par respondeu {r.status_code}: {r.text[:200]}")
        data = r.json()
        if "payload" in data and not verify_digest(data["payload"], data.get("sha256", "")):
            raise RuntimeError("resposta do par falhou SHA-256")
        return data.get("payload", data)


def emit(cur, op: dict) -> None:
    cur.execute("INSERT INTO outbox (data) VALUES (%s)", (json.dumps(op, sort_keys=True),))


def apply_op(cur, region: str, op: dict) -> str:
    """Aplica uma operação replicada. Idempotente. Devolve applied|noop."""
    if op["kind"] == "account":
        a = op["account"]
        cur.execute(
            """
            INSERT INTO accounts (id, holder, region, city, currency, kind, balance_cents, held_cents, opening_cents)
            VALUES (%s,%s,%s,%s,%s,%s,%s,0,%s) ON CONFLICT (id) DO NOTHING
            """,
            (a["id"], a["holder"], a["region"], a["city"], a["currency"], a["kind"],
             int(a["opening_cents"]), int(a["opening_cents"])),
        )
        return "applied" if cur.rowcount else "noop"
    w = op["wal"]
    txid, acc, kind, amt, state = w["txid"], w["account_id"], w["op"], int(w["amount_cents"]), w["state"]
    cur.execute("SELECT id FROM accounts WHERE id = %s FOR UPDATE", (acc,))
    if cur.fetchone() is None:
        raise LookupError(f"conta {acc} ainda não existe nesta réplica")
    cur.execute("SELECT state FROM wal WHERE txid=%s AND account_id=%s FOR UPDATE", (txid, acc))
    cur_row = cur.fetchone()
    if cur_row is None:
        if state == "PREPARED" and kind == "debit":
            cur.execute("UPDATE accounts SET held_cents = held_cents + %s WHERE id=%s", (amt, acc))
        elif state == "COMMITTED":
            sign = "-" if kind == "debit" else "+"
            cur.execute(f"UPDATE accounts SET balance_cents = balance_cents {sign} %s WHERE id=%s", (amt, acc))
        cur.execute(
            "INSERT INTO wal (txid, account_id, op, amount_cents, state, payload_hash) VALUES (%s,%s,%s,%s,%s,%s)",
            (txid, acc, kind, amt, state, w["payload_hash"]),
        )
        return "applied"
    if cur_row["state"] == "PREPARED" and state == "COMMITTED":
        if kind == "debit":
            cur.execute("UPDATE accounts SET balance_cents = balance_cents - %s, held_cents = held_cents - %s WHERE id=%s", (amt, amt, acc))
        else:
            cur.execute("UPDATE accounts SET balance_cents = balance_cents + %s WHERE id=%s", (amt, acc))
    elif cur_row["state"] == "PREPARED" and state == "ABORTED":
        if kind == "debit":
            cur.execute("UPDATE accounts SET held_cents = held_cents - %s WHERE id=%s", (amt, acc))
    else:
        return "noop"
    cur.execute("UPDATE wal SET state=%s, updated_at=now() WHERE txid=%s AND account_id=%s", (state, txid, acc))
    return "applied"


def apply_ops(settings: Settings, ops: list[dict]) -> dict:
    applied, conflicts = 0, []
    with connect(settings.database_url) as conn:
        for op in ops:
            try:
                with conn.transaction():
                    with conn.cursor() as cur:
                        if apply_op(cur, settings.region, op) == "applied":
                            applied += 1
            except (psycopg.errors.CheckViolation, LookupError, psycopg.errors.ForeignKeyViolation) as exc:
                conflicts.append(f"{op.get('wal', op.get('account', {}))}: {exc}")
        conn.commit()
    return {"applied": applied, "conflicts": conflicts}


def outbox_pending(settings: Settings) -> int:
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM outbox WHERE delivered_at IS NULL")
            n = int(cur.fetchone()["n"])
        conn.commit()
    return n


def flush_outbox(st: NodeState, batch: int = 100) -> int:
    """Entrega ao par as operações pendentes, por ordem. Devolve quantas foram confirmadas."""
    if st.fault["mode"] == "unavailable":
        return 0
    delivered = 0
    with st.push_lock:
        while True:
            if time.time() < st.peer_down_until:
                return delivered
            with connect(st.s.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT id, data FROM outbox WHERE delivered_at IS NULL ORDER BY id LIMIT %s", (batch,))
                    rows = cur.fetchall()
                conn.commit()
            if not rows:
                st.peer_reachable = True
                return delivered
            ops = [json.loads(r["data"]) for r in rows]
            try:
                result = st.peer_call("POST", "/repl/apply", {"from": st.s.node_id, "ops": ops})
            except Exception as exc:
                st.peer_down_until = time.time() + 2.5
                st.peer_reachable = False
                log.info("par %s inacessível (%s); %d ops ficam no outbox", st.peer_id, str(exc)[:80], len(rows))
                return delivered
            if result.get("conflicts"):
                st.conflicts.extend(result["conflicts"][-5:])
            with connect(st.s.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("UPDATE outbox SET delivered_at = now() WHERE id = ANY(%s)", ([r["id"] for r in rows],))
                conn.commit()
            delivered += len(rows)
            st.peer_reachable = True
            if len(rows) < batch:
                return delivered


def snapshot(settings: Settings) -> dict:
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT {ACCOUNT_COLS} FROM accounts ORDER BY id")
            accounts = cur.fetchall()
            cur.execute("SELECT txid, account_id, op, amount_cents, state, payload_hash FROM wal ORDER BY txid, account_id")
            wal = cur.fetchall()
        conn.commit()
    return {"accounts": accounts, "wal": wal}


def anti_entropy(st: NodeState) -> dict:
    """Diff bidireccional com o par: puxa o que falta aqui e empurra o que falta lá."""
    remote = st.peer_call("GET", "/repl/snapshot", timeout=6.0)
    local = snapshot(st.s)
    rem_acc = {a["id"]: a for a in remote["accounts"]}
    loc_acc = {a["id"]: a for a in local["accounts"]}
    rem_wal = {(w["txid"], w["account_id"]): w for w in remote["wal"]}
    loc_wal = {(w["txid"], w["account_id"]): w for w in local["wal"]}
    pull, push = [], []
    for aid, a in rem_acc.items():
        if aid not in loc_acc:
            pull.append({"kind": "account", "account": a})
    for aid, a in loc_acc.items():
        if aid not in rem_acc:
            push.append({"kind": "account", "account": a})
    rank = {"PREPARED": 0, "COMMITTED": 1, "ABORTED": 1}
    for key, w in rem_wal.items():
        mine = loc_wal.get(key)
        if mine is None or rank[mine["state"]] < rank[w["state"]]:
            pull.append({"kind": "wal", "wal": w})
    for key, w in loc_wal.items():
        theirs = rem_wal.get(key)
        if theirs is None or rank[theirs["state"]] < rank[w["state"]]:
            push.append({"kind": "wal", "wal": w})
    applied = 0
    if pull:
        res = apply_ops(st.s, pull)
        applied += res["applied"]
        st.conflicts.extend(res["conflicts"][-5:])
    if push:
        st.peer_call("POST", "/repl/apply", {"from": st.s.node_id, "ops": push}, timeout=8.0)
    return {"pulled": len(pull), "applied_here": applied, "pushed": len(push)}


def run_sync(st: NodeState) -> dict:
    if not st.sync_lock.acquire(blocking=False):
        return {"skipped": "sincronização já em curso"}
    try:
        st.sync_state = "syncing"
        flushed = flush_outbox(st)
        try:
            ae = anti_entropy(st)
        except Exception as exc:
            st.sync_state = "lagging"
            st.peer_reachable = False
            return {"ok": False, "error": str(exc)[:200], "flushed": flushed}
        flushed += flush_outbox(st)
        pending = outbox_pending(st.s)
        st.sync_state = "in_sync" if pending == 0 else "lagging"
        st.last_sync_at = datetime.now(timezone.utc).isoformat()
        st.last_sync_applied = ae["applied_here"] + ae["pushed"] + flushed
        st.total_applied += st.last_sync_applied
        st.peer_reachable = True
        return {"ok": True, "flushed": flushed, **ae, "pending": pending}
    finally:
        st.sync_lock.release()


def background_loop(st: NodeState) -> None:
    last_ae = 0.0
    time.sleep(1.0)
    while True:
        try:
            if st.fault["mode"] != "unavailable":
                due = time.time() - last_ae > 12 or st.sync_state != "in_sync"
                pending = outbox_pending(st.s)
                if pending:
                    flush_outbox(st)
                if due and time.time() >= st.peer_down_until:
                    run_sync(st)
                    last_ae = time.time()
                elif due:
                    st.sync_state = "lagging" if st.sync_state != "syncing" else st.sync_state
        except Exception:
            log.exception("ciclo de replicação")
        time.sleep(1.5)


def create_node_app(settings: Settings) -> FastAPI:
    init_node(settings.database_url, settings.region)
    st = NodeState(settings)
    app = FastAPI(title=f"GSS {settings.node_id}", version="2.0.0", docs_url="/docs", redoc_url=None)
    threading.Thread(target=background_loop, args=(st,), name="replication", daemon=True).start()

    @app.middleware("http")
    async def fault_injection(request: Request, call_next):
        mode = st.fault["mode"]
        if request.url.path.startswith("/admin/fault"):
            return await call_next(request)
        if mode == "unavailable":
            return JSONResponse(status_code=503, content={"detail": f"{settings.node_id}: falha simulada (indisponível)"})
        if mode == "slow":
            await asyncio.sleep(st.fault["delay_ms"] / 1000.0)
        return await call_next(request)

    def principal(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
        if creds is None or not creds.credentials:
            raise HTTPException(status_code=401, detail="token em falta")
        try:
            return decode_token(creds.credentials, settings.jwt_secret)
        except Exception as exc:
            raise HTTPException(status_code=401, detail="token rejeitado pelo nó") from exc

    def require_writer(user: dict = Depends(principal)) -> dict:
        if user.get("role") not in ("admin", "operator", "service"):
            raise HTTPException(status_code=403, detail="perfil sem permissão de movimento")
        return user

    def require_service(user: dict = Depends(principal)) -> dict:
        if user.get("role") not in ("service", "admin"):
            raise HTTPException(status_code=403, detail="endpoint reservado a nós/administrador")
        return user

    def signed(body: Envelope) -> dict:
        if not verify_digest(body.payload, body.sha256):
            raise HTTPException(status_code=422, detail="SHA-256 não confere com o payload")
        return body.payload

    def respond(payload: dict) -> dict:
        return {"payload": payload, "sha256": sha256_payload(payload)}

    def after_write() -> None:
        try:
            flush_outbox(st)
        except Exception:
            log.exception("flush")

    @app.get("/health")
    def health() -> dict:
        db_ok, count, pending, detail = False, 0, 0, "ok"
        try:
            with connect(settings.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) AS n FROM accounts")
                    count = int(cur.fetchone()["n"])
                    cur.execute("SELECT COUNT(*) AS n FROM outbox WHERE delivered_at IS NULL")
                    pending = int(cur.fetchone()["n"])
                conn.commit()
            db_ok = True
        except Exception as exc:
            detail = str(exc)
        try:
            dfs = describe(settings.dfs_path)
            dfs_ok = bool(dfs.get("writable"))
        except Exception as exc:
            dfs, dfs_ok = {"error": str(exc), "nfs_mounted": False, "fs_type": "indisponível"}, False
        return {
            "status": "ok" if db_ok else "down", "role": "node", "node_id": settings.node_id,
            "region": settings.region, "peer": st.peer_id, "database": db_ok, "accounts": count,
            "dfs": dfs_ok, "dfs_info": dfs, "detail": detail, "tls": True,
            "fault": st.fault, "sync_state": st.sync_state, "outbox_pending": pending,
            "peer_reachable": st.peer_reachable, "last_sync_at": st.last_sync_at,
            "last_sync_applied": st.last_sync_applied, "total_synced_ops": st.total_applied,
            "conflicts": st.conflicts[-3:], "uptime_s": int(time.time() - st.started),
        }

    @app.get("/accounts")
    def list_accounts(user: dict = Depends(principal)) -> dict:
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT {ACCOUNT_COLS} FROM accounts ORDER BY id")
                rows = cur.fetchall()
            conn.commit()
        return respond({"region": settings.region, "node_id": settings.node_id, "accounts": rows, "reader": user["sub"]})

    @app.post("/accounts")
    def create_account(body: Envelope, user: dict = Depends(require_writer)) -> dict:
        p = signed(body)
        holder, city = str(p.get("holder", "")).strip(), str(p.get("city", "")).strip()
        kind = p.get("kind", "customer")
        if not holder or not city or kind not in ("customer", "merchant"):
            raise HTTPException(status_code=400, detail="titular, cidade e tipo são obrigatórios")
        from gss.seed import REGIONS
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(7001)")
                base = int(REGION_DIGIT[settings.region]) * 1000 + (9000 if kind == "merchant" else 0)
                cur.execute(
                    "SELECT COALESCE(MAX(SPLIT_PART(id,'-',2)::int), 0) AS m FROM accounts WHERE SPLIT_PART(id,'-',2)::int BETWEEN %s AND %s",
                    (base, base + 999 if kind == "customer" else base + 999),
                )
                nxt = max(int(cur.fetchone()["m"]), base) + 1
                acc = {"id": f"{settings.region}-{nxt}", "holder": holder, "region": settings.region, "city": city,
                       "currency": REGIONS[settings.region]["currency"], "kind": kind, "opening_cents": 0}
                cur.execute(
                    "INSERT INTO accounts (id, holder, region, city, currency, kind, balance_cents, held_cents, opening_cents) VALUES (%s,%s,%s,%s,%s,%s,0,0,0)",
                    (acc["id"], holder, settings.region, city, acc["currency"], kind),
                )
                emit(cur, {"kind": "account", "account": acc})
            conn.commit()
        after_write()
        return respond({"created": acc})

    @app.get("/statement/{account_id}")
    def statement(account_id: str, user: dict = Depends(principal)) -> dict:
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT txid, op, amount_cents, state, updated_at FROM wal WHERE account_id=%s ORDER BY updated_at DESC LIMIT 100", (account_id,))
                rows = [{**r, "updated_at": r["updated_at"].isoformat()} for r in cur.fetchall()]
            conn.commit()
        return respond({"account_id": account_id, "entries": rows})

    @app.post("/2pc/prepare")
    def prepare(body: Envelope, user: dict = Depends(require_writer)) -> dict:
        result = _prepare(settings, signed(body))
        after_write()
        return respond(result)

    @app.post("/2pc/commit")
    def commit(body: Envelope, user: dict = Depends(require_writer)) -> dict:
        result = _commit(settings, signed(body))
        after_write()
        return respond(result)

    @app.post("/2pc/abort")
    def abort(body: Envelope, user: dict = Depends(require_writer)) -> dict:
        result = _abort(settings, signed(body))
        after_write()
        return respond(result)

    @app.post("/local/transfer")
    def local_transfer(body: Envelope, user: dict = Depends(require_writer)) -> dict:
        result = _local(settings, signed(body))
        after_write()
        return respond(result)

    # ---------- replicação ----------
    @app.post("/repl/apply")
    def repl_apply(body: Envelope, user: dict = Depends(require_service)) -> dict:
        payload = signed(body)
        if not verify_hmac(payload, body.hmac or "", settings.jwt_secret):
            raise HTTPException(status_code=422, detail="HMAC de replicação inválido")
        result = apply_ops(settings, payload.get("ops", []))
        if result["conflicts"]:
            st.conflicts.extend(result["conflicts"][-5:])
        st.total_applied += result["applied"]
        return respond(result)

    @app.get("/repl/snapshot")
    def repl_snapshot(user: dict = Depends(require_service)) -> dict:
        return respond(snapshot(settings))

    @app.post("/repl/sync")
    def repl_sync(user: dict = Depends(require_service)) -> dict:
        return respond(run_sync(st))

    # ---------- administração ----------
    @app.get("/admin/fault")
    def get_fault(user: dict = Depends(principal)) -> dict:
        return respond(st.fault)

    @app.post("/admin/fault")
    def set_fault(body: Envelope, user: dict = Depends(principal)) -> dict:
        if user.get("role") != "admin":
            raise HTTPException(status_code=403, detail="apenas o administrador injecta falhas")
        p = signed(body)
        mode = p.get("mode", "none")
        if mode not in ("none", "unavailable", "slow"):
            raise HTTPException(status_code=400, detail="modo inválido")
        st.fault = {"mode": mode, "delay_ms": int(p.get("delay_ms", 0))}
        if mode == "none":
            st.sync_state = "syncing"
            st.peer_down_until = 0.0
        log.warning("falha injectada em %s: %s", settings.node_id, st.fault)
        return respond(st.fault)

    @app.post("/admin/reset")
    def reset(user: dict = Depends(principal)) -> dict:
        if user.get("role") != "admin":
            raise HTTPException(status_code=403, detail="apenas o administrador reinicia o fragmento")
        from gss.seed import accounts_for
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM outbox")
                cur.execute("DELETE FROM wal")
                cur.execute("DELETE FROM accounts")
                for a in accounts_for(settings.region):
                    cur.execute(
                        "INSERT INTO accounts (id, holder, region, city, currency, kind, balance_cents, held_cents, opening_cents) VALUES (%s,%s,%s,%s,%s,%s,%s,0,%s)",
                        (a["id"], a["holder"], a["region"], a["city"], a["currency"], a["kind"], a["balance_cents"], a["balance_cents"]),
                    )
            conn.commit()
        st.conflicts.clear()
        return respond({"reset": True, "node_id": settings.node_id})

    return app


# ====================== operações 2PC / locais ======================

def _lock_account(cur, region: str, account_id: str) -> dict:
    if not account_id.startswith(region + "-"):
        raise HTTPException(status_code=409, detail="conta não pertence a este fragmento")
    cur.execute(f"SELECT {ACCOUNT_COLS} FROM accounts WHERE id = %s FOR UPDATE", (account_id,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="conta inexistente neste nó")
    return row


def _prepare(settings: Settings, payload: dict) -> dict:
    txid, account_id, op = str(payload["txid"]), str(payload["account_id"]), str(payload["op"])
    amount, digest = int(payload["amount_cents"]), str(payload["payload_hash"])
    currency = payload.get("currency")
    if op not in ("debit", "credit") or amount <= 0:
        raise HTTPException(status_code=400, detail="operação inválida")
    with connect(settings.database_url) as conn:
        try:
            with conn.cursor() as cur:
                row = _lock_account(cur, settings.region, account_id)
                if currency and currency != row["currency"]:
                    conn.rollback()
                    return {"vote": "NO", "txid": txid, "reason": f"moeda {currency} ≠ moeda da conta {row['currency']}"}
                cur.execute("SELECT state, op, amount_cents FROM wal WHERE txid=%s AND account_id=%s", (txid, account_id))
                existing = cur.fetchone()
                if existing:
                    conn.commit()
                    if existing["state"] in ("PREPARED", "COMMITTED") and existing["op"] == op and int(existing["amount_cents"]) == amount:
                        return {"vote": "YES", "txid": txid, "account_id": account_id, "idempotent": True, "node_id": settings.node_id}
                    return {"vote": "NO", "txid": txid, "reason": f"wal em estado {existing['state']}"}
                if op == "debit":
                    available = int(row["balance_cents"]) - int(row["held_cents"])
                    if available < amount:
                        conn.rollback()
                        return {"vote": "NO", "txid": txid, "reason": "saldo disponível insuficiente", "available_cents": available}
                    cur.execute("UPDATE accounts SET held_cents = held_cents + %s WHERE id = %s", (amount, account_id))
                cur.execute(
                    "INSERT INTO wal (txid, account_id, op, amount_cents, state, payload_hash) VALUES (%s,%s,%s,%s,'PREPARED',%s)",
                    (txid, account_id, op, amount, digest),
                )
                emit(cur, {"kind": "wal", "wal": {"txid": txid, "account_id": account_id, "op": op,
                                                   "amount_cents": amount, "state": "PREPARED", "payload_hash": digest}})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    return {"vote": "YES", "txid": txid, "account_id": account_id, "op": op, "idempotent": False, "node_id": settings.node_id}


def _commit(settings: Settings, payload: dict) -> dict:
    txid, account_id = str(payload["txid"]), str(payload["account_id"])
    with connect(settings.database_url) as conn:
        try:
            with conn.cursor() as cur:
                _lock_account(cur, settings.region, account_id)
                cur.execute("SELECT op, amount_cents, state, payload_hash FROM wal WHERE txid=%s AND account_id=%s FOR UPDATE", (txid, account_id))
                wal = cur.fetchone()
                if wal is None:
                    raise HTTPException(status_code=409, detail="não existe prepare para este txid neste nó")
                if wal["state"] == "COMMITTED":
                    cur.execute("SELECT balance_cents FROM accounts WHERE id=%s", (account_id,))
                    bal = cur.fetchone()
                    conn.commit()
                    return {"ok": True, "state": "COMMITTED", "idempotent": True, "balance_cents": int(bal["balance_cents"]), "node_id": settings.node_id}
                if wal["state"] != "PREPARED":
                    raise HTTPException(status_code=409, detail=f"não é possível commit a partir de {wal['state']}")
                amount = int(wal["amount_cents"])
                if wal["op"] == "debit":
                    cur.execute(
                        "UPDATE accounts SET balance_cents = balance_cents - %s, held_cents = held_cents - %s WHERE id=%s AND held_cents >= %s AND balance_cents >= %s",
                        (amount, amount, account_id, amount, amount),
                    )
                else:
                    cur.execute("UPDATE accounts SET balance_cents = balance_cents + %s WHERE id=%s", (amount, account_id))
                if cur.rowcount != 1:
                    raise HTTPException(status_code=409, detail="atualização de saldo recusada")
                cur.execute("UPDATE wal SET state='COMMITTED', updated_at=now() WHERE txid=%s AND account_id=%s", (txid, account_id))
                emit(cur, {"kind": "wal", "wal": {"txid": txid, "account_id": account_id, "op": wal["op"],
                                                   "amount_cents": amount, "state": "COMMITTED", "payload_hash": wal["payload_hash"]}})
                cur.execute("SELECT balance_cents, held_cents FROM accounts WHERE id=%s", (account_id,))
                account = cur.fetchone()
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    dfs_status = _audit(settings, txid, account_id, {"txid": txid, "region": settings.region, "account_id": account_id,
                       "op": wal["op"], "amount_cents": amount, "state": "COMMITTED", "payload_hash": wal["payload_hash"]})
    return {"ok": True, "state": "COMMITTED", "idempotent": False, "balance_cents": int(account["balance_cents"]),
            "held_cents": int(account["held_cents"]), "dfs": dfs_status, "node_id": settings.node_id}


def _abort(settings: Settings, payload: dict) -> dict:
    txid, account_id = str(payload["txid"]), str(payload["account_id"])
    with connect(settings.database_url) as conn:
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM accounts WHERE id=%s FOR UPDATE", (account_id,))
                if cur.fetchone() is None:
                    raise HTTPException(status_code=404, detail="conta inexistente")
                cur.execute("SELECT op, amount_cents, state, payload_hash FROM wal WHERE txid=%s AND account_id=%s FOR UPDATE", (txid, account_id))
                wal = cur.fetchone()
                if wal is None or wal["state"] == "ABORTED":
                    conn.commit()
                    return {"ok": True, "state": "ABORTED", "idempotent": True, "node_id": settings.node_id}
                if wal["state"] == "COMMITTED":
                    raise HTTPException(status_code=409, detail="transacção já comprometida; abort recusado")
                amount = int(wal["amount_cents"])
                if wal["op"] == "debit":
                    cur.execute("UPDATE accounts SET held_cents = held_cents - %s WHERE id=%s AND held_cents >= %s", (amount, account_id, amount))
                    if cur.rowcount != 1:
                        raise HTTPException(status_code=409, detail="não foi possível libertar o valor retido")
                cur.execute("UPDATE wal SET state='ABORTED', updated_at=now() WHERE txid=%s AND account_id=%s", (txid, account_id))
                emit(cur, {"kind": "wal", "wal": {"txid": txid, "account_id": account_id, "op": wal["op"],
                                                   "amount_cents": amount, "state": "ABORTED", "payload_hash": wal["payload_hash"]}})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    return {"ok": True, "state": "ABORTED", "idempotent": False, "node_id": settings.node_id}


def _local(settings: Settings, payload: dict) -> dict:
    txid, src, dst = str(payload["txid"]), str(payload["from_account"]), str(payload["to_account"])
    amount, digest = int(payload["amount_cents"]), str(payload["payload_hash"])
    if amount <= 0 or src == dst:
        raise HTTPException(status_code=400, detail="transferência local inválida")
    with connect(settings.database_url) as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT {ACCOUNT_COLS} FROM accounts WHERE id = ANY(%s) ORDER BY id FOR UPDATE", ([src, dst],))
                rows = {row["id"]: row for row in cur.fetchall()}
                if src not in rows or dst not in rows:
                    raise HTTPException(status_code=404, detail="conta local inexistente")
                if not src.startswith(settings.region + "-") or not dst.startswith(settings.region + "-"):
                    raise HTTPException(status_code=409, detail="fragmento errado")
                cur.execute("SELECT account_id, state FROM wal WHERE txid = %s", (txid,))
                existing = {row["account_id"]: row["state"] for row in cur.fetchall()}
                if existing:
                    if existing.get(src) == "COMMITTED" and existing.get(dst) == "COMMITTED":
                        conn.commit()
                        return {"ok": True, "state": "COMMITTED", "idempotent": True, "node_id": settings.node_id}
                    raise HTTPException(status_code=409, detail="txid local incompleto")
                if int(rows[src]["balance_cents"]) - int(rows[src]["held_cents"]) < amount:
                    raise HTTPException(status_code=409, detail="saldo disponível insuficiente")
                cur.execute("UPDATE accounts SET balance_cents = balance_cents - %s WHERE id = %s", (amount, src))
                cur.execute("UPDATE accounts SET balance_cents = balance_cents + %s WHERE id = %s", (amount, dst))
                for account_id, op in ((src, "debit"), (dst, "credit")):
                    cur.execute(
                        "INSERT INTO wal (txid, account_id, op, amount_cents, state, payload_hash) VALUES (%s,%s,%s,%s,'COMMITTED',%s)",
                        (txid, account_id, op, amount, digest),
                    )
                    emit(cur, {"kind": "wal", "wal": {"txid": txid, "account_id": account_id, "op": op,
                                                       "amount_cents": amount, "state": "COMMITTED", "payload_hash": digest}})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    _audit(settings, txid, src, {"txid": txid, "region": settings.region, "from_account": src, "to_account": dst,
                                 "amount_cents": amount, "state": "COMMITTED", "payload_hash": digest, "kind": "local"})
    return {"ok": True, "state": "COMMITTED", "idempotent": False, "node_id": settings.node_id}


def _audit(settings: Settings, txid: str, account_id: str, doc: dict) -> str:
    doc = {**doc, "writer": settings.node_id}
    try:
        write_node_audit(settings.dfs_path, settings.node_id, txid, account_id, doc)
        return "WRITTEN"
    except Exception as exc:
        log.exception("auditoria do nó não escrita")
        return f"FAILED:{exc}"
