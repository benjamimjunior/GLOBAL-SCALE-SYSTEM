"""Coordenador: autenticação JWT, encaminhamento com failover, 2PC, câmbio e interoperabilidade legada."""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone

import httpx
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from gss import controller
from gss.cluster import USABLE, Cluster, NodeUnreachable
from gss.db import connect, dump_phases, init_coordinator, load_phases
from gss.dfsutil import clear_generated, describe, list_tree, read_json, write_audit, write_report
from gss.money import convert_cents, format_money, parse_amount_to_cents
from gss.security import (
    decode_token, hash_password, issue_token, legacy_ack_canonical, legacy_canonical,
    sha256_payload, sha256_text, verify_digest,
)
from gss.seed import CURRENCIES, NODE_IDS, REGION_ORDER, REGIONS, region_of
from gss.settings import Settings

log = logging.getLogger("gss.coord")
bearer = HTTPBearer(auto_error=False)
WEB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "web"))
CLUSTER: Cluster | None = None
DECISION_COLS = """txid, from_account, to_account, amount_cents, currency, credit_currency, credit_cents, fx_rate,
       purpose, reference, idempotency_key, requested_by, kind, state, payload_hash, phases, legacy_status,
       dfs_status, error, created_at, updated_at"""


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class Envelope(BaseModel):
    payload: dict
    sha256: str = Field(min_length=64, max_length=64)


class RateBody(BaseModel):
    per_usd: str


class NodeActionBody(BaseModel):
    mode: str | None = None
    delay_ms: int = 800


class NewAccountBody(BaseModel):
    region: str
    holder: str = Field(min_length=2, max_length=80)
    city: str = Field(min_length=2, max_length=60)
    kind: str = "customer"


def create_coord_app(settings: Settings) -> FastAPI:
    global CLUSTER
    init_coordinator(settings.database_url)
    CLUSTER = Cluster(settings)
    CLUSTER.start()
    app = FastAPI(title="Global-Scale System", version="2.0.0", docs_url="/api/docs", redoc_url="/api/redoc")
    app.mount("/assets", StaticFiles(directory=os.path.join(WEB_DIR, "assets")), name="assets")
    threading.Thread(target=_recovery_loop, args=(settings,), name="recovery", daemon=True).start()

    def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
        if creds is None or not creds.credentials:
            raise HTTPException(status_code=401, detail="autenticação necessária")
        try:
            return decode_token(creds.credentials, settings.jwt_secret)
        except Exception as exc:
            raise HTTPException(status_code=401, detail="token inválido ou expirado") from exc

    def writer(user: dict = Depends(current_user)) -> dict:
        if user.get("role") not in ("admin", "operator"):
            raise HTTPException(status_code=403, detail="este perfil só pode consultar")
        return user

    def admin(user: dict = Depends(current_user)) -> dict:
        if user.get("role") != "admin":
            raise HTTPException(status_code=403, detail="operação reservada ao administrador")
        return user

    # ---------------- público / auth ----------------
    @app.get("/api/health")
    def health() -> dict:
        db_ok = False
        try:
            with connect(settings.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 AS ok")
                    cur.fetchone()
                conn.commit()
            db_ok = True
        except Exception as exc:
            log.warning("coordenador sem base: %s", exc)
        return {"status": "ok" if db_ok else "degraded", "role": "coordinator", "database": db_ok, "tls_port": settings.https_port,
                "regions_available": {r["region"]: r["available"] for r in CLUSTER.snapshot()}}

    @app.post("/api/auth/login")
    def login(body: LoginBody) -> dict:
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT username, password_hash, salt, full_name, role FROM app_users WHERE username = %s", (body.username.strip(),))
                user = cur.fetchone()
            conn.commit()
        if user is None or not hmac.compare_digest(hash_password(body.password, user["salt"]), user["password_hash"]):
            raise HTTPException(status_code=401, detail="credenciais rejeitadas")
        token = issue_token(user["username"], user["role"], user["full_name"], settings.jwt_secret)
        return {"access_token": token, "token_type": "bearer", "expires_in": 8 * 3600,
                "user": {"username": user["username"], "full_name": user["full_name"], "role": user["role"]}}

    @app.get("/api/auth/me")
    def me(user: dict = Depends(current_user)) -> dict:
        return {"username": user["sub"], "full_name": user.get("name"), "role": user.get("role")}

    # ---------------- visão geral ----------------
    @app.get("/api/overview")
    def overview(creds: HTTPAuthorizationCredentials = Depends(bearer), user: dict = Depends(current_user)) -> dict:
        accounts, account_errors = _all_accounts(settings, creds.credentials)
        rates = _rates(settings)
        per_currency = {c: 0 for c in CURRENCIES}
        usd_total = 0.0
        for a in accounts:
            per_currency[a["currency"]] += a["balance_cents"]
            usd_total += a["balance_cents"] / float(rates[a["currency"]])
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT {DECISION_COLS} FROM decisions ORDER BY created_at DESC LIMIT 12")
                recent = [_public_tx(r) for r in cur.fetchall()]
                cur.execute("SELECT kind, state, amount_cents, currency, created_at FROM decisions ORDER BY created_at DESC LIMIT 500")
                history = cur.fetchall()
            conn.commit()
        return {
            "operator": user.get("name") or user["sub"],
            "role": user.get("role"),
            "regions": CLUSTER.snapshot(),
            "legacy": _probe_legacy(settings),
            "dfs": _safe_dfs(settings),
            "accounts": len(accounts),
            "customers": len({a["holder"] for a in accounts if a["kind"] == "customer"}),
            "account_errors": account_errors,
            "per_currency": {c: {"cents": v, "display": format_money(v, c)} for c, v in per_currency.items()},
            "supply_usd_display": format_money(int(round(usd_total)), "USD"),
            "transactions": _tx_counts(history),
            "recent": recent,
            "control_available": controller.available(settings),
            "control_mode": settings.control_mode,
        }

    @app.get("/api/accounts")
    def accounts(creds: HTTPAuthorizationCredentials = Depends(bearer), user: dict = Depends(current_user)) -> dict:
        rows, errors = _all_accounts(settings, creds.credentials)
        return {"accounts": rows, "errors": errors}

    @app.post("/api/accounts")
    def create_account(body: NewAccountBody, creds: HTTPAuthorizationCredentials = Depends(bearer), user: dict = Depends(writer)) -> dict:
        region = body.region.upper()
        if region not in REGIONS or body.kind not in ("customer", "merchant"):
            raise HTTPException(status_code=400, detail="região ou tipo inválido")
        if not CLUSTER.available(region):
            raise HTTPException(status_code=503, detail=f"região {region} sem nós disponíveis")
        try:
            data = _call_region(settings, creds.credentials, region, "POST", "/accounts",
                                {"holder": body.holder.strip(), "city": body.city.strip(), "kind": body.kind})
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        CLUSTER.event("ACCOUNT", f"Conta {data['created']['id']} criada para {body.holder.strip()} ({region})", "success", region)
        return data

    @app.get("/api/customers")
    def customers(creds: HTTPAuthorizationCredentials = Depends(bearer), user: dict = Depends(current_user)) -> dict:
        rows, errors = _all_accounts(settings, creds.credentials)
        grouped: dict[str, dict] = {}
        for a in rows:
            g = grouped.setdefault(a["holder"], {"holder": a["holder"], "kind": a["kind"], "accounts": []})
            g["accounts"].append({k: a[k] for k in ("id", "region", "city", "currency", "balance_cents", "balance_display", "held_cents")})
        return {"customers": sorted(grouped.values(), key=lambda g: g["holder"]), "errors": errors}

    @app.get("/api/accounts/{account_id}")
    def account_detail(account_id: str, creds: HTTPAuthorizationCredentials = Depends(bearer), user: dict = Depends(current_user)) -> dict:
        region = _region(account_id)
        payload = _call_region(settings, creds.credentials, region, "GET", "/accounts")
        found = next((i for i in payload["accounts"] if i["id"] == account_id), None)
        if found is None:
            raise HTTPException(status_code=404, detail="conta não encontrada no fragmento")
        return {"account": found}

    @app.get("/api/accounts/{account_id}/statement")
    def statement(account_id: str, user: dict = Depends(current_user)) -> dict:
        _region(account_id)
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT {DECISION_COLS} FROM decisions WHERE from_account=%s OR to_account=%s ORDER BY created_at DESC LIMIT 100", (account_id, account_id))
                rows = [_public_tx(r) for r in cur.fetchall()]
            conn.commit()
        return {"account_id": account_id, "transactions": rows}

    # ---------------- câmbio ----------------
    @app.get("/api/fx")
    def fx(user: dict = Depends(current_user)) -> dict:
        rates = _rates(settings)
        cross = {a: {b: convert_cents(100, a, b, rates)[1] for b in CURRENCIES} for a in CURRENCIES}
        return {"base": "USD", "per_usd": {k: str(v) for k, v in rates.items()}, "cross": cross}

    @app.put("/api/fx/{currency}")
    def set_fx(currency: str, body: RateBody, user: dict = Depends(admin)) -> dict:
        currency = currency.upper()
        if currency not in CURRENCIES or currency == "USD":
            raise HTTPException(status_code=400, detail="moeda inválida (USD é a base fixa)")
        try:
            from decimal import Decimal
            if Decimal(body.per_usd) <= 0:
                raise ValueError
        except Exception as exc:
            raise HTTPException(status_code=400, detail="taxa inválida") from exc
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE fx_rates SET per_usd=%s, updated_at=now() WHERE currency=%s", (body.per_usd, currency))
            conn.commit()
        CLUSTER.event("FX", f"Taxa {currency}/USD actualizada para {body.per_usd}", "info")
        return {"currency": currency, "per_usd": body.per_usd}

    @app.get("/api/fx/quote")
    def quote(src: str, dst: str, amount: str, user: dict = Depends(current_user)) -> dict:
        try:
            cents = parse_amount_to_cents(amount)
            out, rate = convert_cents(cents, src.upper(), dst.upper(), _rates(settings))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"debit": format_money(cents, src.upper()), "credit": format_money(out, dst.upper()), "rate": rate, "credit_cents": out}

    # ---------------- transferências / pagamentos ----------------
    @app.post("/api/transfers")
    def transfer(body: Envelope, creds: HTTPAuthorizationCredentials = Depends(bearer), user: dict = Depends(writer)) -> dict:
        if not verify_digest(body.payload, body.sha256):
            raise HTTPException(status_code=422, detail="integridade SHA-256 recusada no coordenador")
        try:
            src = str(body.payload["from_account"]).strip()
            dst = str(body.payload["to_account"]).strip()
            amount = parse_amount_to_cents(body.payload["amount"])
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if src == dst:
            raise HTTPException(status_code=400, detail="a conta de origem e a de destino são a mesma")
        purpose = body.payload.get("purpose", "transfer")
        if purpose not in ("transfer", "payment"):
            raise HTTPException(status_code=400, detail="finalidade inválida")
        reference = str(body.payload.get("reference", ""))[:120] or None
        idem = str(body.payload.get("idempotency_key", "")).strip()[:80] or None
        result = perform_transfer(settings, creds.credentials, user, src, dst, amount, body.sha256, purpose, reference, idem)
        if result["state"] == "COMMITTING":
            raise HTTPException(status_code=503, detail=result)
        return result

    @app.get("/api/transactions")
    def transactions(state: str | None = None, user: dict = Depends(current_user)) -> dict:
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                if state:
                    cur.execute(f"SELECT {DECISION_COLS} FROM decisions WHERE state=%s ORDER BY created_at DESC LIMIT 300", (state.upper(),))
                else:
                    cur.execute(f"SELECT {DECISION_COLS} FROM decisions ORDER BY created_at DESC LIMIT 300")
                rows = [_public_tx(r) for r in cur.fetchall()]
            conn.commit()
        return {"transactions": rows}

    @app.get("/api/transactions/{txid}")
    def transaction(txid: str, user: dict = Depends(current_user)) -> dict:
        row = _load_decision(settings, txid)
        if row is None:
            raise HTTPException(status_code=404, detail="transacção inexistente")
        return {"transaction": _public_tx(row)}

    # ---------------- cluster / nós ----------------
    @app.get("/api/nodes")
    def nodes(user: dict = Depends(current_user)) -> dict:
        return {"regions": CLUSTER.snapshot(), "legacy": _probe_legacy(settings), "dfs": _safe_dfs(settings), "control_available": controller.available(settings)}

    @app.get("/api/events")
    def events(after: int = 0, limit: int = 60, user: dict = Depends(current_user)) -> dict:
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, ts, level, region, node_id, kind, message FROM cluster_events WHERE id > %s ORDER BY id DESC LIMIT %s", (after, min(limit, 200)))
                rows = [{**r, "ts": r["ts"].isoformat()} for r in cur.fetchall()]
            conn.commit()
        return {"events": rows}

    @app.post("/api/admin/nodes/{node_id}/{action}")
    def node_action(node_id: str, action: str, body: NodeActionBody | None = None, user: dict = Depends(admin)) -> dict:
        if node_id not in NODE_IDS:
            raise HTTPException(status_code=404, detail="nó desconhecido")
        region = node_id.split("-")[1].upper()
        body = body or NodeActionBody()
        if action in ("start", "stop", "kill"):
            try:
                result = controller.control(settings, node_id, action)
            except controller.ControlUnavailable as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            CLUSTER.set_desired(node_id, "up" if action == "start" else "down")
            label = {"start": "ligado", "stop": "desligado (SIGTERM)", "kill": "terminado à força (crash simulado)"}[action]
            CLUSTER.event("ADMIN", f"{user['sub']} pediu: {node_id} {label}", "warn", region, node_id)
            return result
        if action in ("fail", "slow", "heal"):
            mode = {"fail": "unavailable", "slow": "slow", "heal": "none"}[action]
            payload = {"mode": mode, "delay_ms": body.delay_ms}
            try:
                _call_node_id(settings, CLUSTER.admin_token(), node_id, "POST", "/admin/fault", payload)
            except RuntimeError as exc:
                raise HTTPException(status_code=409, detail=f"não foi possível alterar a falha de {node_id}: {exc}") from exc
            msg = {"fail": "falha simulada injectada", "slow": f"latência injectada ({body.delay_ms} ms)", "heal": "falha removida"}[action]
            CLUSTER.event("ADMIN", f"{user['sub']}: {node_id} — {msg}", "warn", region, node_id)
            return {"node_id": node_id, "fault": mode}
        if action == "sync":
            payload: dict = {}
            data = _call_node_id(settings, CLUSTER.admin_token(), node_id, "POST", "/repl/sync", payload)
            CLUSTER.event("SYNC", f"{node_id}: sincronização manual {json.dumps(data)[:120]}", "info", region, node_id)
            return data
        raise HTTPException(status_code=404, detail="acção desconhecida")

    @app.post("/api/admin/regions/{region}/promote/{node_id}")
    def promote(region: str, node_id: str, user: dict = Depends(admin)) -> dict:
        region = region.upper()
        if region not in REGIONS or node_id not in REGIONS[region]["nodes"]:
            raise HTTPException(status_code=404, detail="região/nó desconhecido")
        if CLUSTER.nodes[node_id]["status"] not in USABLE:
            raise HTTPException(status_code=409, detail="o nó não está utilizável")
        with CLUSTER.lock:
            old = CLUSTER.leaders[region]
            CLUSTER.leaders[region] = node_id
            CLUSTER.epochs[region] += 1
            epoch = CLUSTER.epochs[region]
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("INSERT INTO region_leader (region,node_id,epoch) VALUES (%s,%s,%s) ON CONFLICT (region) DO UPDATE SET node_id=EXCLUDED.node_id, epoch=EXCLUDED.epoch, updated_at=now()", (region, node_id, epoch))
            conn.commit()
        CLUSTER.event("SWITCHOVER", f"Troca manual de líder em {region}: {old} → {node_id}", "info", region, node_id)
        return {"region": region, "leader": node_id, "epoch": epoch}

    # ---------------- consistência ----------------
    @app.get("/api/reconcile")
    def reconcile(creds: HTTPAuthorizationCredentials = Depends(bearer), user: dict = Depends(current_user)) -> dict:
        return _reconcile(settings, CLUSTER.admin_token())

    # ---------------- auditoria / DFS ----------------
    @app.get("/api/audit")
    def audit(user: dict = Depends(current_user)) -> dict:
        info = _safe_dfs(settings)
        try:
            files = list_tree(settings.dfs_path)
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"DFS ilegível: {exc}") from exc
        return {"dfs": info, "files": files}

    @app.get("/api/audit/file")
    def audit_file(name: str, user: dict = Depends(current_user)) -> dict:
        try:
            return {"file": name, "document": read_json(settings.dfs_path, name)}
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail="ficheiro inexistente") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/reports/balances")
    def report(creds: HTTPAuthorizationCredentials = Depends(bearer), user: dict = Depends(writer)) -> dict:
        rows, errors = _all_accounts(settings, creds.credentials)
        if errors:
            raise HTTPException(status_code=503, detail="relatório recusado: região inacessível")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        document = {"generated_at": datetime.now(timezone.utc).isoformat(), "author": user["sub"], "accounts": rows}
        rel = write_report(settings.dfs_path, f"balances-{stamp}.json", document)
        return {"file": rel, "document": document}

    @app.post("/api/security/verify")
    def verify(body: Envelope, user: dict = Depends(current_user)) -> dict:
        computed = sha256_payload(body.payload)
        return {"match": hmac.compare_digest(computed, body.sha256.strip().lower()), "computed": computed}

    @app.get("/api/legacy/transfers")
    def legacy_transfers(user: dict = Depends(current_user)) -> dict:
        try:
            with httpx.Client(verify=settings.ca_file, timeout=4.0) as client:
                response = client.get(settings.legacy_url.rstrip("/") + "/legacy/transfers")
            response.raise_for_status()
            return response.json()
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"banco legado indisponível: {exc}") from exc

    @app.post("/api/admin/recover")
    def recover(user: dict = Depends(admin)) -> dict:
        done = recover_incomplete(settings, CLUSTER.admin_token(), min_age_s=0)
        return {"resumed": done}

    @app.post("/api/admin/reset")
    def reset(user: dict = Depends(admin)) -> dict:
        down = [n for n in NODE_IDS if CLUSTER.nodes[n]["status"] not in USABLE]
        if down:
            raise HTTPException(status_code=409, detail=f"reponha primeiro os nós: {', '.join(down)} (reiniciar com réplicas em baixo geraria divergência)")
        token = CLUSTER.admin_token()
        for node_id in NODE_IDS:
            _call_node_id(settings, token, node_id, "POST", "/admin/reset", {})
        with connect(settings.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM decisions")
            conn.commit()
        removed = clear_generated(settings.dfs_path)
        CLUSTER.event("RESET", f"Laboratório reposto por {user['sub']}", "warn")
        return {"reset": True, "audit_files_removed": removed}

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(os.path.join(WEB_DIR, "index.html"))

    @app.get("/{full_path:path}")
    def spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/") or full_path.startswith("assets/"):
            raise HTTPException(status_code=404, detail="não encontrado")
        return FileResponse(os.path.join(WEB_DIR, "index.html"))

    return app


# ====================== orquestração de transferências ======================

def perform_transfer(settings: Settings, token: str, user: dict, src: str, dst: str, amount: int, request_hash: str,
                     purpose: str = "transfer", reference: str | None = None, idem: str | None = None) -> dict:
    src_region, dst_region = _region(src), _region(dst)
    src_ccy, dst_ccy = REGIONS[src_region]["currency"], REGIONS[dst_region]["currency"]
    try:
        credit, rate = convert_cents(amount, src_ccy, dst_ccy, _rates(settings))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if credit <= 0:
        raise HTTPException(status_code=400, detail="montante demasiado pequeno após conversão")
    kind = "local" if src_region == dst_region else "twopc"
    txid = _new_txid()
    payload_hash = sha256_text(legacy_canonical(txid, src, dst, amount, src_ccy))
    if not _insert_decision(settings, txid, src, dst, amount, src_ccy, dst_ccy, credit, rate, purpose, reference, idem, user["sub"], kind, request_hash, payload_hash):
        existing = _load_decision_by_key(settings, idem)
        if existing is None:
            raise HTTPException(status_code=409, detail="chave de idempotência em conflito")
        if load_phases(existing["phases"]).get("request_sha256") != request_hash:
            raise HTTPException(status_code=409, detail="a chave de idempotência já foi usada com um pedido diferente")
        CLUSTER.event("DUPLICATE", f"Pedido duplicado bloqueado (chave {idem[:12]}…) → devolvido {existing['txid']} sem reprocessar", "warn")
        result = _result(settings, existing["txid"], existing["state"])
        result["duplicate"] = True
        return result
    try:
        for region in {src_region, dst_region}:
            if not CLUSTER.available(region):
                msg = f"região {region} sem nós disponíveis; nada foi movimentado"
                _update_decision(settings, txid, state="ABORTED", error=msg)
                return _result(settings, txid, "ABORTED", error=msg)
        if kind == "local":
            return _finish_local(settings, token, txid, src, dst, amount, payload_hash, src_region, purpose, reference)
        return _finish_twopc(settings, token, txid, src, dst, amount, credit, src_ccy, dst_ccy, payload_hash, src_region, dst_region, purpose, reference)
    except HTTPException:
        raise
    except Exception as exc:
        log.exception("transferência %s falhou", txid)
        row = _load_decision(settings, txid)
        state = row["state"] if row else "PREPARING"
        if state == "PREPARING":
            _safe_abort_pair(settings, token, txid, src, dst, src_region, dst_region, kind)
            _update_decision(settings, txid, state="ABORTED", error=str(exc))
            return _result(settings, txid, "ABORTED", error=str(exc))
        return _result(settings, txid, state, error=str(exc))


def _finish_local(settings, token, txid, src, dst, amount, payload_hash, region, purpose="transfer", reference=None) -> dict:
    _update_decision(settings, txid, state="COMMITTING", phases=_merge_phases(settings, txid, {"mode": "local-acid"}))
    outcome = _call_region(settings, token, region, "POST", "/local/transfer",
                           {"txid": txid, "from_account": src, "to_account": dst, "amount_cents": amount, "payload_hash": payload_hash})
    if not outcome.get("ok"):
        _update_decision(settings, txid, state="ABORTED", error="nó recusou a transferência local")
        return _result(settings, txid, "ABORTED", error="nó recusou a transferência local")
    phases = _merge_phases(settings, txid, {"local_node": outcome.get("_node")})
    dfs_status = _write_dfs(settings, txid, src, dst, amount, "COMMITTED", "local", payload_hash, {"node": outcome})
    _update_decision(settings, txid, state="COMMITTED", phases=phases, dfs_status=dfs_status, legacy_status="NAO_APLICAVEL", error=None)
    return _result(settings, txid, "COMMITTED")


def _finish_twopc(settings, token, txid, src, dst, amount, credit, src_ccy, dst_ccy, payload_hash, src_region, dst_region, purpose, reference) -> dict:
    phases = _merge_phases(settings, txid, {})
    try:
        debit = _prepare_call(settings, token, src_region, txid, src, "debit", amount, src_ccy, payload_hash)
    except RuntimeError as exc:
        _update_decision(settings, txid, state="ABORTED", phases=phases, error=str(exc))
        return _result(settings, txid, "ABORTED", error=str(exc))
    phases.update(prepare_debit=debit.get("vote"), prepare_debit_detail=debit.get("reason"), debit_node=debit.get("_node"))
    _update_decision(settings, txid, state="PREPARING", phases=phases)
    if debit.get("vote") != "YES":
        _update_decision(settings, txid, state="ABORTED", phases=phases, error=debit.get("reason") or "prepare débito recusado")
        return _result(settings, txid, "ABORTED", error=debit.get("reason") or "prepare débito recusado")
    try:
        cr = _prepare_call(settings, token, dst_region, txid, dst, "credit", credit, dst_ccy, payload_hash)
    except Exception as exc:
        phases.update(prepare_credit="ERROR", prepare_credit_detail=str(exc))
        _update_decision(settings, txid, state="ABORTING", phases=phases, error=str(exc))
        _abort_call(settings, token, src_region, txid, src)
        _update_decision(settings, txid, state="ABORTED", phases=phases, error=str(exc))
        return _result(settings, txid, "ABORTED", error=str(exc))
    phases.update(prepare_credit=cr.get("vote"), prepare_credit_detail=cr.get("reason"), credit_node=cr.get("_node"))
    _update_decision(settings, txid, state="PREPARING", phases=phases)
    if cr.get("vote") != "YES":
        _update_decision(settings, txid, state="ABORTING", phases=phases, error=cr.get("reason") or "prepare crédito recusado")
        _abort_call(settings, token, src_region, txid, src)
        _abort_call(settings, token, dst_region, txid, dst)
        _update_decision(settings, txid, state="ABORTED", phases=phases)
        return _result(settings, txid, "ABORTED", error=cr.get("reason") or "prepare crédito recusado")
    _update_decision(settings, txid, state="COMMITTING", phases=phases)
    return _commit_both(settings, token, txid, src, dst, amount, src_ccy, payload_hash, src_region, dst_region, phases, purpose)


def _commit_both(settings, token, txid, src, dst, amount, src_ccy, payload_hash, src_region, dst_region, phases, purpose="transfer") -> dict:
    errors = []
    for label, region, account in (("commit_debit", src_region, src), ("commit_credit", dst_region, dst)):
        if phases.get(label) == "OK":
            continue
        try:
            outcome = _commit_call(settings, token, region, txid, account)
            phases[label] = "OK" if outcome.get("ok") else "FAILED"
            phases[label + "_node"] = outcome.get("_node")
            phases.pop(label + "_detail", None)
        except Exception as exc:
            phases[label] = "ERROR"
            phases[label + "_detail"] = str(exc)[:200]
            errors.append(str(exc))
    _update_decision(settings, txid, state="COMMITTING", phases=phases, error="; ".join(errors) or None)
    if phases.get("commit_debit") != "OK" or phases.get("commit_credit") != "OK":
        return _result(settings, txid, "COMMITTING", error="commit incompleto; a recuperação automática voltará a tentar sem duplicar o movimento")
    legacy_status, legacy_body = _notify_legacy(settings, txid, src, dst, amount, src_ccy, payload_hash, as_json=(purpose == "payment"))
    phases["legacy"] = legacy_status
    phases["legacy_format"] = "json" if purpose == "payment" else "xml"
    dfs_status = _write_dfs(settings, txid, src, dst, amount, "COMMITTED", "twopc", payload_hash, {"phases": phases, "legacy": legacy_body})
    _update_decision(settings, txid, state="COMMITTED", phases=phases, legacy_status=legacy_status, dfs_status=dfs_status,
                     error=None if legacy_status == "ACK" else "liquidado nas contas; aviso legado pendente (será reenviado)")
    return _result(settings, txid, "COMMITTED")


def recover_incomplete(settings: Settings, token: str | None, min_age_s: int = 0) -> list[str]:
    if token is None:
        token = issue_token("admin", "admin", "Administrador", settings.jwt_secret, ttl_hours=1)
    resumed = []
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT txid, from_account, to_account, amount_cents, currency, kind, state, payload_hash, phases, purpose
                   FROM decisions WHERE state IN ('PREPARING','COMMITTING','ABORTING')
                   AND updated_at < now() - make_interval(secs => %s) ORDER BY created_at""",
                (min_age_s,),
            )
            rows = cur.fetchall()
        conn.commit()
    for row in rows:
        txid, phases = row["txid"], load_phases(row["phases"])
        src_region, dst_region = _region(row["from_account"]), _region(row["to_account"])
        if not CLUSTER.available(src_region) or not CLUSTER.available(dst_region):
            continue
        try:
            if row["kind"] == "local":
                _finish_local(settings, token, txid, row["from_account"], row["to_account"], int(row["amount_cents"]), row["payload_hash"], src_region)
            elif row["state"] == "ABORTING" or (row["state"] == "PREPARING" and not (phases.get("prepare_debit") == "YES" and phases.get("prepare_credit") == "YES")):
                _abort_call(settings, token, src_region, txid, row["from_account"])
                _abort_call(settings, token, dst_region, txid, row["to_account"])
                _update_decision(settings, txid, state="ABORTED", error="recuperado por abort")
            else:
                _commit_both(settings, token, txid, row["from_account"], row["to_account"], int(row["amount_cents"]), row["currency"],
                             row["payload_hash"], src_region, dst_region, phases, row.get("purpose") or "transfer")
            resumed.append(txid)
            if CLUSTER:
                CLUSTER.event("RECOVERY", f"Transacção {txid} retomada pela recuperação automática", "info")
        except Exception:
            log.exception("recuperação falhou para %s", txid)
    return resumed


def _retry_legacy(settings: Settings) -> None:
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT txid, from_account, to_account, amount_cents, currency, payload_hash, phases, purpose FROM decisions
                   WHERE state='COMMITTED' AND kind='twopc' AND COALESCE(legacy_status,'') NOT IN ('ACK','NAO_APLICAVEL') LIMIT 20"""
            )
            rows = cur.fetchall()
        conn.commit()
    for r in rows:
        status, body = _notify_legacy(settings, r["txid"], r["from_account"], r["to_account"], int(r["amount_cents"]), r["currency"], r["payload_hash"], as_json=(r["purpose"] == "payment"))
        if status == "ACK":
            _update_decision(settings, r["txid"], legacy_status="ACK", error=None)
            CLUSTER.event("LEGACY", f"Aviso ao banco legado de {r['txid']} reenviado com sucesso (ACK)", "success")


def _recovery_loop(settings: Settings) -> None:
    time.sleep(3)
    while True:
        try:
            recover_incomplete(settings, CLUSTER.admin_token(), min_age_s=6)
            _retry_legacy(settings)
        except Exception:
            log.exception("ciclo de recuperação")
        time.sleep(4)


# ====================== chamadas aos nós (com failover) ======================

def _prepare_call(settings, token, region, txid, account, op, amount, currency, payload_hash) -> dict:
    return _call_region(settings, token, region, "POST", "/2pc/prepare",
                        {"txid": txid, "account_id": account, "op": op, "amount_cents": amount, "currency": currency, "payload_hash": payload_hash})


def _commit_call(settings, token, region, txid, account) -> dict:
    return _call_region(settings, token, region, "POST", "/2pc/commit", {"txid": txid, "account_id": account}, retry_logical=True)


def _abort_call(settings, token, region, txid, account) -> None:
    try:
        _call_region(settings, token, region, "POST", "/2pc/abort", {"txid": txid, "account_id": account})
    except Exception as exc:
        log.warning("abort %s %s não confirmado: %s", region, txid, exc)


def _safe_abort_pair(settings, token, txid, src, dst, src_region, dst_region, kind) -> None:
    if kind == "local":
        return
    _abort_call(settings, token, src_region, txid, src)
    _abort_call(settings, token, dst_region, txid, dst)


def _call_node_id(settings: Settings, token: str, node_id: str, method: str, path: str, payload: dict | None = None) -> dict:
    url = settings.url_of(node_id) + path
    body = None if payload is None else {"payload": payload, "sha256": sha256_payload(payload)}
    try:
        with httpx.Client(verify=settings.ca_file, timeout=6.0) as client:
            response = client.request(method, url, json=body, headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError as exc:
        raise NodeUnreachable(f"nó {node_id} inacessível: {type(exc).__name__}") from exc
    if response.status_code >= 500:
        raise NodeUnreachable(f"nó {node_id} respondeu {response.status_code}")
    if response.status_code >= 400:
        raise RuntimeError(f"nó {node_id} respondeu {response.status_code}: {response.text[:300]}")
    data = response.json()
    if "payload" not in data or not verify_digest(data["payload"], data.get("sha256", "")):
        raise RuntimeError(f"resposta do nó {node_id} falhou a verificação SHA-256")
    out = data["payload"]
    if isinstance(out, dict):
        out["_node"] = node_id
    return out


def _call_region(settings: Settings, token: str, region: str, method: str, path: str, payload: dict | None = None, retry_logical: bool = False) -> dict:
    """Envia ao líder; se este falhar, promove/usa a réplica automaticamente e repete (operações idempotentes)."""
    last: Exception | None = None
    tried: list[str] = []
    for _ in range(3):
        cands = [n for n in CLUSTER.candidates(region) if n not in tried]
        if not cands:
            break
        node_id = cands[0]
        tried.append(node_id)
        try:
            return _call_node_id(settings, token, node_id, method, path, payload)
        except NodeUnreachable as exc:
            last = exc
            CLUSTER.mark_down(node_id, str(exc))
        except RuntimeError as exc:
            last = exc
            if retry_logical and "não existe prepare" in str(exc):
                continue  # a réplica pode ter o prepare
            raise
    raise RuntimeError(f"região {region} indisponível: {last}")


def _all_accounts(settings: Settings, token: str) -> tuple[list[dict], list[str]]:
    rows, errors = [], []
    for region in REGION_ORDER:
        try:
            payload = _call_region(settings, token, region, "GET", "/accounts")
            for item in payload.get("accounts", []):
                item["balance_cents"], item["held_cents"] = int(item["balance_cents"]), int(item["held_cents"])
                item["balance_display"] = format_money(item["balance_cents"], item["currency"])
                item["served_by"] = payload.get("node_id")
                rows.append(item)
        except Exception as exc:
            errors.append(f"{region}: {exc}")
    rows.sort(key=lambda i: i["id"])
    if errors and not rows:
        raise HTTPException(status_code=503, detail="; ".join(errors))
    return rows, errors


def _reconcile(settings: Settings, token: str) -> dict:
    """Prova de consistência: (1) saldo = abertura + efeitos das transacções COMMITTED;
    (2) as duas réplicas de cada região têm saldos idênticos; (3) nenhuma transacção duplicada."""
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT from_account, to_account, amount_cents, credit_cents, state FROM decisions")
            decs = cur.fetchall()
            cur.execute("SELECT COUNT(*) AS n FROM (SELECT idempotency_key FROM decisions WHERE idempotency_key IS NOT NULL GROUP BY 1 HAVING COUNT(*)>1) d")
            dup_keys = int(cur.fetchone()["n"])
        conn.commit()
    expected: dict[str, int] = {}
    pending = 0
    for d in decs:
        if d["state"] == "COMMITTED":
            expected[d["from_account"]] = expected.get(d["from_account"], 0) - int(d["amount_cents"])
            expected[d["to_account"]] = expected.get(d["to_account"], 0) + int(d["credit_cents"] or d["amount_cents"])
        elif d["state"] in ("PREPARING", "COMMITTING", "ABORTING"):
            pending += 1
    regions, ok_all = [], True
    for region in REGION_ORDER:
        per_node = {}
        for n in REGIONS[region]["nodes"]:
            if CLUSTER.nodes[n]["status"] not in USABLE:
                per_node[n] = None
                continue
            try:
                data = _call_node_id(settings, token, n, "GET", "/accounts")
                per_node[n] = {a["id"]: a for a in data["accounts"]}
            except Exception:
                per_node[n] = None
        reachable = [m for m in per_node.values() if m is not None]
        ids = sorted({i for m in reachable for i in m})
        mismatches, replica_diff = [], []
        for aid in ids:
            vals = [m[aid] for m in reachable if aid in m]
            exp = int(vals[0]["opening_cents"]) + expected.get(aid, 0)
            for n, m in per_node.items():
                if m and aid in m and int(m[aid]["balance_cents"]) != exp and pending == 0:
                    mismatches.append({"account": aid, "node": n, "expected": exp, "found": int(m[aid]["balance_cents"])})
            if len({int(v["balance_cents"]) for v in vals}) > 1:
                replica_diff.append({"account": aid, "balances": {n: int(m[aid]["balance_cents"]) for n, m in per_node.items() if m and aid in m}})
        region_ok = not mismatches and not replica_diff
        ok_all &= region_ok
        regions.append({"region": region, "nodes_checked": [n for n, m in per_node.items() if m is not None],
                        "nodes_unreachable": [n for n, m in per_node.items() if m is None],
                        "ledger_mismatches": mismatches, "replica_divergence": replica_diff, "consistent": region_ok})
    return {"consistent": ok_all and dup_keys == 0, "pending_transactions": pending, "duplicate_idempotency_keys": dup_keys,
            "committed_transactions": sum(1 for d in decs if d["state"] == "COMMITTED"), "regions": regions,
            "checked_at": datetime.now(timezone.utc).isoformat()}


# ====================== legado (JSON / XML) ======================

def _notify_legacy(settings, txid, src, dst, amount, currency, payload_hash, as_json=False) -> tuple[str, dict]:
    digest = sha256_text(legacy_canonical(txid, src, dst, amount, currency))
    if not hmac.compare_digest(digest, payload_hash):
        return "HASH_INTERNO", {}
    try:
        with httpx.Client(verify=settings.ca_file, timeout=6.0) as client:
            if as_json:
                body = {"txid": txid, "from": src, "to": dst, "amountCents": amount, "currency": currency, "sha256": digest}
                response = client.post(settings.legacy_url.rstrip("/") + "/legacy/transfer", json=body, headers={"Accept": "application/json"})
            else:
                xml = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><legacyTransfer>"
                       f"<txid>{txid}</txid><from>{src}</from><to>{dst}</to><amountCents>{amount}</amountCents>"
                       f"<currency>{currency}</currency><sha256>{digest}</sha256></legacyTransfer>")
                response = client.post(settings.legacy_url.rstrip("/") + "/legacy/transfer", content=xml.encode("utf-8"), headers={"Content-Type": "application/xml"})
        if response.status_code >= 400:
            return f"HTTP_{response.status_code}", {"body": response.text[:300]}
        text = response.text
        if as_json:
            data = response.json()
            status, ack_hash = data.get("status", "SEM_ESTADO"), data.get("ackHash", "")
        else:
            status, ack_hash = _xml_tag(text, "status") or "SEM_ESTADO", _xml_tag(text, "ackHash") or ""
        expected = sha256_text(legacy_ack_canonical(txid, status, digest))
        if not hmac.compare_digest(ack_hash.lower(), expected):
            return "ACK_HASH_INVALIDO", {"body": text[:400]}
        return status, {"sha256": digest, "ackHash": ack_hash, "format": "json" if as_json else "xml"}
    except Exception as exc:
        log.warning("legado indisponível: %s", exc)
        return "INDISPONIVEL", {"error": str(exc)}


def _xml_tag(text: str, tag: str) -> str:
    start, end = text.find(f"<{tag}>"), text.find(f"</{tag}>")
    return "" if start < 0 or end < 0 else text[start + len(tag) + 2: end].strip()


def _write_dfs(settings, txid, src, dst, amount, state, kind, payload_hash, extra) -> str:
    try:
        write_audit(settings.dfs_path, txid, {"txid": txid, "from_account": src, "to_account": dst, "amount_cents": amount,
                                              "state": state, "kind": kind, "payload_hash": payload_hash, "extra": extra, "writer": "coordinator"})
        return "WRITTEN"
    except Exception as exc:
        log.exception("DFS")
        return f"FAILED:{exc}"


# ====================== base de decisões ======================

def _insert_decision(settings, txid, src, dst, amount, src_ccy, dst_ccy, credit, rate, purpose, reference, idem, user, kind, request_hash, payload_hash) -> bool:
    phases = dump_phases({"request_sha256": request_hash, "message_sha256": payload_hash})
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO decisions (txid, from_account, to_account, amount_cents, currency, credit_currency, credit_cents, fx_rate,
                       purpose, reference, idempotency_key, requested_by, kind, state, payload_hash, phases)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'PREPARING',%s,%s)
                   ON CONFLICT (idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING RETURNING txid""",
                (txid, src, dst, amount, src_ccy, dst_ccy, credit, rate, purpose, reference, idem, user, kind, payload_hash, phases),
            )
            inserted = cur.fetchone() is not None
        conn.commit()
    return inserted


def _update_decision(settings, txid, **fields) -> None:
    if "phases" in fields and isinstance(fields["phases"], dict):
        fields["phases"] = dump_phases(fields["phases"])
    sets, values = [], []
    for key in ("state", "phases", "legacy_status", "dfs_status", "error"):
        if key in fields:
            sets.append(f"{key} = %s")
            values.append(fields[key])
    if not sets:
        return
    sets.append("updated_at = now()")
    values.append(txid)
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(f"UPDATE decisions SET {', '.join(sets)} WHERE txid = %s", values)
        conn.commit()


def _merge_phases(settings, txid, extra: dict) -> dict:
    row = _load_decision(settings, txid)
    phases = load_phases(row["phases"]) if row else {}
    phases.update({k: v for k, v in extra.items() if v is not None})
    return phases


def _load_decision(settings, txid: str):
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT {DECISION_COLS} FROM decisions WHERE txid = %s", (txid,))
            row = cur.fetchone()
        conn.commit()
    return row


def _load_decision_by_key(settings, key: str | None):
    if not key:
        return None
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT {DECISION_COLS} FROM decisions WHERE idempotency_key = %s", (key,))
            row = cur.fetchone()
        conn.commit()
    return row


def _result(settings, txid: str, state: str, error: str | None = None) -> dict:
    row = _load_decision(settings, txid)
    public = _public_tx(row) if row else {"txid": txid, "state": state, "error": error}
    if error and not public.get("error"):
        public["error"] = error
    public["state"] = public.get("state") or state
    return {"transaction": public, "state": public["state"], "error": public.get("error")}


def _public_tx(row: dict) -> dict:
    created = row["created_at"]
    ccy = row.get("currency") or "USD"
    cc = row.get("credit_currency") or ccy
    credit = int(row["credit_cents"]) if row.get("credit_cents") is not None else int(row["amount_cents"])
    return {
        "txid": row["txid"], "from_account": row["from_account"], "to_account": row["to_account"],
        "amount_cents": int(row["amount_cents"]), "amount_display": format_money(int(row["amount_cents"]), ccy), "currency": ccy,
        "credit_cents": credit, "credit_display": format_money(credit, cc), "credit_currency": cc, "fx_rate": row.get("fx_rate"),
        "purpose": row.get("purpose") or "transfer", "reference": row.get("reference"), "requested_by": row.get("requested_by"),
        "kind": row["kind"], "state": row["state"], "payload_hash": row["payload_hash"], "phases": load_phases(row["phases"]),
        "legacy_status": row.get("legacy_status"), "dfs_status": row.get("dfs_status"), "error": row.get("error"),
        "created_at": created.isoformat() if hasattr(created, "isoformat") else str(created),
    }


# ====================== utilitários ======================

def _rates(settings: Settings) -> dict:
    with connect(settings.database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT currency, per_usd FROM fx_rates")
            rows = cur.fetchall()
        conn.commit()
    return {r["currency"]: r["per_usd"] for r in rows}


def _probe_legacy(settings: Settings) -> dict:
    url = settings.legacy_url.rstrip("/") + "/legacy/health"
    try:
        with httpx.Client(verify=settings.ca_file, timeout=2.0) as client:
            response = client.get(url)
        return {"status": "online" if response.status_code == 200 else "degraded", "url": settings.legacy_url, "detail": response.json()}
    except Exception as exc:
        return {"status": "offline", "url": settings.legacy_url, "detail": {"error": str(exc)[:120]}}


def _safe_dfs(settings: Settings) -> dict:
    try:
        return describe(settings.dfs_path)
    except Exception as exc:
        return {"path": settings.dfs_path, "nfs_mounted": False, "fs_type": "erro", "label": str(exc), "writable": False, "audit_files": []}


def _tx_counts(history: list[dict]) -> dict:
    committed = [r for r in history if r["state"] == "COMMITTED"]
    return {"committed": len(committed), "aborted": sum(1 for r in history if r["state"] == "ABORTED"),
            "pending": sum(1 for r in history if r["state"] not in ("COMMITTED", "ABORTED")),
            "twopc": sum(1 for r in committed if r["kind"] == "twopc"), "local": sum(1 for r in committed if r["kind"] == "local")}


def _region(account_id: str) -> str:
    try:
        return region_of(account_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _new_txid() -> str:
    return f"TX-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3).upper()}"
