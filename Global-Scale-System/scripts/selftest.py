#!/usr/bin/env python3
"""Cenários de aceitação contra a plataforma EM EXECUÇÃO (run_local.py ou Docker Compose).

Tudo é feito pela API pública do coordenador (a mesma que o dashboard usa), incluindo
desligar/matar/ligar nós. Escreve docs/evidencias/teste-cenarios.log e resultados.json.
Uso:  python scripts/selftest.py
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))
from gss.security import sha256_payload  # noqa: E402

BASE = os.environ.get("GSS_BASE", "http://127.0.0.1:8080")
OUT = ROOT / "docs" / "evidencias"
LINES: list[str] = []
RESULTS: list[dict] = []
CLIENT = httpx.Client(base_url=BASE, timeout=40.0, trust_env=False)
TOKEN = ""


def say(msg: str) -> None:
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    LINES.append(line)


def api(method: str, path: str, body=None, token: str | None = None, ok=(200,)):
    r = CLIENT.request(method, path, json=body, headers={"Authorization": "Bearer " + (token or TOKEN)} if (token or TOKEN) else {})
    try:
        data = r.json()
    except Exception:
        data = {"raw": r.text}
    if ok and r.status_code not in ok:
        raise AssertionError(f"{method} {path} -> {r.status_code} {data}")
    return r.status_code, data


def pay(src: str, dst: str, amount: str, purpose="transfer", key: str | None = None, ref: str = "selftest", ok=(200, 503)):
    payload = {"from_account": src, "to_account": dst, "amount": amount, "purpose": purpose, "reference": ref,
               "idempotency_key": key or str(uuid.uuid4())}
    return api("POST", "/api/transfers", {"payload": payload, "sha256": sha256_payload(payload)}, ok=ok)


def balances() -> dict:
    _, d = api("GET", "/api/accounts")
    return {a["id"]: a["balance_cents"] for a in d["accounts"]}


def nodes() -> dict:
    _, d = api("GET", "/api/nodes")
    return {n["id"]: n for r in d["regions"] for n in r["nodes"]} | {"_regions": {r["region"]: r for r in d["regions"]}}


def wait_for(cond, what: str, timeout: float = 40.0, every: float = 0.5):
    end = time.time() + timeout
    while time.time() < end:
        try:
            v = cond()
            if v:
                return v
        except Exception:
            pass
        time.sleep(every)
    raise AssertionError(f"timeout à espera de: {what}")


def check(name: str, passed: bool, detail: str = "") -> None:
    RESULTS.append({"scenario": name, "passed": bool(passed), "detail": detail})
    say(f"{'PASS' if passed else 'FAIL'}  {name}  {detail}")


def consistent(label: str):
    _, rec = api("GET", "/api/reconcile")
    bad = [r for r in rec["regions"] if not r["consistent"]]
    check(f"Consistência ({label})", rec["consistent"], f"transacções COMMITTED={rec['committed_transactions']}, pendentes={rec['pending_transactions']}, regiões inconsistentes={[r['region'] for r in bad]}")
    return rec


def main() -> int:
    global TOKEN
    say("=== GLOBAL-SCALE SYSTEM — cenários de aceitação ===")
    _, d = api("POST", "/api/auth/login", {"username": "admin", "password": "Admin#2026"}, token="")
    TOKEN = d["access_token"]
    wait_for(lambda: all(r["available"] for r in nodes()["_regions"].values()), "4 regiões disponíveis", 60)
    api("POST", "/api/admin/reset")
    wait_for(lambda: all(nodes()[n]["status"] == "online" for n in ("node-eu-1", "node-eu-2", "node-af-1", "node-af-2", "node-as-1", "node-am-1")), "todos os nós online/in_sync", 40)
    n = nodes()
    check("S1 Topologia: 4 regiões × 2 nós online", all(n[x]["status"] == "online" for x in n if x != "_regions"), f"líderes={ {r: v['leader'] for r, v in n['_regions'].items()} }")

    # S2 pagamento local
    b0 = balances()
    code, r = pay("EU-1001", "EU-9001", "100.00", purpose="payment", ref="Compra loja")
    b1 = balances()
    check("S2 Pagamento local EU→EU (ACID)", r["state"] == "COMMITTED" and b1["EU-1001"] == b0["EU-1001"] - 10000 and b1["EU-9001"] == b0["EU-9001"] + 10000, r["transaction"]["txid"])

    # S3 transferência entre regiões e moedas (2PC + FX)
    code, r = pay("EU-1001", "AF-3001", "50.00", ref="EUR→MZN")
    b2 = balances()
    tx = r["transaction"]
    check("S3 2PC EU(EUR)→AF(MZN) com conversão", r["state"] == "COMMITTED" and b2["AF-3001"] - b1["AF-3001"] == tx["credit_cents"] and b2["EU-1001"] == b1["EU-1001"] - 5000,
          f"débito {tx['amount_display']} → crédito {tx['credit_display']} @ {tx['fx_rate']}; legado={tx['legacy_status']} ({tx['phases'].get('legacy_format')})")
    code, r = pay("AM-2001", "AS-4001", "20.00", purpose="payment", ref="USD→CNY JSON")
    check("S3b 2PC AM(USD)→AS(CNY) pagamento (legado via JSON)", r["state"] == "COMMITTED" and r["transaction"]["legacy_status"] == "ACK", f"{r['transaction']['credit_display']} legado={r['transaction']['legacy_status']}/{r['transaction']['phases'].get('legacy_format')}")

    # S4 idempotência
    key = str(uuid.uuid4())
    b_before = balances()
    with ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda _: pay("AM-2002", "EU-1002", "10.00", key=key), range(8)))
    txids = {x[1]["transaction"]["txid"] for x in res}
    b_after = balances()
    check("S4 Idempotência: 8 pedidos simultâneos com a mesma chave → 1 só movimento", len(txids) == 1 and b_before["AM-2002"] - b_after["AM-2002"] == 1000,
          f"txids distintos={len(txids)}, duplicados sinalizados={sum(1 for x in res if x[1].get('duplicate'))}")

    # S5 saldo insuficiente
    code, r = pay("AM-2002", "EU-1002", "99999999.00")
    check("S5 Saldo insuficiente → ABORTED sem alterar saldos", r["state"] == "ABORTED" and balances()["AM-2002"] == b_after["AM-2002"], r.get("error") or "")

    # S6 segurança
    payload = {"from_account": "EU-1001", "to_account": "EU-1002", "amount": "1.00"}
    sc, _ = api("POST", "/api/transfers", {"payload": payload, "sha256": "0" * 64}, ok=())
    check("S6a SHA-256 adulterado é recusado (422)", sc == 422)
    sc, _ = api("GET", "/api/accounts", token="token.invalido.x", ok=())
    check("S6b JWT inválido recusado pelo coordenador (401)", sc == 401)
    _, aud = api("POST", "/api/auth/login", {"username": "auditor", "password": "Auditor#2026"}, token="")
    sc, _ = api("POST", "/api/transfers", {"payload": {**payload, "idempotency_key": "x"}, "sha256": sha256_payload({**payload, "idempotency_key": "x"})}, token=aud["access_token"], ok=())
    check("S6c Perfil auditor não pode movimentar (403)", sc == 403)
    nd = httpx.Client(verify=str(ROOT / "certs" / "ca.crt"), trust_env=False)
    nu = nodes()["node-eu-1"]["url"]
    check("S6d Nó valida o JWT por si (401 sem token) sobre TLS", nd.get(nu + "/accounts").status_code == 401, nu)

    # S7 falha do líder durante pagamentos
    leader = nodes()["_regions"]["EU"]["leader"]
    standby = [x for x in ("node-eu-1", "node-eu-2") if x != leader][0]
    say(f"--- S7: a matar o líder EU {leader} (crash SIGKILL) a meio de uma rajada de pagamentos ---")
    b_start = balances()
    plan = [("EU-1003", "AF-3002", "5.00"), ("EU-1001", "EU-9001", "7.00"), ("AS-4003", "EU-1002", "30.00"), ("EU-1003", "AM-2003", "9.00")] * 8

    def one(i):
        if i == 6:
            api("POST", f"/api/admin/nodes/{leader}/kill")
        s, d, a = plan[i]
        return pay(s, d, a, purpose="payment" if i % 2 else "transfer", ref=f"burst-{i}")

    with ThreadPoolExecutor(6) as ex:
        out = list(ex.map(one, range(len(plan))))
    # a recuperação automática conclui o que ficou a meio
    wait_for(lambda: api("GET", "/api/reconcile")[1]["pending_transactions"] == 0, "transacções pendentes resolvidas pela recuperação", 90, 1.0)
    states = [o[1]["state"] if "state" in o[1] else o[1].get("detail", {}).get("state") for o in out]
    _, txs = api("GET", "/api/transactions")
    burst = [t for t in txs["transactions"] if (t.get("reference") or "").startswith("burst-")]
    final = {}
    for t in burst:
        final[t["state"]] = final.get(t["state"], 0) + 1
    nn = nodes()
    check("S7a Failover automático sem intervenção", nn["_regions"]["EU"]["leader"] == standby and nn[leader]["status"] in ("offline", "stopped"),
          f"líder agora={nn['_regions']['EU']['leader']} (época {nn['_regions']['EU']['epoch']}); {leader}={nn[leader]['status']}")
    check("S7b Pagamentos continuaram durante a queda (nenhum pedido perdido)", len(burst) == len(plan) and final.get("COMMITTED", 0) + final.get("ABORTED", 0) == len(plan),
          f"pedidos={len(plan)}, estados finais={final}")
    rec = consistent("após queda do líder")
    api("POST", "/api/admin/nodes/" + leader + "/start")  # volta já para o S8

    # S8 recuperação / sincronização
    say(f"--- S8: religar {leader} (esteve em baixo durante os pagamentos) e observar a sincronização ---")
    wait_for(lambda: nodes()[leader]["status"] in ("online", "syncing"), f"{leader} voltou", 40)
    wait_for(lambda: nodes()[leader]["status"] == "online" and (nodes()[leader]["outbox_pending"] or 0) == 0, f"{leader} in_sync", 60)
    nn = nodes()
    check("S8a Nó recuperado sincronizou (in_sync, outbox vazio)", nn[leader]["status"] == "online", f"ops sincronizadas={nn[leader]['total_synced_ops']}, role={nn[leader]['role']}")
    consistent("após recuperação do nó (réplicas idênticas)")

    # S9 queda de nó AF por injecção de falha + pagamento
    f_leader = nodes()["_regions"]["AF"]["leader"]
    api("POST", f"/api/admin/nodes/{f_leader}/fail")
    wait_for(lambda: nodes()["_regions"]["AF"]["leader"] != f_leader, "failover AF", 20)
    code, r = pay("AF-3003", "AS-4002", "1000.00", ref="durante falha AF")
    check("S9 Falha simulada (injecção) em AF → failover e pagamento AF→AS concluído", r["state"] == "COMMITTED", f"{f_leader} falhou; líder={nodes()['_regions']['AF']['leader']}; {r['transaction']['amount_display']}→{r['transaction']['credit_display']}; débito servido por {r['transaction']['phases'].get('debit_node')}")
    api("POST", f"/api/admin/nodes/{f_leader}/heal")
    wait_for(lambda: nodes()[f_leader]["status"] == "online" and (nodes()[f_leader]["outbox_pending"] or 0) == 0, f"{f_leader} sincronizado após heal", 60)
    consistent("após heal de AF")

    # S10 região inteira em baixo
    a1, a2 = "node-as-1", "node-as-2"
    api("POST", f"/api/admin/nodes/{a1}/stop"); api("POST", f"/api/admin/nodes/{a2}/stop")
    wait_for(lambda: not nodes()["_regions"]["AS"]["available"], "AS indisponível", 20)
    bb = balances_safe = {k: v for k, v in balances().items() if not k.startswith("AS-")}
    code, r = pay("EU-1002", "AS-4001", "10.00", ref="região AS parada")
    after = {k: v for k, v in balances().items() if not k.startswith("AS-")}
    check("S10 Região AS totalmente em baixo → pagamento recusado sem mexer em saldos", r["state"] == "ABORTED" and bb == after, r.get("error") or "")
    api("POST", f"/api/admin/nodes/{a1}/start"); api("POST", f"/api/admin/nodes/{a2}/start")
    wait_for(lambda: all(nodes()[x]["status"] == "online" for x in (a1, a2)), "AS de volta", 60)
    code, r = pay("EU-1002", "AS-4001", "10.00", ref="AS recuperada")
    check("S10b Região AS recuperada aceita pagamentos", r["state"] == "COMMITTED")
    consistent("final")

    # S11 legado
    _, lg = api("GET", "/api/legacy/transfers")
    check("S11 Módulo bancário legado (Java) registou notificações JSON/XML", len(lg.get("transfers", [])) >= 2 and lg.get("language") == "java", f"{len(lg.get('transfers', []))} registos")

    _, ev = api("GET", "/api/events?limit=40")
    say("--- últimos eventos do cluster ---")
    for e in reversed(ev["events"][:25]):
        say(f"  {e['ts'][11:19]} [{e['kind']}] {e['message']}")
    passed = sum(1 for x in RESULTS if x["passed"])
    say(f"=== RESULTADO: {passed}/{len(RESULTS)} cenários verificados ===")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "teste-cenarios.log").write_text("\n".join(LINES) + "\n", encoding="utf-8")
    (OUT / "resultados.json").write_text(json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(), "passed": passed, "total": len(RESULTS), "results": RESULTS}, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
