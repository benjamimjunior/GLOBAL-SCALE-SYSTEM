"""Monitorização, eleição de líder por região e failover automático.

Cada região tem dois nós (réplicas). O coordenador sonda /health de todos os nós de 1 em 1 s.
Se o líder de uma região deixar de responder e o par estiver utilizável, o par é promovido
automaticamente (sem intervenção humana) e a mudança fica registada em `cluster_events`.
Quando um nó volta, o coordenador dispara /repl/sync nesse nó (anti-entropia).
"""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import httpx

from gss.db import connect
from gss.security import issue_token, sha256_payload, verify_digest
from gss.seed import NODE_IDS, REGION_ORDER, REGIONS
from gss.settings import Settings

log = logging.getLogger("gss.cluster")
USABLE = ("online", "syncing")


class NodeUnreachable(RuntimeError):
    """Falha de transporte/5xx: o nó não respondeu; é seguro tentar a réplica."""


class Cluster:
    def __init__(self, settings: Settings):
        self.s = settings
        self.lock = threading.RLock()
        self.nodes = {n: {"status": "unknown", "latency_ms": None, "detail": {}, "error": None, "since": time.time(), "failed_over_from": False} for n in NODE_IDS}
        self.leaders = {r: REGIONS[r]["nodes"][0] for r in REGION_ORDER}
        self.epochs = {r: 1 for r in REGION_ORDER}
        self.desired = {n: "up" for n in NODE_IDS}
        self.pool = ThreadPoolExecutor(max_workers=8)
        self.syncing: set[str] = set()
        self._load()

    # ---------- persistência ----------
    def _load(self) -> None:
        try:
            with connect(self.s.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT region, node_id, epoch FROM region_leader")
                    for row in cur.fetchall():
                        self.leaders[row["region"]] = row["node_id"]
                        self.epochs[row["region"]] = int(row["epoch"])
                    cur.execute("SELECT node_id, desired FROM node_control")
                    for row in cur.fetchall():
                        self.desired[row["node_id"]] = row["desired"]
                conn.commit()
        except Exception:
            log.exception("estado do cluster não carregado")

    def set_desired(self, node_id: str, desired: str) -> None:
        with self.lock:
            self.desired[node_id] = desired
        with connect(self.s.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO node_control (node_id, desired) VALUES (%s,%s) ON CONFLICT (node_id) DO UPDATE SET desired=EXCLUDED.desired",
                    (node_id, desired),
                )
            conn.commit()

    def event(self, kind: str, message: str, level: str = "info", region: str | None = None, node_id: str | None = None) -> None:
        log.info("[%s] %s", kind, message)
        try:
            with connect(self.s.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO cluster_events (level, region, node_id, kind, message) VALUES (%s,%s,%s,%s,%s)",
                        (level, region, node_id, kind, message),
                    )
                conn.commit()
        except Exception:
            log.exception("evento não gravado")

    # ---------- sondagem ----------
    def admin_token(self) -> str:
        return issue_token("coordinator", "admin", "Coordenador", self.s.jwt_secret, ttl_hours=0.25)

    def _probe(self, node_id: str) -> tuple[str, dict]:
        started = time.time()
        try:
            with httpx.Client(verify=self.s.ca_file, timeout=1.5) as client:
                r = client.get(self.s.url_of(node_id) + "/health")
            latency = int((time.time() - started) * 1000)
            if r.status_code == 503:
                return "failed", {"latency_ms": latency, "error": "falha simulada (503)", "detail": {}}
            body = r.json()
            if r.status_code != 200 or not body.get("database"):
                return "degraded", {"latency_ms": latency, "error": body.get("detail"), "detail": body}
            status = "online" if body.get("sync_state") == "in_sync" else "syncing"
            if body.get("fault", {}).get("mode") == "slow":
                status = status
            return status, {"latency_ms": latency, "error": None, "detail": body}
        except Exception as exc:
            return "offline", {"latency_ms": None, "error": str(exc)[:160], "detail": {}}

    def probe_all(self) -> None:
        results = dict(zip(NODE_IDS, self.pool.map(self._probe, NODE_IDS)))
        for node_id, (status, info) in results.items():
            self._apply_status(node_id, status, info)
        self.evaluate()

    def _apply_status(self, node_id: str, status: str, info: dict) -> None:
        region = node_id.split("-")[1].upper()
        with self.lock:
            prev = self.nodes[node_id]["status"]
            if status == "offline" and self.desired.get(node_id) == "down":
                status = "stopped"
            self.nodes[node_id].update(status=status, latency_ms=info["latency_ms"], detail=info["detail"], error=info["error"])
            if prev != status:
                self.nodes[node_id]["since"] = time.time()
        if prev == status:
            return
        if prev == "unknown":
            return
        if status in ("offline", "failed", "stopped", "degraded") and prev in USABLE:
            self.event("NODE_DOWN", f"{node_id} ({region}) ficou {status}", "error", region, node_id)
        elif status in USABLE and prev not in USABLE:
            self.event("NODE_UP", f"{node_id} ({region}) voltou a responder; a sincronizar com o par", "success", region, node_id)
            self._start_sync(node_id)
        elif status == "online" and prev == "syncing":
            d = self.nodes[node_id]["detail"]
            self.event("NODE_SYNCED", f"{node_id} sincronizado ({d.get('total_synced_ops', 0)} operações replicadas desde o arranque; outbox {d.get('outbox_pending', 0)})", "success", region, node_id)

    def _start_sync(self, node_id: str) -> None:
        if node_id in self.syncing:
            return
        self.syncing.add(node_id)

        def work() -> None:
            try:
                time.sleep(0.5)
                payload = {}
                with httpx.Client(verify=self.s.ca_file, timeout=15.0) as client:
                    r = client.post(
                        self.s.url_of(node_id) + "/repl/sync",
                        json={"payload": payload, "sha256": sha256_payload(payload)},
                        headers={"Authorization": "Bearer " + self.admin_token()},
                    )
                body = r.json().get("payload", {}) if r.status_code == 200 else {"error": r.text[:120]}
                region = node_id.split("-")[1].upper()
                if body.get("ok"):
                    self.event("SYNC_DONE", f"{node_id}: anti-entropia concluída (recebidas {body.get('applied_here', 0)}, enviadas {body.get('pushed', 0)}, outbox {body.get('flushed', 0)})", "success", region, node_id)
                else:
                    self.event("SYNC_RETRY", f"{node_id}: sincronização pendente ({body.get('error') or body.get('skipped')})", "warn", region, node_id)
            except Exception as exc:
                log.warning("sync %s: %s", node_id, exc)
            finally:
                self.syncing.discard(node_id)

        threading.Thread(target=work, daemon=True).start()

    # ---------- eleição / failover ----------
    def evaluate(self) -> None:
        for region in REGION_ORDER:
            with self.lock:
                leader = self.leaders[region]
                others = [n for n in REGIONS[region]["nodes"] if n != leader]
                lead_ok = self.nodes[leader]["status"] in USABLE
                lead_unknown = self.nodes[leader]["status"] == "unknown"
                candidates = [n for n in others if self.nodes[n]["status"] == "online"] or [n for n in others if self.nodes[n]["status"] in USABLE]
                if lead_ok or lead_unknown or not candidates:
                    continue
                new = candidates[0]
                self.leaders[region] = new
                self.epochs[region] += 1
                epoch = self.epochs[region]
                self.nodes[leader]["failed_over_from"] = True
            try:
                with connect(self.s.database_url) as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """INSERT INTO region_leader (region, node_id, epoch) VALUES (%s,%s,%s)
                               ON CONFLICT (region) DO UPDATE SET node_id=EXCLUDED.node_id, epoch=EXCLUDED.epoch, updated_at=now()""",
                            (region, new, epoch),
                        )
                    conn.commit()
            except Exception:
                log.exception("líder não persistido")
            self.event("FAILOVER", f"Failover automático em {region}: {leader} → {new} (época {epoch})", "warn", region, new)

    def mark_down(self, node_id: str, reason: str) -> None:
        with self.lock:
            if self.nodes[node_id]["status"] in USABLE:
                self.nodes[node_id].update(status="offline", error=reason[:160])
        self.event("NODE_DOWN", f"{node_id} inacessível durante um pedido ({reason[:90]}); a promover réplica", "error", node_id.split("-")[1].upper(), node_id)
        self.evaluate()

    def candidates(self, region: str) -> list[str]:
        with self.lock:
            leader = self.leaders[region]
            others = [n for n in REGIONS[region]["nodes"] if n != leader]
            order = [leader] + others
            usable = [n for n in order if self.nodes[n]["status"] in USABLE]
            return usable

    def available(self, region: str) -> bool:
        return bool(self.candidates(region))

    # ---------- vista ----------
    def snapshot(self) -> list[dict]:
        out = []
        with self.lock:
            for region in REGION_ORDER:
                cfg = REGIONS[region]
                nodes = []
                for n in cfg["nodes"]:
                    st = self.nodes[n]
                    d = st["detail"] or {}
                    nodes.append({
                        "id": n, "status": st["status"], "role": "leader" if self.leaders[region] == n else "standby",
                        "latency_ms": st["latency_ms"], "error": st["error"], "url": self.s.url_of(n),
                        "desired": self.desired.get(n, "up"), "since": datetime.fromtimestamp(st["since"], timezone.utc).isoformat(),
                        "fault": d.get("fault", {"mode": "none"}), "sync_state": d.get("sync_state"),
                        "outbox_pending": d.get("outbox_pending"), "last_sync_at": d.get("last_sync_at"),
                        "total_synced_ops": d.get("total_synced_ops"), "accounts": d.get("accounts"),
                        "uptime_s": d.get("uptime_s"), "dfs": d.get("dfs_info", {}).get("label"),
                    })
                out.append({"region": region, "name": cfg["name"], "currency": cfg["currency"], "leader": self.leaders[region],
                            "epoch": self.epochs[region], "available": any(x["status"] in USABLE for x in nodes), "nodes": nodes})
        return out

    def start(self) -> None:
        def loop() -> None:
            while True:
                try:
                    self.probe_all()
                except Exception:
                    log.exception("monitor")
                time.sleep(1.0)

        threading.Thread(target=loop, name="cluster-monitor", daemon=True).start()
