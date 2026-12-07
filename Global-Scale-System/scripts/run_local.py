#!/usr/bin/env python3
"""Supervisor local: PostgreSQL (5 clusters), banco legado Java, 8 nós Python e o coordenador.

Sem Docker. Os botões Ligar/Desligar/Crash do dashboard escrevem ficheiros em var/run que
este supervisor consome (SIGTERM / SIGKILL / relançar o processo): é controlo real de processos.
Se for executado como root, o PostgreSQL é lançado como o utilizador `postgres`.
"""

from __future__ import annotations

import glob
import os
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import time
from urllib.parse import quote
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))
from gss.seed import NODE_IDS, REGION_ORDER, REGIONS  # noqa: E402

VAR = Path(os.environ.get("GSS_VAR", ROOT / "var"))
CERTS = ROOT / "certs"
RUN = VAR / "run"
DFS = VAR / "dfs"
PASSWORD = "gss-lab-2026"
JWT = os.environ.get("JWT_SECRET", "lab-only-jwt-secret-change-me")
LEGACY_PORT = 8110

CLUSTERS = {"eu": 5441, "am": 5442, "af": 5443, "as": 5444, "coord": 5435}
CHILDREN: dict[str, subprocess.Popen] = {}
STOP = False


def log(message: str) -> None:
    print(f"[gss] {message}", flush=True)


def find_pg_bin() -> Path:
    if os.environ.get("PG_BIN"):
        return Path(os.environ["PG_BIN"])
    for pattern in ("/opt/pgsql/bin", "/usr/lib/postgresql/*/bin", "/usr/local/pgsql/bin", "/opt/homebrew/opt/postgresql*/bin"):
        for hit in sorted(glob.glob(pattern), reverse=True):
            if (Path(hit) / "initdb").exists():
                return Path(hit)
    found = shutil.which("initdb")
    return Path(found).parent if found else Path("/opt/pgsql/bin")


PG_BIN = find_pg_bin()
PG_USER = None
if hasattr(os, "geteuid") and os.geteuid() == 0:
    try:
        PG_USER = pwd.getpwnam("postgres")
    except KeyError:
        raise SystemExit("executar como root exige o utilizador 'postgres' (ou execute como utilizador normal)")


def demote():
    if PG_USER is not None:
        def _f():
            os.setgid(PG_USER.pw_gid)
            os.setuid(PG_USER.pw_uid)
        return _f
    return None


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = str(PG_BIN.parent / "lib") + os.pathsep + env.get("LD_LIBRARY_PATH", "")
    if PG_USER is not None:
        env["HOME"] = PG_USER.pw_dir
    return subprocess.run(cmd, check=True, env=env, preexec_fn=demote(), cwd="/tmp", **kwargs)


def dsn(cluster: str, dbname: str = "gss") -> str:
    return (f"postgresql://gss:{PASSWORD}@127.0.0.1:{CLUSTERS[cluster]}/{dbname}"
            f"?sslmode=verify-full&sslrootcert={quote(str(CERTS / 'ca.crt'))}")


def wait_port(port: int, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as sock:
            sock.settimeout(0.4)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.2)
    raise RuntimeError(f"porta {port} não abriu")


def ensure_certs() -> None:
    script = ROOT / "scripts" / "generate_certs.sh"
    subprocess.run(["sh", str(script)], check=True)


def chown_tree(path: Path) -> None:
    if PG_USER is not None:
        subprocess.run(["chown", "-R", f"{PG_USER.pw_uid}:{PG_USER.pw_gid}", str(path)], check=True)


def write_cluster_config(name: str, port: int) -> Path:
    data = VAR / "pg" / name
    data.parent.mkdir(parents=True, exist_ok=True)
    cert = "postgres-coord" if name == "coord" else f"postgres-{name}-1"
    if PG_USER is not None:
        os.chmod(VAR, 0o755)
        os.chmod(data.parent, 0o755)
    if not (data / "PG_VERSION").exists():
        data.mkdir(parents=True, exist_ok=True)
        chown_tree(data)
        log(f"initdb {name}")
        run([str(PG_BIN / "initdb"), "-D", str(data), "-U", "gss", "--auth-local=trust",
             "--auth-host=trust", "--encoding=UTF8", "--no-instructions"], stdout=subprocess.DEVNULL)
    shutil.copy(CERTS / f"{cert}.crt", data / "server.crt")
    shutil.copy(CERTS / f"{cert}.key", data / "server.key")
    shutil.copy(CERTS / "ca.crt", data / "ca.crt")
    (data / "postgresql.conf").write_text("\n".join([
        "listen_addresses = '127.0.0.1'", f"port = {port}", "unix_socket_directories = '/tmp'",
        "ssl = on", "ssl_cert_file = 'server.crt'", "ssl_key_file = 'server.key'", "ssl_ca_file = 'ca.crt'",
        "password_encryption = 'scram-sha-256'", "shared_buffers = '16MB'", "max_connections = 60",
        "fsync = on", "synchronous_commit = on", ""]), encoding="utf-8")
    (data / "pg_hba.conf").write_text((ROOT / "docker" / "pg_hba.conf").read_text(encoding="utf-8"), encoding="utf-8")
    chown_tree(data)
    os.chmod(data / "server.key", 0o600)
    return data


def pg_running(data: Path) -> bool:
    try:
        return run([str(PG_BIN / "pg_ctl"), "-D", str(data), "status"], capture_output=True).returncode == 0
    except subprocess.CalledProcessError:
        return False


def ensure_postgres() -> None:
    if not (PG_BIN / "initdb").exists():
        raise SystemExit(f"PostgreSQL não encontrado em {PG_BIN}. Defina PG_BIN ou use Docker Compose.")
    import psycopg

    for name, port in CLUSTERS.items():
        data = write_cluster_config(name, port)
        if not pg_running(data):
            log(f"pg_ctl start {name}:{port}")
            logf = VAR / f"pg-{name}.log"
            logf.touch()
            chown_tree(logf)
            run([str(PG_BIN / "pg_ctl"), "-D", str(data), "-l", str(logf), "-w", "-t", "40", "start"], stdout=subprocess.DEVNULL)
        dbs = ["gss"] if name == "coord" else ["gss_1", "gss_2"]
        admin = psycopg.connect(host="/tmp", port=port, user="gss", dbname="postgres", autocommit=True)
        with admin.cursor() as cur:
            for db in dbs:
                cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db,))
                if cur.fetchone() is None:
                    cur.execute(f'CREATE DATABASE "{db}"')
            cur.execute(f"ALTER USER gss WITH PASSWORD '{PASSWORD}'")
        admin.close()
        for db in dbs:
            psycopg.connect(dsn(name, db)).close()
        log(f"PostgreSQL {name}:{port} com TLS verify-full ({', '.join(dbs)})")


def base_env() -> dict:
    env = os.environ.copy()
    env.update({
        "PYTHONPATH": str(ROOT / "services"), "JWT_SECRET": JWT, "CA_FILE": str(CERTS / "ca.crt"),
        "DFS_PATH": str(DFS), "GSS_RUN_DIR": str(RUN), "CONTROL_MODE": "local", "PYTHONUNBUFFERED": "1",
        "NODE_URLS": ",".join(f"{n}=https://127.0.0.1:{node_port(n)}" for n in NODE_IDS),
        "LEGACY_URL": f"https://127.0.0.1:{LEGACY_PORT}",
    })
    return env


def node_port(node_id: str) -> int:
    region = node_id.split("-")[1].upper()
    return REGIONS[region]["port"] + (int(node_id[-1]) - 1)


def spawn(name: str, env: dict) -> None:
    log_path = VAR / "logs" / f"{name}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(log_path, "ab", buffering=0)
    proc = subprocess.Popen([sys.executable, "-m", "gss"], env=env, cwd=str(ROOT), stdout=handle, stderr=subprocess.STDOUT)
    CHILDREN[name] = proc
    (RUN / f"{name}.pid").write_text(str(proc.pid), encoding="utf-8")


def start_legacy() -> None:
    out = VAR / "legacy-classes"
    src = ROOT / "legacy-bank" / "src" / "mz" / "isutc" / "gss" / "legacy" / "LegacyBank.java"
    if not (out / "mz" / "isutc" / "gss" / "legacy" / "LegacyBank.class").exists():
        out.mkdir(parents=True, exist_ok=True)
        subprocess.run(["javac", "-encoding", "UTF-8", "-d", str(out), str(src)], check=True)
    env = os.environ.copy()
    env.update({"LEGACY_PORT": str(LEGACY_PORT), "LEGACY_P12": str(CERTS / "legacy-bank.p12"),
                "LEGACY_P12_PASSWORD": "gss-lab", "LEGACY_DATA": str(VAR / "legacy" / "transfers.log")})
    (VAR / "legacy").mkdir(parents=True, exist_ok=True)
    (VAR / "logs").mkdir(parents=True, exist_ok=True)
    handle = open(VAR / "logs" / "legacy.log", "ab", buffering=0)
    CHILDREN["legacy"] = subprocess.Popen(["java", "-cp", str(out), "mz.isutc.gss.legacy.LegacyBank"], env=env, stdout=handle, stderr=subprocess.STDOUT)


def node_env(node_id: str) -> dict:
    region = node_id.split("-")[1]
    env = base_env()
    env.update({"GSS_ROLE": "node", "NODE_ID": node_id, "HTTPS_PORT": str(node_port(node_id)),
                "DATABASE_URL": dsn(region, f"gss_{node_id[-1]}"),
                "CERT_FILE": str(CERTS / f"node-{region}-{node_id[-1]}.crt"), "KEY_FILE": str(CERTS / f"node-{region}-{node_id[-1]}.key")})
    return env


def coord_env() -> dict:
    env = base_env()
    env.update({"GSS_ROLE": "coordinator", "HTTP_PORT": os.environ.get("HTTP_PORT", "8080"), "HTTPS_PORT": "8443",
                "DATABASE_URL": dsn("coord"), "CERT_FILE": str(CERTS / "coordinator.crt"), "KEY_FILE": str(CERTS / "coordinator.key")})
    return env


def start_named(name: str) -> None:
    if (RUN / f"{name}.down").exists():
        return
    proc = CHILDREN.get(name)
    if proc is not None and proc.poll() is None:
        return
    if name == "legacy":
        start_legacy()
    elif name == "coordinator":
        spawn(name, coord_env())
    elif name in NODE_IDS:
        spawn(name, node_env(name))
    else:
        raise RuntimeError(name)


def stop_named(name: str, sig=signal.SIGTERM) -> None:
    (RUN / f"{name}.down").write_text("down\n", encoding="utf-8")
    proc = CHILDREN.get(name)
    if proc is not None and proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
    log(f"processo {name} terminado ({sig.name})")


def consume_commands() -> None:
    for node_id in NODE_IDS:
        for action in ("stop", "kill", "start"):
            f = RUN / f"{action}-{node_id}"
            if not f.exists():
                continue
            f.unlink(missing_ok=True)
            if action == "start":
                (RUN / f"{node_id}.down").unlink(missing_ok=True)
                start_named(node_id)
                log(f"processo {node_id} ligado")
            else:
                stop_named(node_id, signal.SIGTERM if action == "stop" else signal.SIGKILL)


def shutdown(*_args) -> None:
    global STOP
    STOP = True
    for proc in list(CHILDREN.values()):
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
    for name in CLUSTERS:
        data = VAR / "pg" / name
        if (data / "PG_VERSION").exists():
            try:
                run([str(PG_BIN / "pg_ctl"), "-D", str(data), "-m", "fast", "stop"], stdout=subprocess.DEVNULL)
            except Exception:
                pass


def main() -> None:
    os.chdir(ROOT)
    for d in (VAR, RUN, DFS / "audit" / "nodes", DFS / "reports"):
        d.mkdir(parents=True, exist_ok=True)
    for stale in RUN.glob("*"):
        stale.unlink()
    ensure_certs()
    ensure_postgres()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    names = ["legacy", *NODE_IDS, "coordinator"]
    for name in names:
        start_named(name)
    wait_port(8080, 60)
    log("plataforma pronta: http://127.0.0.1:8080  (https://127.0.0.1:8443)")
    while not STOP:
        time.sleep(0.4)
        consume_commands()
        for name in names:
            proc = CHILDREN.get(name)
            if proc is not None and proc.poll() is not None and not (RUN / f"{name}.down").exists():
                log(f"{name} terminou com código {proc.returncode}; a reiniciar")
                start_named(name)
    shutdown()


if __name__ == "__main__":
    main()
