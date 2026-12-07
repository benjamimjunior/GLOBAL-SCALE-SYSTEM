"""Controlo real de processos/contentores dos nós (ligar, desligar, matar).

local  : escreve ficheiros de comando em GSS_RUN_DIR; o supervisor (scripts/run_local.py)
         aplica SIGTERM/SIGKILL ou volta a lançar o processo do nó.
docker : fala com o Docker Engine através de /var/run/docker.sock (stop/kill/start do contentor).
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

import httpx

from gss.settings import Settings

DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")


class ControlUnavailable(RuntimeError):
    pass


def available(settings: Settings) -> bool:
    if settings.control_mode == "local":
        return True
    if settings.control_mode == "docker":
        return os.path.exists(DOCKER_SOCK)
    return False


def control(settings: Settings, node_id: str, action: str) -> dict:
    if action not in ("start", "stop", "kill"):
        raise ValueError("acção inválida")
    if settings.control_mode == "local":
        os.makedirs(settings.run_dir, exist_ok=True)
        path = os.path.join(settings.run_dir, f"{action}-{node_id}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(datetime.now(timezone.utc).isoformat())
        return {"mode": "local", "queued": True, "action": action, "node_id": node_id}
    if settings.control_mode == "docker":
        if not os.path.exists(DOCKER_SOCK):
            raise ControlUnavailable(f"socket Docker ausente em {DOCKER_SOCK}")
        name = settings.container_prefix + node_id
        query = "?t=1" if action == "stop" else ""
        transport = httpx.HTTPTransport(uds=DOCKER_SOCK)
        with httpx.Client(transport=transport, timeout=20.0) as client:
            r = client.post(f"http://docker/containers/{name}/{action}{query}")
        if r.status_code not in (204, 304):
            raise ControlUnavailable(f"Docker respondeu {r.status_code}: {r.text[:200]}")
        return {"mode": "docker", "container": name, "action": action}
    raise ControlUnavailable("controlo de processos desactivado neste perfil (CONTROL_MODE=none)")
