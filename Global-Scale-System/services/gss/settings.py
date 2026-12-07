"""Configuração por variáveis de ambiente. Sem valores escondidos no código de negócio."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from gss.seed import NODE_IDS, REGIONS


def _env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value == "":
        raise RuntimeError(f"variável obrigatória em falta: {name}")
    return value


def _parse_urls(raw: str) -> dict[str, str]:
    out = {}
    for part in raw.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip().rstrip("/")
    return out


@dataclass(frozen=True)
class Settings:
    role: str
    region: str
    node_id: str
    http_port: int
    https_port: int
    database_url: str
    jwt_secret: str
    cert_file: str
    key_file: str
    ca_file: str
    dfs_path: str
    node_urls: dict = field(default_factory=dict)
    legacy_url: str = ""
    control_mode: str = "none"  # local | docker | none
    run_dir: str = "/tmp/gss-run"
    container_prefix: str = "gss-"

    @staticmethod
    def from_env() -> "Settings":
        role = _env("GSS_ROLE", "coordinator")
        node_id = os.environ.get("NODE_ID", "")
        region = os.environ.get("REGION", "")
        if role == "node":
            if node_id not in NODE_IDS:
                raise RuntimeError(f"NODE_ID inválido: {node_id!r} (esperado um de {NODE_IDS})")
            region = node_id.split("-")[1].upper()
        else:
            region = region or "COORD"
        default_urls = ",".join(f"{n}=https://{n}.gss.local:8443" for n in NODE_IDS)
        control = os.environ.get("CONTROL_MODE")
        if control is None:
            control = "local" if os.environ.get("ALLOW_NODE_CONTROL", "0") == "1" else "none"
        return Settings(
            role=role,
            region=region,
            node_id=node_id,
            http_port=int(os.environ.get("HTTP_PORT", "8080")),
            https_port=int(os.environ.get("HTTPS_PORT", "8443")),
            database_url=_env("DATABASE_URL"),
            jwt_secret=_env("JWT_SECRET"),
            cert_file=_env("CERT_FILE"),
            key_file=_env("KEY_FILE"),
            ca_file=_env("CA_FILE"),
            dfs_path=_env("DFS_PATH", "/mnt/dfs"),
            node_urls=_parse_urls(os.environ.get("NODE_URLS", default_urls)),
            legacy_url=os.environ.get("LEGACY_URL", "https://legacy-bank.gss.local:8443"),
            control_mode=control,
            run_dir=os.environ.get("GSS_RUN_DIR", "/tmp/gss-run"),
            container_prefix=os.environ.get("CONTAINER_PREFIX", "gss-"),
        )

    def url_of(self, node_id: str) -> str:
        return self.node_urls[node_id]


assert REGIONS  # importação explícita: a configuração depende da topologia
