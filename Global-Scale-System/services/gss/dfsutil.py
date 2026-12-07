"""Acesso ao directório de auditoria. Em Docker este caminho é uma montagem NFS."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone


def ensure_layout(root: str) -> None:
    for rel in ("audit", "audit/nodes", "reports"):
        os.makedirs(os.path.join(root, rel), exist_ok=True)


def filesystem_type(path: str) -> str:
    real = os.path.realpath(path)
    best_len = -1
    best = "desconhecido"
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mount, fstype = parts[1].replace("\\040", " "), parts[2]
                mount_real = os.path.realpath(mount) if os.path.exists(mount) else mount
                if real == mount_real or real.startswith(mount_real.rstrip("/") + "/"):
                    if len(mount_real) > best_len:
                        best_len = len(mount_real)
                        best = fstype
    except OSError:
        return best
    return best


def describe(root: str) -> dict:
    ensure_layout(root)
    fstype = filesystem_type(root)
    nfs = fstype.lower().startswith("nfs")
    audit = os.path.join(root, "audit")
    files = []
    if os.path.isdir(audit):
        for name in os.listdir(audit):
            full = os.path.join(audit, name)
            if os.path.isfile(full) and name.endswith(".json"):
                files.append(name)
    return {
        "path": os.path.realpath(root),
        "fs_type": fstype,
        "nfs_mounted": nfs,
        "writable": os.access(root, os.W_OK),
        "audit_files": sorted(files, reverse=True),
        "label": "NFS" if nfs else f"directório POSIX ({fstype})",
    }


def atomic_write_json(path: str, payload: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def write_audit(root: str, txid: str, document: dict) -> str:
    ensure_layout(root)
    document = dict(document)
    document.setdefault("written_at", datetime.now(timezone.utc).isoformat())
    rel = os.path.join("audit", f"{txid}.json")
    atomic_write_json(os.path.join(root, rel), document)
    return rel


def write_node_audit(root: str, region: str, txid: str, account_id: str, document: dict) -> str:
    ensure_layout(root)
    document = dict(document)
    document.setdefault("written_at", datetime.now(timezone.utc).isoformat())
    safe_account = account_id.replace("/", "-")
    rel = os.path.join("audit", "nodes", f"{region}-{txid}-{safe_account}.json")
    atomic_write_json(os.path.join(root, rel), document)
    return rel


def write_report(root: str, name: str, document: dict) -> str:
    ensure_layout(root)
    rel = os.path.join("reports", name)
    atomic_write_json(os.path.join(root, rel), document)
    return rel


def read_json(root: str, rel: str) -> dict:
    # Impede path traversal: o caminho relativo tem de permanecer dentro da raiz.
    root_real = os.path.realpath(root)
    full = os.path.realpath(os.path.join(root_real, rel))
    if full != root_real and not full.startswith(root_real + os.sep):
        raise ValueError("caminho fora do DFS")
    with open(full, "r", encoding="utf-8") as handle:
        return json.load(handle)


def list_tree(root: str) -> list[dict]:
    ensure_layout(root)
    found = []
    root_real = os.path.realpath(root)
    for dirpath, _dirs, files in os.walk(root_real):
        for name in files:
            if not name.endswith(".json"):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root_real)
            stat = os.stat(full)
            found.append(
                {
                    "name": rel.replace("\\", "/"),
                    "bytes": stat.st_size,
                    "mtime": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                }
            )
    found.sort(key=lambda item: item["mtime"], reverse=True)
    return found


def clear_generated(root: str) -> int:
    removed = 0
    root_real = os.path.realpath(root)
    if not os.path.isdir(root_real):
        return 0
    for dirpath, _dirs, files in os.walk(root_real):
        for name in files:
            if name.endswith(".json") or name.endswith(".tmp"):
                os.remove(os.path.join(dirpath, name))
                removed += 1
    return removed
