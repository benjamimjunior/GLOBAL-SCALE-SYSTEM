#!/bin/bash
# Monta o export NFS antes de aceitar tráfego. Se a montagem falhar, o processo termina:
# a auditoria não passa a ser escrita num disco local "à socapa".
set -euo pipefail
if [ "${NFS_MOUNT:-0}" = "1" ]; then
  mkdir -p /mnt/dfs
  server="${NFS_SERVER:-nfs.gss.local}"
  ok=0
  for _ in $(seq 1 45); do
    for spec in "${server}:/" "${server}:/data" "${server}:/exports"; do
      if mount -t nfs -o "vers=4,nolock,soft,timeo=20,retrans=2" "$spec" /mnt/dfs 2>/tmp/nfs.err; then
        echo "NFS montado a partir de $spec"
        ok=1
        break
      fi
      umount /mnt/dfs 2>/dev/null || true
    done
    [ "$ok" = "1" ] && break
    sleep 1
  done
  if [ "$ok" != "1" ]; then
    echo "Não foi possível montar o DFS por NFS." >&2
    cat /tmp/nfs.err >&2 || true
    exit 1
  fi
  findmnt -T /mnt/dfs || true
fi
mkdir -p "${DFS_PATH:-/mnt/dfs}/audit" "${DFS_PATH:-/mnt/dfs}/audit/nodes" "${DFS_PATH:-/mnt/dfs}/reports"
export PYTHONPATH=/app/services
exec python -m gss
