#!/usr/bin/env python3
"""Gera docker-compose.yml (8 nós + 8 PostgreSQL, coordenador, legado Java, NFS, DNS local, IPs fixos)."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))
from gss.seed import NODE_IDS

ips = {"dns": "172.28.0.2", "nfs": "172.28.0.3", "legacy-bank": "172.28.0.4", "coordinator": "172.28.0.5", "postgres-coord": "172.28.0.6"}
for i, n in enumerate(NODE_IDS):
    ips[n] = f"172.28.0.{10 + i}"
    ips["postgres-" + n[5:]] = f"172.28.0.{30 + i}"
dns_args = " ".join(f"--address=/{h}.gss.local/{ip}" for h, ip in ips.items())
out = ["# GERADO por scripts/gen_compose.py — não editar à mão.", "name: global-scale-system", "",
       "x-app: &app", "  build: {context: ., dockerfile: docker/Dockerfile}", "  privileged: true", "  restart: unless-stopped",
       "  dns: [172.28.0.2]", "  volumes: [\"./certs:/certs:ro\"]", "",
       "x-pg: &pg", "  image: postgres:16", "  restart: unless-stopped", "  dns: [172.28.0.2]",
       "  entrypoint: [\"bash\", \"/postgres-entrypoint.sh\"]",
       "  healthcheck: {test: [\"CMD-SHELL\", \"pg_isready -U gss -d gss\"], interval: 5s, timeout: 3s, retries: 25}", "",
       "services:",
       "  dns:", "    image: alpine:3.20", "    container_name: gss-dns", "    cap_add: [NET_ADMIN]",
       f"    command: [\"sh\", \"-c\", \"apk add --no-cache dnsmasq >/dev/null && exec dnsmasq -k --no-resolv --server=127.0.0.11 {dns_args}\"]",
       "    restart: unless-stopped", f"    networks: {{gss: {{ipv4_address: {ips['dns']}}}}}", "",
       "  nfs:", "    image: itsthenetwork/nfs-server-alpine:12", "    container_name: gss-nfs", "    privileged: true",
       "    environment: {SHARED_DIRECTORY: /data}", "    volumes: [\"nfs-data:/data\"]", "    restart: unless-stopped",
       f"    networks: {{gss: {{ipv4_address: {ips['nfs']}}}}}", "",
       "  legacy-bank:", "    build: {context: ./legacy-bank}", "    container_name: gss-legacy-bank",
       "    dns: [172.28.0.2]",
       "    environment: {LEGACY_PORT: \"8443\", LEGACY_P12: /certs/legacy-bank.p12, LEGACY_P12_PASSWORD: gss-lab, LEGACY_DATA: /var/lib/legacy/transfers.log}",
       "    volumes: [\"./certs:/certs:ro\", \"legacy-data:/var/lib/legacy\"]", "    ports: [\"8110:8443\"]", "    restart: unless-stopped",
       f"    networks: {{gss: {{ipv4_address: {ips['legacy-bank']}}}}}", ""]


def pg(name, cert, ip, port=None):
    o = [f"  {name}:", "    <<: *pg", f"    container_name: gss-{name}",
         f"    environment: {{POSTGRES_USER: gss, POSTGRES_PASSWORD: gss-lab-2026, POSTGRES_DB: gss, PG_CERT: {cert}}}",
         f"    volumes: [\"./certs:/certs:ro\", \"./docker/pg_hba.conf:/etc/gss/pg_hba.conf:ro\", \"./docker/postgres-entrypoint.sh:/postgres-entrypoint.sh:ro\", \"vol-{name}:/var/lib/postgresql/data\"]"]
    if port:
        o.append(f"    ports: [\"{port}:5432\"]")
    o += [f"    networks: {{gss: {{ipv4_address: {ip}}}}}", ""]
    return o


out += pg("postgres-coord", "postgres-coord", ips["postgres-coord"], 5435)
vols = ["nfs-data", "legacy-data", "vol-postgres-coord"]
for i, n in enumerate(NODE_IDS):
    pgname = "postgres-" + n[5:]
    out += pg(pgname, pgname, ips[pgname])
    vols.append("vol-" + pgname)
    out += [f"  {n}:", "    <<: *app", f"    container_name: gss-{n}",
            "    environment:", "      GSS_ROLE: node", f"      NODE_ID: {n}", "      HTTPS_PORT: \"8443\"",
            f"      DATABASE_URL: postgresql://gss:gss-lab-2026@{pgname}.gss.local:5432/gss?sslmode=verify-full&sslrootcert=/certs/ca.crt",
            "      JWT_SECRET: ${JWT_SECRET:-lab-only-jwt-secret-change-me}",
            f"      CERT_FILE: /certs/{n}.crt", f"      KEY_FILE: /certs/{n}.key", "      CA_FILE: /certs/ca.crt",
            "      DFS_PATH: /mnt/dfs", "      NFS_MOUNT: \"1\"", "      NFS_SERVER: nfs.gss.local",
            f"    depends_on: {{{pgname}: {{condition: service_healthy}}, nfs: {{condition: service_started}}, dns: {{condition: service_started}}}}",
            f"    ports: [\"{8101 + i}:8443\"]", f"    networks: {{gss: {{ipv4_address: {ips[n]}}}}}", ""]
out += ["  coordinator:", "    <<: *app", "    container_name: gss-coordinator",
        "    volumes: [\"./certs:/certs:ro\", \"/var/run/docker.sock:/var/run/docker.sock\"]",
        "    environment:", "      GSS_ROLE: coordinator", "      HTTP_PORT: \"8080\"", "      HTTPS_PORT: \"8443\"",
        "      DATABASE_URL: postgresql://gss:gss-lab-2026@postgres-coord.gss.local:5432/gss?sslmode=verify-full&sslrootcert=/certs/ca.crt",
        "      JWT_SECRET: ${JWT_SECRET:-lab-only-jwt-secret-change-me}", "      CERT_FILE: /certs/coordinator.crt", "      KEY_FILE: /certs/coordinator.key",
        "      CA_FILE: /certs/ca.crt", "      DFS_PATH: /mnt/dfs", "      LEGACY_URL: https://legacy-bank.gss.local:8443",
        "      CONTROL_MODE: docker", "      CONTAINER_PREFIX: gss-", "      NFS_MOUNT: \"1\"", "      NFS_SERVER: nfs.gss.local",
        "    depends_on: {postgres-coord: {condition: service_healthy}, nfs: {condition: service_started}, dns: {condition: service_started}, legacy-bank: {condition: service_started}}",
        "    ports: [\"8080:8080\", \"8443:8443\"]",
        "    healthcheck: {test: [\"CMD\", \"curl\", \"-fsS\", \"http://127.0.0.1:8080/api/health\"], interval: 8s, timeout: 4s, retries: 20, start_period: 25s}",
        f"    networks: {{gss: {{ipv4_address: {ips['coordinator']}}}}}", "",
        "networks:", "  gss:", "    driver: bridge", "    ipam: {config: [{subnet: 172.28.0.0/24}]}", "", "volumes:"]
out += [f"  {v}:" for v in vols]
(ROOT / "docker-compose.yml").write_text("\n".join(out) + "\n", encoding="utf-8")
print("docker-compose.yml gerado")
