#!/bin/bash
# Copia a chave para um caminho com dono e modo aceites pelo PostgreSQL e exige TLS.
set -euo pipefail
: "${PG_CERT:?PG_CERT em falta}"
cp "/certs/${PG_CERT}.crt" /var/lib/postgresql/server.crt
cp "/certs/${PG_CERT}.key" /var/lib/postgresql/server.key
cp /certs/ca.crt /var/lib/postgresql/ca.crt
chown postgres:postgres /var/lib/postgresql/server.crt /var/lib/postgresql/server.key /var/lib/postgresql/ca.crt
chmod 644 /var/lib/postgresql/server.crt /var/lib/postgresql/ca.crt
chmod 600 /var/lib/postgresql/server.key
exec docker-entrypoint.sh postgres \
  -c listen_addresses='*' \
  -c ssl=on \
  -c ssl_cert_file=/var/lib/postgresql/server.crt \
  -c ssl_key_file=/var/lib/postgresql/server.key \
  -c ssl_ca_file=/var/lib/postgresql/ca.crt \
  -c hba_file=/etc/gss/pg_hba.conf \
  -c password_encryption=scram-sha-256
