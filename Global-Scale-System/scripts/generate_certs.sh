#!/bin/sh
# Gera a CA de laboratório e os certificados de cada serviço. Não usar em produção.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
CERTS="$ROOT/certs"
mkdir -p "$CERTS"
cd "$CERTS"

if [ "${1:-}" != "--force" ] && [ -f ca.crt ] && [ -f coordinator.crt ] && [ -f legacy-bank.p12 ] && [ -f node-as-2.crt ] && [ -f postgres-as-2.crt ]; then
  echo "Certificados já presentes em $CERTS"
  exit 0
fi

openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
  -keyout ca.key -out ca.crt \
  -subj "/CN=GSS-Lab-CA/O=ISUTC/OU=Laboratorio SDP" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"

sign() {
  name="$1"
  san="$2"
  openssl req -newkey rsa:2048 -sha256 -nodes \
    -keyout "$name.key" -out "$name.csr" \
    -subj "/CN=$name/O=ISUTC GSS Lab"
  cat > "$name.ext" << EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=$san
EOF
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "$name.crt" -days 825 -sha256 -extfile "$name.ext"
  rm -f "$name.csr" "$name.ext"
  chmod 644 "$name.crt" "$name.key"
}

COMMON="DNS:localhost,IP:127.0.0.1"
for r in eu am af as; do
  for i in 1 2; do
    sign "postgres-$r-$i" "DNS:postgres-$r-$i,DNS:postgres-$r-$i.gss.local,$COMMON"
    sign "node-$r-$i" "DNS:node-$r-$i,DNS:node-$r-$i.gss.local,$COMMON"
  done
done
sign postgres-coord "DNS:postgres-coord,DNS:postgres-coord.gss.local,$COMMON"
sign coordinator "DNS:coordinator,DNS:coordinator.gss.local,$COMMON"
sign legacy-bank "DNS:legacy-bank,DNS:legacy-bank.gss.local,$COMMON"

openssl pkcs12 -export \
  -inkey legacy-bank.key -in legacy-bank.crt -certfile ca.crt \
  -name legacy-bank -out legacy-bank.p12 -passout pass:gss-lab

echo "Certificados escritos em $CERTS"
