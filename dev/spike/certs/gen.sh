#!/bin/sh
# Generates dev-only TLS PEMs for the spike relay (never used outside dev/spike).
set -eu
dir=${1:-${OUT:-/spike/out}}
mkdir -p "$dir"
cd "$dir"

openssl ecparam -name prime256v1 -genkey -noout -out ca.key
chmod 600 ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=xnet-spike-dev-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem

openssl ecparam -name prime256v1 -genkey -noout -out server.key
chmod 600 server.key
cat >server-ext.cnf <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:relay.xnet.test,IP:10.99.2.3,IP:10.99.3.3,IP:127.0.0.1
EOF
openssl req -new -key server.key -subj "/CN=relay.xnet.test" -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -sha256 \
    -extfile server-ext.cnf -out server.pem

openssl verify -CAfile ca.pem -verify_hostname relay.xnet.test server.pem >/dev/null
openssl x509 -in server.pem -noout -subject -issuer -fingerprint -sha256
