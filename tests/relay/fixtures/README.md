# Relay TLS test fixture

Development-only certificate material for the loopback relay tests. These keys
protect nothing outside `127.0.0.1` tests and must never be used for a real
listener or enrollment.

`ca.pem` is a self-signed test CA; `server.pem` is a leaf for `localhost` and
`127.0.0.1` signed by it; `server.key` is that leaf's private key. Regenerate on
macOS with the pinned LibreSSL (3.3.6):

```sh
cd tests/relay/fixtures
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 \
  -subj "/CN=xnet-n0-test-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost"
cat > sign.cnf <<'EOF'
[ca]
default_ca=CA_default
[CA_default]
dir=.
database=index.txt
new_certs_dir=.
serial=serial
certificate=ca.pem
private_key=ca.key
default_md=sha256
policy=policy_any
x509_extensions=v3
[policy_any]
commonName=supplied
[v3]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
: > index.txt
printf '02\n' > serial
openssl ca -batch -notext -config sign.cnf -in server.csr -out server.pem -days 3650
rm -f ca.key server.csr sign.cnf index.txt index.txt.attr index.txt.old serial serial.old 02.pem ca.srl
```
