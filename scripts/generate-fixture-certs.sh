#!/usr/bin/env bash
# Generate synthetic lab CA and server certificates for the Post-Quantum TLS Lab.
# Local fixtures only. Never use these keys outside the lab.
set -euo pipefail

OUT="${1:-fixtures/certs}"
OPENSSL="${OPENSSL:-openssl}"

mkdir -p "$OUT"
cd "$OUT"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

gen_key() {
  "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"
}

write_ext() {
  cat > "$1" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
EOF
}

# Trusted synthetic CA.
gen_key ca.key
"$OPENSSL" req -x509 -new -key ca.key -sha256 -days 3650 \
  -subj "/CN=PQ Cutover Lab Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out ca.crt

# Second CA used for the wrong-CA negative fixture.
gen_key wrong-ca.key
"$OPENSSL" req -x509 -new -key wrong-ca.key -sha256 -days 3650 \
  -subj "/CN=PQ Cutover Lab Wrong CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out wrong-ca.crt

# Normal server certificate: SANs match edge, gateway1, gateway2, backend,
# localhost, 127.0.0.1.
gen_key server.key
"$OPENSSL" req -new -key server.key -subj "/CN=edge" -out "$TMP/server.csr"
write_ext "$TMP/server.ext"
echo "subjectAltName=DNS:edge,DNS:gateway1,DNS:gateway2,DNS:backend,DNS:localhost,IP:127.0.0.1" >> "$TMP/server.ext"
"$OPENSSL" x509 -req -in "$TMP/server.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 -extfile "$TMP/server.ext" -out server.crt

# Signed by the trusted CA, but only valid for wronghost.invalid (hostname mismatch).
gen_key wronghost.key
"$OPENSSL" req -new -key wronghost.key -subj "/CN=wronghost.invalid" -out "$TMP/wronghost.csr"
write_ext "$TMP/wronghost.ext"
echo "subjectAltName=DNS:wronghost.invalid" >> "$TMP/wronghost.ext"
"$OPENSSL" x509 -req -in "$TMP/wronghost.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 -extfile "$TMP/wronghost.ext" -out wronghost.crt

# Correct SANs, but signed by the untrusted wrong CA (wrong-CA fixture).
gen_key server-wrongca.key
"$OPENSSL" req -new -key server-wrongca.key -subj "/CN=edge" -out "$TMP/server-wrongca.csr"
write_ext "$TMP/server-wrongca.ext"
echo "subjectAltName=DNS:edge,DNS:gateway1,DNS:gateway2,DNS:backend,DNS:localhost,IP:127.0.0.1" >> "$TMP/server-wrongca.ext"
"$OPENSSL" x509 -req -in "$TMP/server-wrongca.csr" -CA wrong-ca.crt -CAkey wrong-ca.key -CAcreateserial \
  -days 365 -sha256 -extfile "$TMP/server-wrongca.ext" -out server-wrongca.crt

rm -f ./*.srl
chmod 600 ./*.key
chmod 644 ./*.crt
echo "generated synthetic certificates in $OUT" >&2
