#!/bin/sh
# Regenerates the test-only TLS fixtures of tests/fetch.rs: a certificate
# authority and two server certificates it signs, valid for 100 years.
# The CA's private key is deleted at the end. Needs OpenSSL 3.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/ca.key"
openssl req -x509 -new -key "$work/ca.key" -sha256 -days 36500 \
  -subj "/CN=latticegate-tower test CA (test only)" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out test-ca.pem

leaf() { # name, subjectAltName
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "test-$1.key"
  openssl req -new -key "test-$1.key" -subj "/CN=localhost" -out "$work/$1.csr"
  printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$2" > "$work/$1.cnf"
  openssl x509 -req -in "$work/$1.csr" -CA test-ca.pem -CAkey "$work/ca.key" \
    -CAcreateserial -CAserial "$work/ca.srl" -days 36500 -sha256 \
    -extfile "$work/$1.cnf" -out "test-$1.pem"
  chmod 644 "test-$1.key"
}

# Valid for the name localhost and the address 127.0.0.1.
leaf localhost "DNS:localhost,IP:127.0.0.1"
# Valid for the name localhost only: connecting to 127.0.0.1 must fail.
leaf localhost-name-only "DNS:localhost"
