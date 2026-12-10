#!/usr/bin/env bash
# `latticegate scan tls` against OpenSSL's own TLS server, for every hybrid
# and ML-KEM group: an implementation of the RFC 10024 share layouts that is
# neither this project's nor the test servers' (decision record 0020).
# Needs OpenSSL 3.5 or later (the hybrid groups); run by hand before a
# release:
#
#   scripts/scan-tls-openssl.sh [path/to/latticegate]   # default: a fresh build
#
# Exit status 0 when every group is negotiated and reported. Loopback only.
set -euo pipefail

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
openssl="${OPENSSL:-openssl}"
version="$("$openssl" version)"
case "$version" in
  "OpenSSL 3."[5-9]* | "OpenSSL 3."[1-9][0-9]* | "OpenSSL "[4-9]*) ;;
  *) echo "needs OpenSSL 3.5 or later (set OPENSSL=...); found: $version" >&2; exit 2 ;;
esac
bin="${1:-}"
if [ -z "$bin" ]; then
  cargo build --quiet --locked -p latticegate-cli --features scan-tls --manifest-path "$root/Cargo.toml"
  bin="$root/target/debug/latticegate"
fi

work="$(mktemp -d)"
trap 'kill "${server:-0}" 2>/dev/null || true; rm -rf "$work"' EXIT
# A self-signed certificate: the check is the key exchange and the
# handshake signature (webpki takes no CA certificate as an end entity).
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null

status=0
port=$((20000 + RANDOM % 20000))
for group in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM768 MLKEM1024; do
  port=$((port + 1))
  "$openssl" s_server -quiet -tls1_3 -groups "$group" -accept "127.0.0.1:$port" \
    -cert "$work/cert.pem" -key "$work/key.pem" -naccept 1 </dev/null >/dev/null 2>&1 &
  server=$!
  sleep 1
  chosen="$("$bin" scan tls "127.0.0.1:$port" --json --timeout 5 --server-name localhost \
    | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r.get("key_exchange",{}).get("group"), r.get("signature",{}).get("verified"))' || true)"
  wait "$server" 2>/dev/null || true
  if [ "$chosen" = "$group True" ]; then
    echo "ok   $group against $version"
  else
    echo "FAIL $group against $version: $chosen" >&2
    status=1
  fi
done
exit "$status"
