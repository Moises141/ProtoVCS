#!/usr/bin/env bash
# End-to-end check that `clone` works over HTTPS and through a proxy.
# Usage: scripts/https-check.sh path/to/proto     (needs openssl and python3)
set -euo pipefail

P=$(realpath "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$W"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
cd "$W"

# A throwaway certificate authority and a certificate for localhost.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout ca.key -out ca.pem \
  -subj /CN=testca -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out leaf.pem -days 1 -extfile ext 2>/dev/null

mkdir host && cd host
"$P" init >/dev/null
"$P" config user.name Host
"$P" config user.email host@example.com
ROOT=$("$P" members init | sed -n 's/^Trusted root: //p')
echo hello > a.txt
"$P" add a.txt
"$P" commit -m base >/dev/null
TIP=$(cat .protovcs/refs/heads/main)
"$P" proposal create >/dev/null
"$P" proposal vote "$TIP" >/dev/null
"$P" proposal merge "$TIP" >/dev/null
"$P" serve 4555 >"$W/serve.log" 2>&1 &
pids+=($!)
python3 "$HERE/https_front.py" "$W" >"$W/front.log" 2>&1 &
pids+=($!)
sleep 2

SSL_CERT_FILE="$W/ca.pem" "$P" clone https://localhost:4556 "$W/tls" --trust "$ROOT" >/dev/null \
  || fail "HTTPS clone"
cmp -s "$W/tls/a.txt" a.txt || fail "HTTPS clone has the wrong content"
echo "ok: HTTPS clone"

if "$P" clone https://localhost:4556 "$W/bad" --trust "$ROOT" >/dev/null 2>&1; then
  fail "an untrusted certificate was accepted"
fi
echo "ok: untrusted certificate refused"

# community.test does not resolve, so this only works through the proxy.
HTTP_PROXY=http://127.0.0.1:4557 "$P" clone http://community.test:4555 "$W/proxied" \
  --trust "$ROOT" >/dev/null || fail "clone through a proxy"
echo "ok: clone through a proxy"
