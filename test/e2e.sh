#!/usr/bin/env bash
# Local end-to-end test: start a fake OpenBao, run the full issue -> result page -> download
# flow, and use openssl to check the p12 opens with the import password.
# No real OpenBao, Caddy or phone needed. Requires go, curl and openssl (LibreSSL works too).
set -euo pipefail
cd "$(dirname "$0")/.."

BAO_PORT=${BAO_PORT:-18200}
PORTAL_PORT=${PORTAL_PORT:-18080}
P=http://127.0.0.1:$PORTAL_PORT
# Second pair with a slow AppRole login, for disconnects during login.
BAO2_PORT=${BAO2_PORT:-18201}
PORTAL2_PORT=${PORTAL2_PORT:-18081}
P2=http://127.0.0.1:$PORTAL2_PORT
IOS='Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1'
AND='Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36'

tmp=$(mktemp -d)
cleanup() { kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

test -f go.sum || go mod tidy
go build -o "$tmp/portal" .
go build -o "$tmp/fakebao" ./test/fakebao

FAKEBAO_LISTEN=127.0.0.1:$BAO_PORT "$tmp/fakebao" >"$tmp/bao.log" 2>&1 &
BAO_ADDR=http://127.0.0.1:$BAO_PORT BAO_ROLE_ID=rid BAO_SECRET_ID=sid \
PORTAL_BASE_URL=https://cert.home.miyunda.com LISTEN=127.0.0.1:$PORTAL_PORT \
LINK_TTL=5s MAX_DOWNLOADS=3 \
  "$tmp/portal" >"$tmp/portal.log" 2>&1 &

FAKEBAO_LISTEN=127.0.0.1:$BAO2_PORT FAKEBAO_LOGIN_DELAY=1s "$tmp/fakebao" >"$tmp/bao2.log" 2>&1 &
BAO_ADDR=http://127.0.0.1:$BAO2_PORT BAO_ROLE_ID=rid BAO_SECRET_ID=sid \
PORTAL_BASE_URL=https://cert.home.miyunda.com LISTEN=127.0.0.1:$PORTAL2_PORT \
  "$tmp/portal" >"$tmp/portal2.log" 2>&1 &

# Wait for all four servers; a fresh binary can start slowly (e.g. macOS scanning it).
waitup() {
  for _ in $(seq 100); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' "$1")" != 000 ] && return
    sleep 0.1
  done
  echo "timed out waiting for $1"; exit 1
}
for u in "http://127.0.0.1:$BAO_PORT/v1/" "http://127.0.0.1:$BAO2_PORT/v1/" "$P/" "$P2/"; do waitup "$u"; done

pass=0; fail=0
check() { # name actual expected
  if [ "$2" = "$3" ]; then echo "ok    $1"; pass=$((pass+1))
  else echo "FAIL  $1: got '$2', want '$3'"; fail=$((fail+1)); fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
baoissued() { grep -c "fakebao issued cn=$1\$" "$2" || true; } # cn logfile

check "--version prints build version" "$("$tmp/portal" --version)" dev

check "index prefills device name from UA" "$(curl -s -A "$IOS" "$P/" | grep -c 'value="iphone-')" 1
check "invalid device name returns 400" "$(code -d 'cn=../etc' "$P/issue")" 400
check "OpenBao rejection reason is shown" "$(curl -s -d 'cn=deny-me' "$P/issue" | grep -c 'not allowed by this role')" 1

loc=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -A "$IOS" -d 'cn=iphone-yu' "$P/issue")
check "issue redirects 303 to result page" "${loc%% *}" 303
tok=${loc##*/r/}

page=$(curl -s -A "$IOS" "$P/r/$tok")
pin=$(printf '%s' "$page" | grep -o 'id="pin">[0-9]*' | grep -o '[0-9]*$' || true)
check "import password is 6 digits" "${#pin}" 6
check "anyconnect:// link not mangled by template" "$(printf '%s' "$page" | grep -c 'href="anyconnect://import?type=pkcs12&amp;uri=https%3A%2F%2Fcert.home.miyunda.com%2Fdl%2F')" 1
check "no fallback download on iPhone" "$(printf '%s' "$page" | grep -c '下载 .p12')" 0
check "fallback download shown on Android" "$(curl -s -A "$AND" "$P/r/$tok" | grep -c '下载 .p12')" 1
check "refreshing result page does not re-issue" "$(code "$P/r/$tok")" 200
check "issued exactly once" "$(grep -c 'issued cn=iphone-yu' "$tmp/portal.log")" 1

check "HEAD returns 200" "$(code -I "$P/dl/$tok.p12")" 200
check "download #1" "$(curl -s -o "$tmp/a.p12" -w '%{http_code}' "$P/dl/$tok.p12")" 200
check "download #2" "$(code "$P/dl/$tok.p12")" 200
check "download #3 (HEAD not counted)" "$(code "$P/dl/$tok.p12")" 200
check "download #4 rejected" "$(code "$P/dl/$tok.p12")" 404

p12certs() { # file password
  openssl pkcs12 -in "$1" -passin "pass:$2" -nokeys 2>/dev/null ||
  openssl pkcs12 -legacy -in "$1" -passin "pass:$2" -nokeys 2>/dev/null
}
check "p12 opens with import password, CN matches" "$(p12certs "$tmp/a.p12" "$pin" | grep -cE 'CN ?= ?iphone-yu')" 1
check "p12 includes CA chain" "$(p12certs "$tmp/a.p12" "$pin" | grep -c 'BEGIN CERTIFICATE')" 3
check "p12 includes private key" "$(openssl pkcs12 -in "$tmp/a.p12" -passin "pass:$pin" -nocerts -nodes 2>/dev/null | grep -c 'PRIVATE KEY-----' || true)" 2
check "wrong password rejected" "$(p12certs "$tmp/a.p12" 000000x | grep -c 'BEGIN CERTIFICATE' || true)" 0

check "issue button locks after the first tap" "$(curl -s "$P/" | grep -c 'b.disabled = true')" 1
check "format and naming hint shown" "$(curl -s "$P/" | grep -c 'id="cn-hint">字母、数字')" 1
code -m 0.3 -d 'cn=slow-abort' "$P/issue" >/dev/null || true
sleep 1.5
check "client abort still completes issue and logs serial" "$(grep -cE 'issued cn=slow-abort serial=[0-9a-f:]+ .*client_gone=true' "$tmp/portal.log")" 1

# Same device (name + IP) twice at once: one certificate, both get the same link.
pids=()
for n in 1 2; do
  curl -s -o /dev/null -w '%{redirect_url}' -d 'cn=slow-dup' "$P/issue" >"$tmp/dup$n" & pids+=($!)
done
wait "${pids[@]}"
check "concurrent same-device requests get a result link" "$(grep -c '/r/' "$tmp/dup1")" 1
check "concurrent same-device requests share the link" "$(cat "$tmp/dup2")" "$(cat "$tmp/dup1")"
check "concurrent same-device requests issue once" "$(baoissued slow-dup "$tmp/bao.log")" 1

# Dropped connection, then the user retries from a fresh page: still one certificate.
code -m 0.3 -d 'cn=slow-retry' "$P/issue" >/dev/null || true
retry=$(curl -s -o /dev/null -w '%{redirect_url}' -d 'cn=slow-retry' "$P/issue")
check "retry after a dropped connection gets the pending link" "$(code "$retry")" 200
check "retry after a dropped connection issues once" "$(baoissued slow-retry "$tmp/bao.log")" 1
check "retry is logged as reused" "$(grep -c 'issue REUSED cn=slow-retry' "$tmp/portal.log")" 1

# Two devices that picked the same name: separate certificates.
a=$(curl -s -o /dev/null -w '%{redirect_url}' -H 'X-Forwarded-For: 192.168.2.10' -d 'cn=same-name' "$P/issue")
b=$(curl -s -o /dev/null -w '%{redirect_url}' -H 'X-Forwarded-For: 192.168.2.11' -d 'cn=same-name' "$P/issue")
check "different devices with the same name get different links" "$([ -n "$a" ] && [ "$a" != "$b" ] && echo yes)" yes
check "different devices with the same name issue twice" "$(baoissued same-name "$tmp/bao.log")" 2

# Client leaves while still logging in: nothing is issued.
code -m 0.3 -d 'cn=early-leave' "$P2/issue" >/dev/null || true
sleep 1.5
check "disconnect during login issues nothing" "$(baoissued early-leave "$tmp/bao2.log")" 0
check "disconnect during login is logged as skipped" "$(grep -c 'issue SKIPPED cn=early-leave' "$tmp/portal2.log")" 1

# The browser remembers its device name for next time.
check "issue sets the device-name cookie" "$(curl -s -D - -o /dev/null -d 'cn=mi-iphone' "$P/issue" | grep -ci '^set-cookie: cert_portal_cn=mi-iphone;.*httponly')" 1
check "cookie prefills the device name" "$(curl -s -b 'cert_portal_cn=mi-iphone' "$P/" | grep -c 'value="mi-iphone"')" 1
check "invalid cookie falls back to default name" "$(curl -s -A "$IOS" -b 'cert_portal_cn=..%2Fx' "$P/" | grep -c 'value="iphone-')" 1

loc2=$(curl -s -o /dev/null -w '%{redirect_url}' -d 'cn=android-yu' "$P/issue"); tok2=${loc2##*/r/}
echo "      (waiting 6s for the link to expire)"; sleep 6
check "download after expiry returns 404" "$(code "$P/dl/$tok2.p12")" 404
check "result page after expiry returns 410" "$(code "$P/r/$tok2")" 410

echo
echo "passed $pass, failed $fail"
if [ "$fail" -ne 0 ]; then echo "--- portal.log ---"; cat "$tmp/portal.log"; exit 1; fi
