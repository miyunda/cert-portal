#!/usr/bin/env bash
# 本地端到端测试：起一个假的 OpenBao，跑完整的 签发 → 结果页 → 下载 流程，
# 并用 openssl 验证生成的 p12 能用导入密码解开。不需要真实的 OpenBao / Caddy / 手机。
# 依赖：go、curl、openssl（macOS 自带的 LibreSSL 也行）
set -euo pipefail
cd "$(dirname "$0")/.."

BAO_PORT=${BAO_PORT:-18200}
PORTAL_PORT=${PORTAL_PORT:-18080}
P=http://127.0.0.1:$PORTAL_PORT
IOS='Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1'
AND='Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36'

tmp=$(mktemp -d)
cleanup() { kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

test -f go.sum || go mod tidy
go build -o "$tmp/portal" .
go build -o "$tmp/fakebao" ./test/fakebao

FAKEBAO_LISTEN=127.0.0.1:$BAO_PORT "$tmp/fakebao" >"$tmp/bao.log" 2>&1 &
BAO_ADDR=http://127.0.0.1:$BAO_PORT BAO_ROLE_ID=rid BAO_SECRET_ID=sid \
PORTAL_BASE_URL=https://cert.home.miyunda.com LISTEN=127.0.0.1:$PORTAL_PORT \
LINK_TTL=5s MAX_DOWNLOADS=3 \
  "$tmp/portal" >"$tmp/portal.log" 2>&1 &

for _ in $(seq 50); do curl -fs -o /dev/null "$P/" && break; sleep 0.1; done

pass=0; fail=0
check() { # 名称 实际值 期望值
  if [ "$2" = "$3" ]; then echo "ok    $1"; pass=$((pass+1))
  else echo "FAIL  $1：得到「$2」，期望「$3」"; fail=$((fail+1)); fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

check "首页按 UA 预填设备名" "$(curl -s -A "$IOS" "$P/" | grep -c 'value="iphone-')" 1
check "非法设备名返回 400" "$(code -d 'cn=../etc' "$P/issue")" 400
check "OpenBao 拒签时页面显示原因" "$(curl -s -d 'cn=deny-me' "$P/issue" | grep -c 'not allowed by this role')" 1

loc=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -A "$IOS" -d 'cn=iphone-yu' "$P/issue")
check "签发后 303 跳转到结果页" "${loc%% *}" 303
tok=${loc##*/r/}

page=$(curl -s -A "$IOS" "$P/r/$tok")
pin=$(printf '%s' "$page" | grep -o 'id="pin">[0-9]*' | grep -o '[0-9]*$' || true)
check "导入密码是 6 位数字" "${#pin}" 6
check "anyconnect:// 链接未被模板转义" "$(printf '%s' "$page" | grep -c 'href="anyconnect://import?type=pkcs12&amp;uri=https%3A%2F%2Fcert.home.miyunda.com%2Fdl%2F')" 1
check "iPhone 不显示备用下载" "$(printf '%s' "$page" | grep -c '下载 .p12')" 0
check "Android 显示备用下载" "$(curl -s -A "$AND" "$P/r/$tok" | grep -c '下载 .p12')" 1
check "刷新结果页不重复签发" "$(code "$P/r/$tok")" 200
check "只签发了一次" "$(grep -c 'issued cn=iphone-yu' "$tmp/portal.log")" 1

check "HEAD 返回 200" "$(code -I "$P/dl/$tok.p12")" 200
check "第 1 次下载" "$(curl -s -o "$tmp/a.p12" -w '%{http_code}' "$P/dl/$tok.p12")" 200
check "第 2 次下载" "$(code "$P/dl/$tok.p12")" 200
check "第 3 次下载（HEAD 不计数）" "$(code "$P/dl/$tok.p12")" 200
check "第 4 次下载被拒" "$(code "$P/dl/$tok.p12")" 404

p12certs() { # p12 密码
  openssl pkcs12 -in "$1" -passin "pass:$2" -nokeys 2>/dev/null ||
  openssl pkcs12 -legacy -in "$1" -passin "pass:$2" -nokeys 2>/dev/null
}
check "p12 用导入密码可解开，证书 CN 正确" "$(p12certs "$tmp/a.p12" "$pin" | grep -cE 'CN ?= ?iphone-yu')" 1
check "p12 带上了 CA 链" "$(p12certs "$tmp/a.p12" "$pin" | grep -c 'BEGIN CERTIFICATE')" 3
check "p12 含私钥" "$(openssl pkcs12 -in "$tmp/a.p12" -passin "pass:$pin" -nocerts -nodes 2>/dev/null | grep -c 'PRIVATE KEY-----' || true)" 2
check "错误密码被拒" "$(p12certs "$tmp/a.p12" 000000x | grep -c 'BEGIN CERTIFICATE' || true)" 0

loc2=$(curl -s -o /dev/null -w '%{redirect_url}' -d 'cn=android-yu' "$P/issue"); tok2=${loc2##*/r/}
echo "      （等待链接过期 6 秒）"; sleep 6
check "过期后下载返回 404" "$(code "$P/dl/$tok2.p12")" 404
check "过期后结果页返回 410" "$(code "$P/r/$tok2")" 410

echo
echo "通过 $pass，失败 $fail"
if [ "$fail" -ne 0 ]; then echo "--- portal.log ---"; cat "$tmp/portal.log"; exit 1; fi
