#!/bin/sh
# 测试专用 Chrome：独立 profile + CDP 9399（不动所有者日常浏览器与 9222/9333 专用 profile）
set -eu
PROFILE="$HOME/.chrome-broker-etest"
LOG="${ETEST_LOG:-/tmp/chrome-broker-etest.log}"
mkdir -p "$PROFILE"
if curl -s --max-time 2 http://127.0.0.1:9399/json/version >/dev/null 2>&1; then
  echo "CDP 9399 已在监听，跳过启动"
  exit 0
fi
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --user-data-dir="$PROFILE" --remote-debugging-port=9399 \
  --no-first-run --no-default-browser-check --ignore-certificate-errors \
  --disable-background-networking --disable-sync --disable-translate \
  --metrics-recording-only --password-store=basic \
  about:blank >"$LOG" 2>&1 &
echo $! > "$HOME/.chrome-broker-etest.pid"
sleep 3
curl -s --max-time 3 http://127.0.0.1:9399/json/version | head -c 200
echo