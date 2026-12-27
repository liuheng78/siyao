#!/bin/sh
# 本地测试实例：mock 上游 :18098 + broker https://localhost:9543（agent mTLS :9544）
# 与生产完全隔离（独立数据目录 .etest-local/data、独立 CA、mock adapter）。
set -eu
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
ETEST="$REPO/.etest-local"
mkdir -p "$ETEST/data"

# gpg-agent AF_UNIX socket 路径长度上限（~103 字符）：Documents 长路径会溢出
# （test_admin.py gpg_isolate 同款教训）→ 用短 symlink /tmp/bkr 作 BROKER_DATA。
ln -sfn "$ETEST/data" /tmp/bkr

# legacy pass 模式需要一个已初始化的隔离 GPG home（PassClient: HOME=BW_HOME、
# GNUPGHOME=BW_HOME/gnupg）。无口令测试密钥仅存于 .etest-local——绝不触碰真实 ~/.password-store。
BWH="/tmp/bkr/bw-home"
GH="$BWH/gnupg"
mkdir -p "$GH"; chmod 700 "$GH"
KEYID="$(gpg --homedir "$GH" --list-keys --with-colons 2>/dev/null | awk -F: '/^pub/{print $5; exit}' || true)"
if [ -z "$KEYID" ]; then
  gpg-agent --homedir "$GH" --daemon >/dev/null 2>&1 || true
  sleep 1
  gpg --homedir "$GH" --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key "Broker Local Test <test@localhost>" default default never >/dev/null 2>&1 || true
  KEYID="$(gpg --homedir "$GH" --list-keys --with-colons 2>/dev/null | awk -F: '/^pub/{print $5; exit}' || true)"
fi
if [ -n "$KEYID" ]; then
  HOME="$BWH" GNUPGHOME="$GH" pass init "$KEYID" >/dev/null 2>&1 || true
fi

"$REPO/broker/.venv/bin/python" "$REPO/tools/etest/seed_local.py" "${1:-}" >/dev/null

if [ ! -f "$ETEST/mock.pid" ] || ! kill -0 "$(cat "$ETEST/mock.pid")" 2>/dev/null; then
  python3 "$REPO/tools/etest/mock_upstream.py" --creds "$ETEST/mock-creds.json" --port 18098 \
    >"$ETEST/mock.log" 2>&1 &
  echo $! > "$ETEST/mock.pid"
fi

cd "$REPO/broker"
# BROKER_DATA 走短路径 symlink /tmp/bkr（macOS AF_UNIX sun_path ~104 上限：长路径下
# gpg-agent 的 S.gpg-agent.extra socket bind 失败即死 → legacy 登录恒 503）
BROKER_DATA="/tmp/bkr" PUBLIC_HOST=localhost RP_ID=localhost \
  BROWSER_PORT=9543 AGENT_PORT=19544 BW_ADAPTER=mock BW_PREWARM=0 \
  .venv/bin/python -m broker.main serve >>"$ETEST/broker.log" 2>&1 &
echo $! > "$ETEST/broker.pid"
sleep 2
echo "mock_pid=$(cat "$ETEST/mock.pid") broker_pid=$(cat "$ETEST/broker.pid")"
tail -4 "$ETEST/broker.log"