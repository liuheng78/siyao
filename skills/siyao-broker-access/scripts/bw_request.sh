#!/bin/sh
# 发起凭证批准请求。用法: bw_request.sh <target> [reason]
# 输出 JSON 含 cid 与 approval_url——把 approval_url 交给所有者，由其在浏览器
# （https://siyao.example.com:9443/approve/<cid>）以 WebAuthn/页面点击批准。
# 待批挑战 TTL 300s；批准成功后开启凭证窗口（trust_ttl 滚动续期）。
set -e
. "$(dirname "$0")/_common.sh"
TARGET="${1:?用法: bw_request.sh <target> [reason]}"
REASON="${2:-agent 任务取密（$(hostname -s) 发起）}"
BODY=$(python3 -c 'import json,sys; print(json.dumps({"target":sys.argv[1],"reason":sys.argv[2]}))' "$TARGET" "$REASON")
bw_curl -X POST -H 'Content-Type: application/json' --data "$BODY" \
	"$BW_BASE/api/v1/approval/request"
