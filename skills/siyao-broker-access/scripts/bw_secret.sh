#!/bin/sh
# bw_secret.sh — 本地取密：mTLS → broker POST /api/v1/secret → stdout 单行 JSON（含明文）。
#
# ⚠⚠ 硬规则 ⚠⚠
#   本脚本输出含明文凭证，**只可作管道源**（bw_fill.sh 或管道进本地进程）。
#   绝不直接在终端裸跑（本脚本检测到 stdout 是 TTY 会拒绝）、绝不 cat/echo、
#   绝不落盘、绝不进环境变量快照、绝不进 LLM 对话上下文。
#   agent 用法示例（密码零上下文，正确姿势）：
#     bw_secret.sh <target> | node bw_cdp_fill.js --port 9333 --url https://…/login
#     （或直接 bw_fill.sh <target> --url …，自带 Chrome 拉起）
#   门禁与 /proxy 一致：须先有所有者的 WebAuthn 批准窗口存活（ad-hoc：bw_adhoc.sh 发请求→
#   所有者批准→绑定钉扎 origin），否则 broker 回 WINDOW_NOT_OPEN。
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/_common.sh"

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
	echo "usage: bw_secret.sh <target>   # target=批准后的别名或注册目标名（bw_adhoc.sh 输出可查）" >&2
	exit 2
fi
# TTY 防护：明文绝不进交互式终端（也就不会进对话）。管道/重定向才放行。
if [ -t 1 ]; then
	echo "[refuse] stdout 是终端——本脚本输出含明文密码，只可作管道源（| bw_fill/bw_cdp_fill 或 > /dev/null 弃用）" >&2
	exit 6
fi

resp=$(bw_curl -X POST "$BW_BASE/api/v1/secret" \
	-H 'Content-Type: application/json' \
	-d "{\"target\": $(printf '%s' "$TARGET" | jq -Rs .)}") || {
	echo '{"ok":false,"error":"CURL_FAILED"}' >&2; exit 4; }

# broker _ok 为平铺结构：{target, username, password, pinned_origin, window_seconds, note}；
# 错误结构：{error, error_code, action?}。成功→stdout 单行 JSON（供管道）；失败→stderr。
if printf '%s' "$resp" | jq -e 'has("password") and (.password != null)' >/dev/null 2>&1; then
	# pinned_origin 必须透传给注入器（fail-closed：缺失即拒绝注入）
	printf '%s\n' "$resp" | jq -c '{ok:true, target, username, password, pinned_origin, window_seconds}'
else
	printf '%s\n' "$resp" | jq -c 'if .error_code then {ok:false, error_code, error} else {ok:false, error:"UNEXPECTED_RESPONSE"} end' >&2
	exit 5
fi