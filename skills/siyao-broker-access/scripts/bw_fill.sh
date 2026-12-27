#!/bin/sh
# bw_fill.sh — 编排：broker 取密 → stdin 管道 → node CDP 注入真实 Chrome 登录表单。
#
# 用法: bw_fill.sh <target> --url <登录页URL> [--port 9333] [--user-sel CSS] [--pass-sel CSS] [--submit-sel CSS]
#   target   = 批准后的别名（ad-hoc）或预注册目标名
#   --url    = 目标站点登录页（必填；须与批准时钉扎的 origin 一致，浏览器注入不校验上游但授权侧校验）
#   --port   = 专用 Chrome CDP 端口（默认 9333，独立 profile ~/.chrome-bw-profile，与京东 9222 隔离）
#
# 密码路径：broker(mTLS) → bw_secret.sh stdout(管道) → node stdin(进程内存) → Runtime.evaluate → 页面表单。
# LLM 上下文只见状态 JSON（无密值）。脚本自身不回显、不落盘。
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)

TARGET=""
URL=""
PORT="9333"
FWD_ARGS=""
while [ $# -gt 0 ]; do
	case "$1" in
	--url) URL="${2:-}"; shift 2 ;;
	--port) PORT="${2:-}"; shift 2 ;;
	-*) FWD_ARGS="$FWD_ARGS $1"; [ "${2:-}" != "" ] && [ "${2#-}" = "$2" ] && FWD_ARGS="$FWD_ARGS $2" && shift 2 || shift ;;
	*) TARGET="$1"; shift ;;
	esac
done

if [ -z "$TARGET" ] || [ -z "$URL" ]; then
	echo "usage: bw_fill.sh <target> --url <登录页URL> [--port 9333] [--user-sel …] [--pass-sel …] [--submit-sel …]" >&2
	exit 2
fi

# 1) 确保专用 Chrome 存活（独立 profile，无头可选；jd_session.sh 同款模式）
if ! curl -sS --max-time 2 "http://127.0.0.1:$PORT/json/version" >/dev/null 2>&1; then
	PROFILE="$HOME/.chrome-bw-profile"
	mkdir -p "$PROFILE"
	CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	[ -x "$CHROME" ] || { echo "[err] 未找到 Google Chrome：$CHROME" >&2; exit 3; }
	"$CHROME" --user-data-dir="$PROFILE" --remote-debugging-port="$PORT" \
		--no-first-run --no-default-browser-check about:blank >/dev/null 2>&1 &
	# 等待 CDP 就绪（最多 15s）
	i=0
	while [ $i -lt 60 ]; do
		curl -sS --max-time 1 "http://127.0.0.1:$PORT/json/version" >/dev/null 2>&1 && break
		sleep 0.25; i=$((i + 1))
	done
fi

# 2) 取密 → 管道注入（密码只在这条管道里；shell 变量不落盘不回显）
"$HERE/bw_secret.sh" "$TARGET" | node "$HERE/bw_cdp_fill.js" --port "$PORT" --url "$URL" $FWD_ARGS