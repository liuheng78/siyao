#!/bin/sh
# 经 broker 注入认证调用目标 API。凭证注入发生在 broker 服务端——明文密码
# 永不经过本进程/LLM 上下文，agent 只见业务响应。
# 用法:
#   bw_proxy.sh <target> [method] [path]        （GET 默认；body 从 stdin）
#   echo '{"k":1}' | bw_proxy.sh <target> POST /some/path
# 示例: bw_proxy.sh my-service GET /api/admin/list
set -e
. "$(dirname "$0")/_common.sh"
TARGET="${1:?用法: bw_proxy.sh <target> [method] [path]}"
METHOD="${2:-GET}"
P="${3:-/}"
case "$P" in /*) ;; *) P="/$P" ;; esac
if [ -t 0 ]; then
	bw_curl -X "$METHOD" "$BW_BASE/proxy/$TARGET$P"
else
	# 有 stdin body 时默认补 Content-Type: application/json——curl --data-binary 不自动加，
	# 缺省 form-urlencoded 会让 Express 类后端解析不出 body（2026-12-21 所有者实测 DPN "Param missing"）。
	# BW_CONTENT_TYPE 可覆盖（如上游要表单就设 application/x-www-form-urlencoded；置空=回到 curl 缺省 form-urlencoded）。
	# broker 侧透传此头（_STRIP_REQ 不剥 content-type），已本地 TLS echo 实测。
	CT="${BW_CONTENT_TYPE-application/json}"
	if [ -n "$CT" ]; then
		bw_curl -X "$METHOD" -H "Content-Type: $CT" --data-binary @- "$BW_BASE/proxy/$TARGET$P"
	else
		bw_curl -X "$METHOD" --data-binary @- "$BW_BASE/proxy/$TARGET$P"
	fi
fi
