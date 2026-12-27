#!/bin/sh
# ad-hoc 凭证批准请求（批准即门禁，2026-12-21 所有者流程修正）。用法:
#   bw_adhoc.sh --ref <精确条目引用> [--upstream <origin>] [--alias <别名>]
#               [--auth basic|session_login] [--content-type form|json]
#               [--login-path <path>] [--login-body <json>]
#               [--session <json>] [--inject <json>] [reason]
#
# --content-type form：Flask 型表单登录（CSRF 隐藏域+session cookie，如 calibre-web）
# 用——broker 先 GET 登录页收割隐藏域与会话 cookie 再表单 POST，会话按 cookie 提取/注入。
# token 型 API 登录扩展（2026-12-22，表单登录型上游实证配套，仅 session_login）：
#   --login-path '<以 / 开头的路径，可带查询串>'   如 /api/auth 或
#       '/webapi/entry?api=demo.Auth&version=1&method=login'
#   --login-body  '<平面 JSON 字符串映射>'          值支持 {user}/{pass} 占位符，如
#       '{"Username":"{user}","Password":"{pass}"}'
#   --session     '<JSON>'                          {"kind":"json|setcookie|header","path":"data.sid"}
#   --inject      '<JSON>'                          {"kind":"bearer|header|cookie","name":"id"}
# 缺省：session.kind=json（提取响应 token 字段）、inject.kind=bearer。
# 流程（所有者定义）：检索与候选确认在对话中完成，不在批准页——
#   1. agent 按任务指令先检索：bw_search.sh <关键词>（仅元数据）
#   2. 在对话中列出候选条目，请所有者选择确认
#   3. 确认后才用本脚本以精确 --ref 发起批准请求，生成授权链接
#   4. 所有者在批准页 WebAuthn 批准（页面只读展示：条目/钉扎目的地/注入方式/登录规格）
#
# item_ref 必填且 broker 请求时即校验：不存在 → 404；条目无 URI 且未提供
# --upstream → 400（目的地钉扎不可跳过）。与 bw_request.sh <target>（预注册
# 模式）的区别：不要求 target 预注册/在 allowed_targets 里；批准后绑定为内存
# ephemeral target（容器重启即失，管理页可吊销/晋升持久）。
set -e
. "$(dirname "$0")/_common.sh"

REF="" ; UPSTREAM="" ; ALIAS="" ; AUTH="basic" ; CT="" ; REASON=""
LOGIN_PATH="" ; LOGIN_BODY="" ; SESSION_SPEC="" ; INJECT_SPEC=""
while [ $# -gt 0 ]; do
	case "$1" in
		--ref)          REF="${2:?--ref 缺值}"; shift 2 ;;
		--upstream)     UPSTREAM="${2:?--upstream 缺值}"; shift 2 ;;
		--alias)        ALIAS="${2:?--alias 缺值}"; shift 2 ;;
		--auth)         AUTH="${2:?--auth 缺值}"; shift 2 ;;
		--content-type) CT="${2:?--content-type 缺值}"; shift 2 ;;
		--login-path)   LOGIN_PATH="${2:?--login-path 缺值}"; shift 2 ;;
		--login-body)   LOGIN_BODY="${2:?--login-body 缺值}"; shift 2 ;;
		--session)      SESSION_SPEC="${2:?--session 缺值}"; shift 2 ;;
		--inject)       INJECT_SPEC="${2:?--inject 缺值}"; shift 2 ;;
		*)              REASON="$1"; shift ;;
	esac
done
[ -n "$REF" ] || { echo "[err] --ref 必填：先用 bw_search.sh 检索候选、对话中与所有者确认后再请求" >&2; exit 2; }
if [ -n "$CT" ]; then
	case "$CT" in form|json) ;; *) echo "[err] --content-type 仅支持 form|json" >&2; exit 2 ;; esac
	[ "$AUTH" = session_login ] || { echo "[err] --content-type 须配合 --auth session_login" >&2; exit 2; }
fi
if [ -n "$LOGIN_PATH$LOGIN_BODY$SESSION_SPEC$INJECT_SPEC" ]; then
	[ "$AUTH" = session_login ] || { echo "[err] token 型登录扩展字段须配合 --auth session_login" >&2; exit 2; }
fi
[ -n "$REASON" ] || REASON="agent 任务取密（$(hostname -s) 发起）"

BODY=$(python3 -c '
import json, sys
ref, upstream, alias, auth, reason = sys.argv[1:6]
ct, login_path = sys.argv[6], sys.argv[7]
login_body, session_s, inject_s = sys.argv[8], sys.argv[9], sys.argv[10]
a = {"type": auth}
if ct:
    a["content_type"] = ct
if login_path:
    a["login_path"] = login_path
if login_body:
    a["login_body"] = json.loads(login_body)   # 非法 JSON → 客户端即报错
if session_s:
    a["session"] = json.loads(session_s)
if inject_s:
    a["inject"] = json.loads(inject_s)
print(json.dumps({"item_ref": ref, "upstream": upstream, "alias": alias,
                  "auth": a, "reason": reason}))
' "$REF" "$UPSTREAM" "$ALIAS" "$AUTH" "$REASON" "$CT" "$LOGIN_PATH" \
	"$LOGIN_BODY" "$SESSION_SPEC" "$INJECT_SPEC")
bw_curl -X POST -H 'Content-Type: application/json' --data "$BODY" \
	"$BW_BASE/api/v1/approval/request"
