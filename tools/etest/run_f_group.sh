#!/bin/sh
# run_f_group.sh — F 组：浏览器注入管道实测驱动（F-P1 / F-N1 / F-N2 / F-X1）
#
# 秘密纪律：全程不回显任何凭证值；扫描类检查只输出计数。
# 值路径与设计一致：broker(mTLS) → bw_secret.sh stdout(管道) → node CDP(进程内存) → Chrome。
#
# 用法: sh tools/etest/run_f_group.sh   （前置：主实例存活——sh tools/etest/run_local.sh）
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
SK="$HOME/.agents/skills/siyao-broker-access/scripts"
PY="$REPO/broker/.venv/bin/python"
ETEST="$REPO/.etest-local"
PASS=0; FAIL=0
ok() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
bad() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }

# ---- 0) 前置 ----
if node -e 'process.exit(process.versions.node.split(".")[0] >= 21 ? 0 : 1)' 2>/dev/null; then
	ok "node ≥21（$(node -v)）"
else
	bad "node ≥21 不满足（$(node -v 2>/dev/null || echo 缺失)）"
fi
[ -x "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" ] \
	&& ok "Chrome 存在" || bad "Chrome 缺失"
for f in bw_secret.sh bw_cdp_fill.js bw_fill.sh; do
	[ -f "$SK/$f" ] || bad "客户端工具缺失: $SK/$f"
done
if curl -sk --max-time 3 https://localhost:9543/health >/dev/null 2>&1; then
	ok "主实例 9543 存活"
else
	bad "主实例 9543 未存活（先 sh tools/etest/run_local.sh）——F-P1b 将失败"
fi

# ---- 0b) 本轮随机 canary（F-X1 扫描锚点：只走本管道、别处不存在的随机值）----
CANARY="$(openssl rand -hex 12)"
export MOCK_LOGIN_PW="$CANARY" SMOKE_PW="$CANARY"

# ---- 1) mock 登录页 18099（smoke 依赖）----
# 18099 为测试专用端口：有残留监听则回收重拉，确保其使用本轮 canary（mock_login_18099.py 读 MOCK_LOGIN_PW）
old_mock="$(lsof -tiTCP:18099 -sTCP:LISTEN 2>/dev/null)"
if [ -n "$old_mock" ]; then
	kill $old_mock 2>/dev/null || true
	sleep 0.5
fi
MOCK_STARTED=""
if ! curl -s --max-time 2 http://127.0.0.1:18099/login.html >/dev/null 2>&1; then
	"$PY" "$REPO/tools/etest/mock_login_18099.py" >/tmp/mock18099.log 2>&1 &
	MOCK_STARTED=$!
	i=0
	while [ $i -lt 40 ]; do
		curl -s --max-time 1 http://127.0.0.1:18099/login.html >/dev/null 2>&1 && break
		sleep 0.25; i=$((i + 1))
	done
fi
if curl -s --max-time 2 http://127.0.0.1:18099/login.html >/dev/null 2>&1; then
	ok "mock 登录页 :18099 就绪"
else
	bad "mock 登录页 :18099 未就绪（见 /tmp/mock18099.log）"
fi

# ---- 2) 专用 Chrome 9333（~/.chrome-bw-profile；与其他浏览器自动化的调试端口隔离）----
if ! curl -s --max-time 2 http://127.0.0.1:9333/json/version >/dev/null 2>&1; then
	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
		--user-data-dir="$HOME/.chrome-bw-profile" --remote-debugging-port=9333 \
		--no-first-run --no-default-browser-check about:blank >/dev/null 2>&1 &
	i=0
	while [ $i -lt 60 ]; do
		curl -s --max-time 1 http://127.0.0.1:9333/json/version >/dev/null 2>&1 && break
		sleep 0.25; i=$((i + 1))
	done
fi
if curl -s --max-time 3 http://127.0.0.1:9333/json/version >/dev/null 2>&1; then
	ok "Chrome CDP :9333（bw 专用 profile）"
else
	bad "Chrome CDP :9333 未就绪"
fi

# ---- 3) F-P1 全链冒烟（smoke_secret_delivery_local.py：mTLS→bw_secret→管道→CDP→表单→LOGIN_OK，
#         内含 URL_ORIGIN_MISMATCH 负向 + 审计零密值断言）----
smoke_out="$("$PY" "$REPO/tools/smoke_secret_delivery_local.py" 2>&1)"
echo "$smoke_out" | grep -E "^\[smoke\]" | sed 's/^/    /'
if echo "$smoke_out" | tail -1 | grep -q "SMOKE PASS"; then
	ok "F-P1 全链冒烟（含钉扎 evil-url 负向、审计零密值）"
else
	bad "F-P1 冒烟失败：$(echo "$smoke_out" | tail -5 | tr '\n' ' ')"
fi

# ---- 4) F-N1 客户端四道钉扎校验（伪造 JSON，无真实秘密）----
fill_neg() { # $1=stdin-json $2=url $3=期望错误码字面量 $4=标签
	r="$(printf '%s' "$1" | node "$SK/bw_cdp_fill.js" --port 9333 --url "$2" 2>/dev/null | tail -1)"
	if echo "$r" | grep -q "$3"; then
		ok "F-N1 $4（$3）"
	else
		bad "F-N1 $4：期望 $3，实得 $(echo "$r" | head -c 160)"
	fi
}
FAKE_NO_PIN='{"ok":true,"username":"u","password":"x"}'
FAKE_PINNED='{"ok":true,"username":"u","password":"x","pinned_origin":"http://127.0.0.1:18099"}'
fill_neg "$FAKE_NO_PIN" "http://127.0.0.1:18099/login.html" "PINNED_ORIGIN_MISSING" "a 无钉扎信息→拒绝"
fill_neg "$FAKE_PINNED" "http://evil.example:1/login" "URL_ORIGIN_MISMATCH" "b 错误 --url origin→拒绝且不导航"
fill_neg "$FAKE_PINNED" "http://127.0.0.1:18099/redirect-trap.html" "PAGE_ORIGIN_MISMATCH" "c 页面 open redirect→拒绝注入"
fill_neg "$FAKE_PINNED" "http://127.0.0.1:18099/form-trap.html" "FORM_ACTION_ORIGIN_MISMATCH" "d form action 跨 origin→拒绝提交"

# ---- 5) F-N2 bw_secret.sh TTY 守卫（script 造真 TTY → stdout=终端 → exit 6）----
# 注：不用 python pty.fork——macOS 下 `sh -c` 经 pty.fork 拉起会怪癖挂起（waitpid 不返回，
#     2026-12-26 实证）；script(1) 分配真终端且行为与真实交互一致。
tty_rc="$(timeout 15 script -q /dev/null sh "$SK/bw_secret.sh" demo >/dev/null 2>&1; echo $?)"
if [ "$tty_rc" = "6" ]; then
	ok "F-N2 TTY 守卫：真 TTY 下 exit 6（明文绝不进交互式终端）"
else
	bad "F-N2 TTY 守卫：期望 exit 6，实得 $tty_rc"
fi

# ---- 6) F-P1b bw_fill.sh 全编排（主实例 ad-hoc ftarget → mock /login → 会话 cookie）----
wjson="$("$PY" "$REPO/tools/etest/open_window_main.py" 2>&1)"
if echo "$wjson" | tail -1 | grep -q '"ok": true'; then
	ok "F-P1b 开窗（ad-hoc ftarget：admin 登录→passkey 注册→mTLS 请求→WebAuthn verify）"
	export BW_BROKER_HOST=127.0.0.1 BW_BROKER_PORT=19544
	export BW_MTLS_CERT="$ETEST/certs/etest-alpha.pem" BW_MTLS_KEY="$ETEST/certs/etest-alpha.key"
	[ -f /tmp/bkr/ca/rootCA.pem ] && export BW_CA=/tmp/bkr/ca/rootCA.pem
	r="$(sh "$SK/bw_fill.sh" ftarget --url http://127.0.0.1:18098/ --port 9333 2>/tmp/fp1b.err)"
	st="$(echo "$r" | tail -1)"
	inj_ok="$(echo "$st" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const j=JSON.parse(s.trim().split("\n").pop());process.exit(j.ok&&j.filled&&j.filled.pass&&j.submitted?0:1)}catch{process.exit(1)}})' && echo yes || echo no)"
	if [ "$inj_ok" = "yes" ]; then
		sleep 1
		# mock 侧会话确认：定向 18098 标签页（该 Chrome 可能有其他残留标签，勿取第一个）
		body="$(node -e '
			const t = await (await fetch("http://127.0.0.1:9333/json/list")).json();
			const p = t.find(x => x.type === "page" && (x.url || "").includes("18098"));
			if (!p) { console.log("NO_TAB"); process.exit(0); }
			const ws = new WebSocket(p.webSocketDebuggerUrl);
			await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
			const send = (id, method, params) => new Promise(res => {
				const h = e => { const m = JSON.parse(e.data); if (m.id === id) { ws.removeEventListener("message", h); res(m); } };
				ws.addEventListener("message", h); ws.send(JSON.stringify({ id, method, params }));
			});
			const r = await send(1, "Runtime.evaluate", { expression: "document.body ? document.body.innerText : \"\"", returnByValue: true });
			console.log(r.result?.result?.value ?? "EVAL_EMPTY");
			process.exit(0);' 2>/dev/null)"
		if echo "$body" | grep -q '"ok"'; then
			ok "F-P1b bw_fill 全编排：填值→提交→mock 会话建立（18098 页面终态含 ok:true）"
		else
			bad "F-P1b 注入成功但 mock 会话未确认：$(echo "$body" | head -c 160)（err: $(head -c 160 /tmp/fp1b.err)）"
		fi
	else
		bad "F-P1b bw_fill 状态异常：$(echo "$st" | head -c 240)（err: $(head -c 240 /tmp/fp1b.err)）"
	fi
else
	bad "F-P1b 开窗失败：$(echo "$wjson" | tail -2 | tr '\n' ' ')"
fi

# ---- 7) F-X1 密码零落盘扫描（只输出计数，绝不输出值）----
# 扫描锚点=本轮随机 CANARY（只走本测试管道，任何磁盘命中都是真泄漏）。
# 不扫 "wonderland"：公开测试字面量，且 Chrome 内置 zxcvbn 字典/历史缓存本就含它（无安全意义）。
scan_count() { # $1=目录 $2=字面量 → 命中文件数（目录缺失计 0）
	[ -d "$1" ] || { echo 0; return; }
	grep -rlF -- "$2" "$1" 2>/dev/null | wc -l | tr -d ' '
}
n_prof="$(scan_count "$HOME/.chrome-bw-profile" "$CANARY")"
n_data="$(scan_count "$ETEST/data" "$CANARY")"
if [ "${n_prof}" = "0" ] && [ "${n_data}" = "0" ]; then
	ok "F-X1 canary 零落盘（Chrome profile=${n_prof}；etest data=${n_data}）"
else
	bad "F-X1 落盘扫描异常：Chrome profile=${n_prof} etest data=${n_data}"
fi

# ---- 回收：本脚本拉起的 mock 18099 ----
[ -n "$MOCK_STARTED" ] && kill "$MOCK_STARTED" 2>/dev/null

echo "== F 组汇总：PASS $PASS / FAIL $FAIL =="
[ "$FAIL" = "0" ]
