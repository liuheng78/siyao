#!/usr/bin/env python3
"""本地全链路冒烟（一次性验证工具，2026-12-23）：

隔离 broker（mock 适配器 + 临时数据目录）→ mTLS ad-hoc 批准请求 → 模拟 WebAuthn
验签开窗 → bw_secret.sh 取密（管道，密值不落对话）→ bw_cdp_fill.js 注入真实
Chrome → mock 登录页显示 LOGIN_OK；并验证审计永不含密值。

用法: .venv/bin/python tools/smoke_secret_delivery_local.py
依赖: 127.0.0.1:9333 有 CDP Chrome（bw_fill 逻辑外自行拉起即可）；18099 mock
     登录页（python3 -m http.server，表单校验 alice/wonderland）。
"""
import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent          # bitwarden-auth/
BROKER_DIR = REPO / "broker"
SCRIPTS = Path.home() / ".agents/skills/siyao-broker-access/scripts"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ---- 环境隔离：必须在 import broker.config 之前 ----
DATA = Path(tempfile.mkdtemp(prefix="bw-smoke-"))
AGENT_PORT, BROWSER_PORT = free_port(), free_port()
os.environ.update({
    "BROKER_DATA": str(DATA), "BW_ADAPTER": "mock",
    "PUBLIC_HOST": "siyao.example.com", "RP_ID": "localhost",
    "AGENT_PORT": str(AGENT_PORT), "BROWSER_PORT": str(BROWSER_PORT),
    "ADMIN_COOKIE_SECURE": "0", "BW_PREWARM": "0", "BW_FETCH_ASYNC": "0",
})
sys.path.insert(0, str(BROKER_DIR))
sys.path.insert(0, str(BROKER_DIR / "tests"))

import broker.config as cfg                            # noqa: E402
from broker import ca as ca_mod                          # noqa: E402
from test_e2e import FakeAuthenticator, register_agent    # noqa: E402

import os as _os
PW = _os.environ.get("SMOKE_PW", "wonderland")   # 可被驱动脚本注入随机 canary；仅进程内比较，绝不打印
USER = "alice"

# ---- 播种：CA / server 证书 / agent 注册 / webauthn 凭证 / mock vault ----
ca_mod.generate_root_ca()
ca_mod.ensure_server_cert()
cfg.ensure_dirs()

authn = FakeAuthenticator()
cid_webauthn = base64.urlsafe_b64encode(b"smoke-cred").decode().rstrip("=")
cfg.save_json_atomic(cfg.WEBAUTHN_FILE, {cid_webauthn: {
    "public_key": authn.public_key_b64(), "sign_count": 0,
    "label": "smoke", "created": "2026-12-23T00:00:00+00:00",
}})
cfg.save_json_atomic(cfg.MOCK_VAULT, {
    "smoke-item": {"name": "Smoke Example", "username": USER, "password": PW,
                    "uris": ["http://127.0.0.1:18099/login.html"]}})

# agent 证书：签发 + 登记（register_agent 每次新签随机密钥，须用其返回的私钥）
cert_pem, key_pem, fp = register_agent(None, "smoke-agent", [], [])
(DATA / "smoke.pem").write_bytes(cert_pem)
(DATA / "smoke.key").write_bytes(key_pem)
os.chmod(DATA / "smoke.key", 0o600)

# ---- 启动 broker 子进程 ----
env = dict(os.environ)
proc = subprocess.Popen(
    [str(BROKER_DIR / ".venv/bin/python"), "-m", "broker.main", "serve"],
    cwd=str(BROKER_DIR), env=env,
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

deadline = time.time() + 30
while time.time() < deadline:
    try:
        socket.create_connection(("127.0.0.1", AGENT_PORT), timeout=1).close()
        break
    except OSError:
        time.sleep(0.3)
else:
    out = proc.stdout.read() if proc.stdout else ""
    proc.kill()
    print(out, file=sys.stderr)
    raise SystemExit("broker 启动失败")
print(f"[smoke] broker up: agent={AGENT_PORT} browser={BROWSER_PORT} data={DATA}",
      file=sys.stderr)

client_env = dict(env)
client_env.update({"BW_BROKER_HOST": "127.0.0.1", "BW_BROKER_PORT": str(AGENT_PORT),
                   "BW_MTLS_CERT": str(DATA / "smoke.pem"),
                   "BW_MTLS_KEY": str(DATA / "smoke.key"),
                   "BW_CA": str(cfg.AGENT_CA_PEM)})

ok = True
try:
    # ---- 1. mTLS ad-hoc 批准请求（bw_adhoc.sh）----
    r = subprocess.run(
        ["sh", str(SCRIPTS / "bw_adhoc.sh"), "--ref", "smoke-item",
         "--upstream", "http://127.0.0.1:18099", "--alias", "smoke-target",
         "smoke local chain"],
        env=client_env, capture_output=True, text=True, timeout=30)
    body = json.loads(r.stdout)
    assert body.get("cid"), f"approval request 失败: {r.stdout} {r.stderr}"
    cid = body["cid"]
    print(f"[smoke] approval requested: cid={cid[:12]}… target={body.get('target')}",
          file=sys.stderr)

    # ---- 2. 取挑战并模拟 WebAuthn 验签（等价于所有者在批准页点批准）----
    import ssl
    import urllib.request
    ctx = ssl.create_default_context(cafile=str(cfg.AGENT_CA_PEM))
    with urllib.request.urlopen(f"https://127.0.0.1:{BROWSER_PORT}/approve/{cid}",
                                context=ctx, timeout=10) as resp:
        html = resp.read().decode()
    marker = '<script type="application/json" id="page-data">'
    page_data = json.loads(html.split(marker, 1)[1].split("</script>", 1)[0])
    challenge = base64.urlsafe_b64decode(page_data["getOpts"]["challenge"] + "==")
    cred = authn.assertion(challenge)
    cred["id"] = cid_webauthn
    cred["rawId"] = cid_webauthn
    verify_req = urllib.request.Request(
        f"https://127.0.0.1:{BROWSER_PORT}/approve/{cid}/verify",
        data=json.dumps({"credential": cred}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(verify_req, context=ctx, timeout=15) as resp:
        vres = json.loads(resp.read())
    assert vres.get("ok") is True, f"verify 失败: {vres}"
    print(f"[smoke] window opened (window_seconds={vres.get('window_seconds')})",
          file=sys.stderr)

    # ---- 3. bw_secret.sh 取密（管道；密值不进对话）----
    time.sleep(0.5)
    sec = subprocess.run(["sh", str(SCRIPTS / "bw_secret.sh"), "smoke-target"],
                         env=client_env, capture_output=True, text=True, timeout=30)
    assert sec.returncode == 0, f"bw_secret.sh 失败 rc={sec.returncode}: {sec.stderr[:200]}"
    sdata = json.loads(sec.stdout.strip())
    checks = {
        "ok": sdata.get("ok") is True,
        "target": sdata.get("target") == "smoke-target",
        "username": sdata.get("username") == USER,
        "password_matches": sdata.get("password") == PW,   # 只输出布尔
        "pinned_origin": sdata.get("pinned_origin") == "http://127.0.0.1:18099",  # 钉扎随密交付
    }
    print("[smoke] secret delivery:", json.dumps(checks), file=sys.stderr)
    ok = ok and all(checks.values())

    # ---- 3b. 目的地钉扎负向：--url 指向他人 origin（诱导场景）必须被拒绝且不导航 ----
    neg = subprocess.run(
        ["node", str(SCRIPTS / "bw_cdp_fill.js"), "--port", "9333",
         "--url", "http://evil.example:1/login"],
        input=sec.stdout, env=client_env, capture_output=True, text=True, timeout=30)
    neg_json = neg.stdout.strip().splitlines()[-1] if neg.stdout.strip() else ""
    neg_ok = False
    try:
        nd = json.loads(neg_json)
        neg_ok = nd.get("ok") is False and nd.get("error") == "URL_ORIGIN_MISMATCH"
    except Exception:
        pass
    print(f"[smoke] pin enforcement (evil --url): rejected={neg_ok}", file=sys.stderr)
    ok = ok and neg_ok

    # ---- 4. 管道注入真实 Chrome（bw_cdp_fill.js）----
    fill = subprocess.run(
        ["node", str(SCRIPTS / "bw_cdp_fill.js"), "--port", "9333",
         "--url", "http://127.0.0.1:18099/login.html"],
        input=sec.stdout, env=client_env, capture_output=True, text=True, timeout=60)
    fdata = json.loads(fill.stdout.strip().splitlines()[-1]) if fill.stdout.strip() else {}
    print("[smoke] cdp fill:", json.dumps(fdata), file=sys.stderr)
    ok = ok and fdata.get("ok") is True and fdata.get("filled", {}).get("pass") is True

    # ---- 5. 页面终态：受控表单必须显示 LOGIN_OK ----
    reader = ("const t=await (await fetch('http://127.0.0.1:9333/json/list')).json();"
              "const p=t.find(x=>x.type==='page'&&(x.url||'').includes('18099'));"
              "if(!p){console.log('NO_PAGE');process.exit(1)}"
              "const ws=new WebSocket(p.webSocketDebuggerUrl);"
              "await new Promise(r=>ws.onopen=r);"
              "ws.send(JSON.stringify({id:1,method:'Runtime.evaluate',"
              "params:{expression:'document.getElementById(\"result\").textContent',returnByValue:true}}));"
              "ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id===1){console.log(m.result?.result?.value||'EMPTY');process.exit(0)}};"
              "setTimeout(()=>{console.log('TIMEOUT');process.exit(1)},8000);")
    rd = subprocess.run(["node", "-e", reader], capture_output=True, text=True, timeout=20)
    page_state = rd.stdout.strip()
    print(f"[smoke] page terminal state: {page_state!r}", file=sys.stderr)
    ok = ok and page_state == "LOGIN_OK"

    # ---- 6. 审计不含密值 ----
    audit_text = ""
    for f in DATA.rglob("*"):
        if f.is_file() and f.suffix in (".jsonl", ".log", ".json") and "mock-vault" not in f.name:
            audit_text += f.read_text(errors="ignore")
    leak = PW in audit_text
    has_event = "secret_delivered" in audit_text
    print(f"[smoke] audit: secret_delivered={has_event} password_leak={leak}",
          file=sys.stderr)
    ok = ok and has_event and not leak

except Exception:
    import traceback
    traceback.print_exc()
    ok = False
finally:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()

print(("SMOKE PASS" if ok else "SMOKE FAIL"), file=sys.stderr)
sys.exit(0 if ok else 1)