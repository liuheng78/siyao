#!/usr/bin/env python3
"""F-P1 助手：在主实例（9543/19544 + mock 18098）上开一个批准窗口。

流程：admin 登录 → 注册伪造 passkey → agent mTLS 发 ad-hoc 批准请求
（adhoc-token-item，username=mockuser 面）→ 取挑战 → WebAuthn 断言 verify → 窗口开启。

输出仅状态（无秘密）：{"ok": true, "cid8": "…"} 或 {"ok": false, "error": "…"}。
前置：主实例存活（sh tools/etest/run_local.sh 或 run_matrix 复位后常驻）。
"""
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poc_d001 import AttackerAuthenticator  # noqa: E402

MB = "https://localhost:9543"
MA = "https://localhost:19544"
ADMIN_PW = "matrix-admin-pw-6Yt4kQ"   # 仅本地实例（与 run_matrix 同常量）
REPO = Path(__file__).resolve().parent.parent.parent
CERTS = REPO / ".etest-local" / "certs"

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

MCTX = ssl.create_default_context()
MCTX.check_hostname = False
MCTX.verify_mode = ssl.CERT_NONE
MCTX.load_cert_chain(str(CERTS / "etest-alpha.pem"), str(CERTS / "etest-alpha.key"))


def call(url, body=None, headers=None, ctx=CTX, method=None):
    data = body.encode() if isinstance(body, str) else body
    if method is None:
        method = "POST" if data is not None else "GET"
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=15) as resp:
            return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def fail(msg):
    print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
    sys.exit(1)


def main():
    atk = AttackerAuthenticator("localhost", MB)

    # 1) admin 会话（login 的 Set-Cookie 即会话凭证）
    cookie = ""
    req = urllib.request.Request(f"{MB}/admin/api/login",
                                 data=json.dumps({"password": ADMIN_PW}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=15) as resp:
            resp.read()
            sc = resp.headers.get("set-cookie", "")
            cookie = sc.split(";")[0].replace("broker_admin=", "")
    except urllib.error.HTTPError as e:
        fail(f"admin login {e.code}: {e.read().decode(errors='replace')[:120]}")
    if not cookie:
        fail("login 未返回 broker_admin cookie")
    hdr = {"Cookie": f"broker_admin={cookie}", "Origin": MB}

    # 2) 注册伪造 passkey（管理员会话闸之后——D-001 修复回归面）
    st, text = call(f"{MB}/admin/api/passkeys/register-begin", None, hdr, method="POST")
    if st != 200:
        fail(f"register-begin {st}: {text[:120]}")
    j = json.loads(text)
    cred = atk.registration_credential(j["options"]["challenge"])
    st, text = call(f"{MB}/admin/api/passkeys/register-finish",
                    json.dumps({"state": j["state"], "credential": cred}), hdr)
    if st != 200:
        fail(f"register-finish {st}: {text[:120]}")

    # 3) agent mTLS ad-hoc 批准请求（mockuser 面 → mock /login 可验证）
    body = {"item_ref": "adhoc-token-item", "upstream": "http://127.0.0.1:18098",
            "alias": "ftarget", "reason": "F-P1 browser pipeline"}
    st, text = call(f"{MA}/api/v1/approval/request", json.dumps(body), ctx=MCTX)
    if st != 200:
        fail(f"approval request {st}: {text[:120]}")
    cid = json.loads(text).get("cid")
    if not cid:
        fail(f"approval request 无 cid: {text[:120]}")

    # 4) 取挑战 → WebAuthn 断言 → verify 开窗
    st, html = call(f"{MB}/approve/{cid}")
    if st != 200:
        fail(f"approve page {st}")
    m = re.search(r'"challenge"\s*:\s*"([A-Za-z0-9_-]+)"', html)
    if not m:
        fail("批准页无 challenge")
    import base64
    chal = base64.urlsafe_b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
    assertion = atk.assertion_credential(chal)
    st, text = call(f"{MB}/approve/{cid}/verify", json.dumps({"credential": assertion}))
    if st != 200:
        fail(f"verify {st}: {text[:120]}")
    print(json.dumps({"ok": True, "cid8": cid[:8], "cid": cid}))


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        fail(f"{type(e).__name__}: {e}")
