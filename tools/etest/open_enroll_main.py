#!/usr/bin/env python3
"""I 组助手：在主实例（9543）上创建一个 pending 入驻请求 + 一条长 reason ad-hoc 批准请求。

输出仅标识符（非秘密）：{"ok": true, "eid": "...", "agent_id": "..."}
入驻配对码不输出（页面展示语义，O-003；截图存档即可目测）。
长 reason ad-hoc：U7 截断展示靶——只提交不 verify（窗口保持关闭，进管理页 adhoc 列表）。
"""
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poc_d001 import AttackerAuthenticator  # noqa: E402

MB = "https://localhost:9543"
MA = "https://localhost:19544"
REPO = Path(__file__).resolve().parent.parent.parent
CERTS = REPO / ".etest-local" / "certs"

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

MCTX = ssl.create_default_context()
MCTX.check_hostname = False
MCTX.verify_mode = ssl.CERT_NONE
MCTX.load_cert_chain(str(CERTS / "etest-alpha.pem"), str(CERTS / "etest-alpha.key"))


def call(url, body=None, headers=None, ctx=CTX):
    data = body.encode() if isinstance(body, str) else body
    r = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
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

    # 1) 入驻请求（pending 态 → /enroll/{eid} 页可截图；不 verify，保持 pending）
    agent_id = f"i-group-ux-{int(__import__('time').time()*1000) % 10**9}"
    code = base64.urlsafe_b64encode(os.urandom(24)).decode()[:24]
    csr = atk.make_csr_pem(f"agent-{agent_id}")
    st, text = call(f"{MB}/enroll", json.dumps({"agent_id": agent_id, "csr_pem": csr.decode(), "code": code}))
    if st != 200:
        fail(f"enroll submit {st}: {text[:120]}")
    j = json.loads(text)
    eid = j.get("eid")
    if not eid:
        fail(f"enroll 无 eid: {text[:120]}")

    # 2) 长 reason ad-hoc 批准请求（U7 靶；不 verify → pending）
    long_reason = ("I-group U7 truncation probe: " + "长reason截断展示测试Aa0123 " * 12).strip()
    body = {"item_ref": "adhoc-token-item", "upstream": "http://127.0.0.1:18098",
            "alias": "i-ux-longreason", "reason": long_reason}
    st, text = call(f"{MA}/api/v1/approval/request", json.dumps(body), ctx=MCTX)
    if st != 200:
        fail(f"adhoc request {st}: {text[:120]}")
    aj = json.loads(text)

    print(json.dumps({"ok": True, "eid": eid, "agent_id": agent_id,
                      "adhoc_cid": aj.get("cid") or ""}))


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        fail(f"{type(e).__name__}: {e}")