"""password_encoding=rsa_oaep_sha1 单测：browserify-rsa 系 polyfill 默认填充为 OAEP(SHA-1)。

验证：broker 产出的密文可被持有私钥的一方以 OAEP(MGF1-SHA1, 空label) 解开并还原明文；
且每次加密密文不同（OAEP 随机化）；错误编码路径不泄明文。
"""
import asyncio
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import broker.proxy as proxy_mod
from broker.proxy import SessionLoginError, forward, rsa_encrypt_oaep_sha1

UP_USER = "admin"
UP_PASS = "fixture-test-pw-18ch"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SPKI_B64 = base64.b64encode(_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def _decrypt_oaep_sha1(b64_ct: str) -> str:
    ct = base64.b64decode(b64_ct)
    return _KEY.decrypt(ct, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA1()),
        algorithm=hashes.SHA1(),
        label=None)).decode()


class FakeUpstream(BaseHTTPRequestHandler):
    login_count = 0
    last_body = None

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if self.path == "/api/admin/login":
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return self._json(400, {"badJson": True})
            type(self).login_count += 1
            type(self).last_body = body
            if body.get("username") != UP_USER:
                return self._json(400, {"wrongUsername": "Username incorrect"})
            try:
                pw = _decrypt_oaep_sha1(body.get("password", ""))
            except Exception:
                return self._json(500, {"decryptionError": "Failed to decrypt password"})
            if pw != UP_PASS:
                return self._json(400, {"wrongPassword": "Password incorrect"})
            # cookie 会话：模拟 DEEPER 真实行为（Set-Cookie + {"success":true}）
            data = json.dumps({"success": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", f"sess1=oaep-tok-1; Max-Age=3600; Path=/")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if "sess1=oaep-tok-1" in (self.headers.get("Cookie") or ""):
            return self._json(200, {"ok": True})
        return self._json(401, {"notAuthenticated": True})

    def do_POST(self):
        self._handle("POST")

    def do_GET(self):
        self._handle("GET")


@pytest.fixture()
def upstream():
    FakeUpstream.login_count = 0
    FakeUpstream.last_body = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    proxy_mod._SESSIONS.clear()


def _cfg(port):
    return {"upstream": f"http://127.0.0.1:{port}", "auth": {
        "type": "session_login",
        "login_path": "/api/admin/login",
        "login_body": {"username": "{user}", "password": "{pass}"},
        "password_encoding": "rsa_oaep_sha1",
        "rsa_public_key_spki_b64": SPKI_B64,
        "session": {"kind": "setcookie"},
        "inject": {"kind": "cookie"},
    }}


def test_oaep_roundtrip_and_login(upstream):
    # 自洽：broker 加密 → 私钥 OAEP-SHA1 解密还原
    ct1 = rsa_encrypt_oaep_sha1(SPKI_B64, UP_PASS)
    ct2 = rsa_encrypt_oaep_sha1(SPKI_B64, UP_PASS)
    assert _decrypt_oaep_sha1(ct1) == UP_PASS
    assert ct1 != ct2  # OAEP 随机化：每次密文不同
    # 完整登录流
    status, _, body = asyncio.run(forward(_cfg(upstream), "GET", "/x", "", [], b"",
                                          UP_USER, UP_PASS, target="oaep1"))
    assert status == 200
    assert json.loads(body) == {"ok": True}
    assert _decrypt_oaep_sha1(FakeUpstream.last_body["password"]) == UP_PASS
    assert FakeUpstream.last_body["password"] != UP_PASS  # 线上是密文
    assert proxy_mod._SESSIONS.get("oaep1") == "sess1=oaep-tok-1"


def test_oaep_missing_spki_no_leak(upstream):
    cfg = _cfg(upstream)
    cfg["auth"]["rsa_public_key_spki_b64"] = ""
    with pytest.raises(SessionLoginError) as ei:
        asyncio.run(forward(cfg, "GET", "/x", "", [], b"", UP_USER, UP_PASS, target="oaep2"))
    assert UP_PASS not in str(ei.value)
    assert "rsa_oaep" in str(ei.value)
