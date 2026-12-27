"""password_encoding=rsa_pkcs1_v15 单测：broker 用嵌入公钥 PKCS#1 v1.5 加密密码，
上游（模拟 DEEPER）私钥解密必须还原出正确明文；错误编码/缺公钥时报结构错误不泄值。
"""
import asyncio
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import broker.proxy as proxy_mod
from broker.proxy import SessionLoginError, forward

UP_USER = "admin"
UP_PASS = "fixture-test-pw-18ch"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SPKI_B64 = base64.b64encode(_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


class FakeUpstream(BaseHTTPRequestHandler):
    login_count = 0
    last_body = None
    decrypted_pw = None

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
                ct = base64.b64decode(body.get("password", ""))
                pw = _KEY.decrypt(ct, padding.PKCS1v15()).decode()
            except Exception:
                type(self).decrypted_pw = None
                return self._json(500, {"decryptionError": "Failed to decrypt password"})
            type(self).decrypted_pw = pw
            if pw != UP_PASS:
                return self._json(400, {"wrongPassword": "Password incorrect"})
            return self._json(200, {"token": "rsa-tok-1", "user": UP_USER})
        # 业务路由：验 Bearer
        if self.headers.get("Authorization") == "Bearer rsa-tok-1":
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
    FakeUpstream.decrypted_pw = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    proxy_mod._SESSIONS.clear()


def _cfg(port, **auth_over):
    auth = {
        "type": "session_login",
        "login_path": "/api/admin/login",
        "login_body": {"username": "{user}", "password": "{pass}"},
        "password_encoding": "rsa_pkcs1_v15",
        "rsa_public_key_spki_b64": SPKI_B64,
        "session": {"kind": "json", "path": "token"},
        "inject": {"kind": "bearer"},
    }
    auth.update(auth_over)
    return {"upstream": f"http://127.0.0.1:{port}", "auth": auth}


def _call(cfg, password=UP_PASS):
    return asyncio.run(forward(cfg, "GET", "/anything", "", [], b"",
                               UP_USER, password, target="rsa1"))


def test_rsa_login_happy_path(upstream):
    status, hdrs, body = _call(_cfg(upstream))
    assert status == 200
    assert json.loads(body) == {"ok": True}  # 业务响应透传；token 留在 broker 内存
    # 上游私钥解密还原出正确密码；线上报文里 password 字段是密文而非明文
    assert FakeUpstream.decrypted_pw == UP_PASS
    sent = FakeUpstream.last_body["password"]
    assert sent != UP_PASS
    assert base64.b64decode(sent)  # 合法 base64 RSA 密文
    assert proxy_mod._SESSIONS.get("rsa1") == "rsa-tok-1"
    # 会话缓存：第二次不再登录
    assert _call(_cfg(upstream))[0] == 200
    assert FakeUpstream.login_count == 1


def test_missing_spki_raises_structural_error(upstream):
    cfg = _cfg(upstream, rsa_public_key_spki_b64="")
    with pytest.raises(SessionLoginError) as ei:
        _call(cfg)
    assert "rsa_public_key_spki_b64" in str(ei.value)
    assert UP_PASS not in str(ei.value)
    assert "rsa1" not in proxy_mod._SESSIONS


def test_unknown_encoding_rejected(upstream):
    cfg = _cfg(upstream, password_encoding="aes256")
    with pytest.raises(SessionLoginError) as ei:
        _call(cfg)
    assert "未知 password_encoding" in str(ei.value)


def test_plaintext_password_never_in_exception(upstream):
    # 即使上游拒绝，异常文本也不含明文密码
    cfg = _cfg(upstream, encrypt_password_field="nonexistent")
    with pytest.raises(SessionLoginError) as ei:
        _call(cfg)
    assert UP_PASS not in str(ei.value)
