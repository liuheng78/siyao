"""session_login 类型目标单测：登录→会话持有→注入→401 重登→错误形状不泄值。

用 asyncio.run() 直调 forward()，不依赖 pytest-asyncio 配置。
"""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import broker.proxy as proxy_mod
from broker.proxy import SessionLoginError, forward

UP_USER = "admin"
UP_PASS = "s3cret-pw"


class FakeUpstream(BaseHTTPRequestHandler):
    """模拟 DEEPER 型上游：POST /api/admin/login 发 token；/api/protected 验 Bearer。"""

    token = "fake-jwt-token-1"
    login_count = 0

    def log_message(self, *args):
        pass

    def _json(self, code: int, obj: dict):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if self.path == "/api/admin/login":
            type(self).login_count += 1
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return self._json(400, {"error": "bad json"})
            if body.get("username") == UP_USER and body.get("password") == UP_PASS:
                return self._json(200, {"token": type(self).token, "user": UP_USER})
            return self._json(400, {"wrongPassword": "Password incorrect"})
        if self.path == "/api/protected":
            auth = self.headers.get("Authorization", "")
            if auth == f"Bearer {type(self).token}":
                return self._json(200, {"ok": True})
            return self._json(401, {"notAuthenticated": True})
        return self._json(404, {"error": "not found"})

    do_POST = _route
    do_GET = _route


@pytest.fixture()
def upstream():
    FakeUpstream.token = "fake-jwt-token-1"
    FakeUpstream.login_count = 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    proxy_mod._SESSIONS.clear()


def _cfg(port: int, **auth_over):
    auth = {
        "type": "session_login",
        "login_path": "/api/admin/login",
        "login_body": {"username": "{user}", "password": "{pass}"},
        "session": {"kind": "json", "path": "token"},
        "inject": {"kind": "bearer"},
    }
    auth.update(auth_over)
    return {"upstream": f"http://127.0.0.1:{port}", "auth": auth}


def _call(port, path="/api/protected", password=UP_PASS, user=UP_USER):
    return asyncio.run(forward(_cfg(port), "GET", path, "", [], b"",
                               user, password, target="t1"))


def test_happy_path_and_session_cache(upstream):
    status, hdrs, body = _call(upstream)
    assert status == 200
    assert json.loads(body) == {"ok": True}
    assert FakeUpstream.login_count == 1
    assert proxy_mod._SESSIONS.get("t1") == "fake-jwt-token-1"
    # 第二次走缓存，不再登录
    status2, _, body2 = _call(upstream)
    assert status2 == 200 and json.loads(body2) == {"ok": True}
    assert FakeUpstream.login_count == 1


def test_reauth_on_401(upstream):
    assert _call(upstream)[0] == 200
    assert FakeUpstream.login_count == 1
    # 上游轮换 token → 缓存失效 → broker 应重登并重试一次
    FakeUpstream.token = "rotated-token-2"
    status, _, body = _call(upstream)
    assert status == 200, body[:200]
    assert json.loads(body) == {"ok": True}
    assert FakeUpstream.login_count == 2
    assert proxy_mod._SESSIONS.get("t1") == "rotated-token-2"


def test_wrong_password_raises_without_storing(upstream):
    with pytest.raises(SessionLoginError) as ei:
        _call(upstream, password="WRONG-PW")
    assert "登录被拒 HTTP 400" in str(ei.value)
    assert "WRONG-PW" not in str(ei.value)
    assert "t1" not in proxy_mod._SESSIONS


def test_shape_error_never_leaks_values(upstream):
    # 会话路径配置错误（data.token 不存在）→ 报错只含键名结构，不含 token 值
    cfg = _cfg(upstream, session={"kind": "json", "path": "data.token"})
    with pytest.raises(SessionLoginError) as ei:
        asyncio.run(forward(cfg, "GET", "/api/protected", "", [], b"",
                            UP_USER, UP_PASS, target="t2"))
    msg = str(ei.value)
    assert "fake-jwt-token-1" not in msg
    assert "keys=" in msg  # 结构信息（键名）可用于排障