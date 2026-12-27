"""token 型 API 登录扩展测试（2026-12-22，表单登录型上游对照实证配套）。

覆盖：_validate_auth_extra fail-closed 校验（新字段接受/未知字段拒绝/login_body
平面性/kind 枚举/path 合法性/basic 拒绝扩展）、HTTP 层 agent_server 白名单
（未知 auth 字段 → 400）、request_adhoc → to_public → _finalize_adhoc 规格透传、
JSON 登录形态全链路（自定义 login_path + login_body 模板 → JSON jwt 提取 →
Bearer 注入 → 业务 200 → 吊销即断）、form+查询串形态（form 编码+查询串路由、data.sid
点路径提取 → cookie name=id 注入）。
"""
import asyncio
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import broker.config as cfg
from broker import ca as ca_mod
from broker.approval import _validate_auth_extra
from broker.policy import PolicyError
from broker.proxy import SessionLoginError, forward
from test_e2e import FakeAuthenticator, register_agent, _b64u

UP_USER = "svc-admin"
UP_PASS = "s3cret-api-pw"

_JSON_LOGIN_SPEC = {
    "login_path": "/api/auth",
    "login_body": {"Username": "{user}", "Password": "{pass}"},
    "session": {"kind": "json", "path": "jwt"},
}

# form+查询串登录形态（真实上游对照实证）：登录全部参数走单一入口路径（GET/POST
# 均可），响应 {"success":true,"data":{"sid":...}}。真实站点启用了 2FA（需
# otp_code）——OTP 属调用方职责（所有者半自动提供），broker 规格不含 OTP 字段。
_FORM_QUERY_SPEC = {
    "login_path": ("/webapi/entry?api=demo.Auth"
                   "&version=1&method=login"),
    "login_body": {"account": "{user}", "passwd": "{pass}",
                   "format": "sid"},
    "session": {"kind": "json", "path": "data.sid"},
    "inject": {"kind": "cookie", "name": "id"},
}


@pytest.fixture(scope="module", autouse=True)
def _no_webauthn_leak():
    """同 test_form_login：本模块种入的测试凭证不得泄漏给后续模块。"""
    before = cfg.load_json(cfg.WEBAUTHN_FILE, {})
    yield
    cfg.save_json_atomic(cfg.WEBAUTHN_FILE, before)


@pytest.fixture(scope="module", autouse=True)
def _ca():
    ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()
    cfg.ensure_dirs()
    return True


@pytest.fixture()
def core():
    from broker.handlers import Core
    return Core()


class FakeTokenUpstream(BaseHTTPRequestHandler):
    """token 型 API 登录模拟上游，两种真实形态：

    - JSON 登录形态：POST /api/auth（JSON {Username,Password}）→ {"jwt": ...}；
      业务路由 GET /api/users/1 要求 Authorization: Bearer <jwt>
    - form+查询串形态：POST /webapi/entry?api=demo.Auth&...（form 编码，
      URL 带查询参数）→ {"success":true,"data":{"sid":...}}；
      业务路由 GET /webapi/entry?api=demo.Info 要求 Cookie: id=<sid>
    """

    login_count = 0
    last_seen: dict = {}
    valid_jwt = "jwt-good-1"
    valid_sid = "sid-good-1"

    def log_message(self, *args):
        pass

    def _json(self, code: int, obj: dict):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        # form 形态登录路径的 GET（CSRF 预取）：真实上游会拒 → 预取静默降级即此路径
        if self.path.startswith("/webapi/entry"):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            api = (q.get("api") or [""])[0]
            if api == "demo.Auth":
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if api == "demo.Info":
                cookie = self.headers.get("Cookie") or ""
                if f"id={type(self).valid_sid}" in cookie:
                    type(self).last_seen["biz_auth"] = "cookie"
                    self._json(200, {"success": True, "data": {"version": "7.2"}})
                else:
                    self._json(401, {"success": False, "error": {"code": 401}})
                return
        if self.path.startswith("/api/users/"):
            auth = self.headers.get("Authorization") or ""
            if auth == f"Bearer {type(self).valid_jwt}":
                type(self).last_seen["biz_auth"] = "bearer"
                self._json(200, {"users": ["admin"]})
            else:
                self._json(401, {"message": "unauthorized"})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        ct = (self.headers.get("Content-Type") or "").lower()
        if self.path.startswith("/api/auth"):
            # JSON 登录形态：JSON 登录体
            type(self).last_seen["login_ct"] = ct.split(";")[0].strip()
            try:
                body = json.loads(raw.decode() or "{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "bad json"})
                return
            if body.get("Username") == UP_USER and body.get("Password") == UP_PASS:
                type(self).login_count += 1
                type(self).last_seen["login"] = "json"
                self._json(200, {"jwt": type(self).valid_jwt})
            else:
                type(self).last_seen["reject"] = "creds"
                self._json(401, {"message": "invalid credentials"})
            return
        if self.path.startswith("/webapi/entry"):
            # form+查询串形态：form 编码登录体 + URL 查询参数路由
            form = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode()).items()}
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            type(self).last_seen["login_ct"] = ct.split(";")[0].strip()
            type(self).last_seen["form_fields"] = sorted(form.keys())
            type(self).last_seen["query_api"] = (q.get("api") or [""])[0]
            if form.get("account") == UP_USER and form.get("passwd") == UP_PASS:
                type(self).login_count += 1
                type(self).last_seen["login"] = "form_query"
                self._json(200, {"success": True, "data": {"sid": type(self).valid_sid}})
            else:
                type(self).last_seen["reject"] = "creds"
                self._json(401, {"success": False, "error": {"code": 400}})
            return
        self._json(404, {"error": "not found"})


_TMP: dict = {}


def _start_tmp_upstream():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeTokenUpstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _TMP["srv"] = srv
    return srv.server_address[1]


def _stop_tmp_upstream():
    srv = _TMP.pop("srv", None)
    if srv:
        srv.shutdown()


# ---------- 1. _validate_auth_extra fail-closed 校验 ----------
def test_validate_auth_extra_accepts_valid():
    extra = {**_JSON_LOGIN_SPEC, "inject": {"kind": "bearer"}}
    out = _validate_auth_extra(extra, "session_login")
    assert out["login_path"] == "/api/auth"
    assert out["login_body"] == {"Username": "{user}", "Password": "{pass}"}
    assert out["session"] == {"kind": "json", "path": "jwt"}
    assert out["inject"] == {"kind": "bearer"}
    # None/空 → {}（缺省行为不变）
    assert _validate_auth_extra(None, "session_login") == {}
    assert _validate_auth_extra({}, "session_login") == {}


def test_validate_auth_extra_rejects_bad():
    # 未知字段 → 400
    with pytest.raises(PolicyError) as ei:
        _validate_auth_extra({"login_tok": "x"}, "session_login")
    assert ei.value.code == 400
    # basic + 扩展字段 → 400（仅 session_login 有意义）
    with pytest.raises(PolicyError) as ei:
        _validate_auth_extra(_JSON_LOGIN_SPEC, "basic")
    assert ei.value.code == 400
    # login_body 非平面（嵌套）→ 400
    with pytest.raises(PolicyError) as ei:
        _validate_auth_extra({"login_body": {"a": {"b": "c"}}}, "session_login")
    assert ei.value.code == 400
    # login_body 值非字符串 → 400
    with pytest.raises(PolicyError) as ei:
        _validate_auth_extra({"login_body": {"n": 123}}, "session_login")
    assert ei.value.code == 400
    # login_path 必须以 / 开头 → 400（相对 upstream origin，防绝对 URL 逃逸钉扎）
    with pytest.raises(PolicyError) as ei:
        _validate_auth_extra({"login_path": "http://evil.example/login"}, "session_login")
    assert ei.value.code == 400
    # session.kind / inject.kind 枚举外 → 400
    with pytest.raises(PolicyError):
        _validate_auth_extra({"session": {"kind": "carrier-pigeon"}}, "session_login")
    with pytest.raises(PolicyError):
        _validate_auth_extra({"inject": {"kind": "smoke-signal"}}, "session_login")
    # session.path 含非法字符 → 400
    with pytest.raises(PolicyError):
        _validate_auth_extra({"session": {"kind": "json", "path": "a b"}},
                             "session_login")
    # inject.name 含控制字符 → 400
    with pytest.raises(PolicyError):
        _validate_auth_extra({"inject": {"kind": "header", "name": "X\r\nEvil: 1"}},
                             "session_login")


# ---------- 2. HTTP 层 agent_server 白名单 ----------
def test_http_layer_auth_whitelist(core, tmp_path):
    from broker.agent_server import AgentServer

    cert_pem, key_pem = ca_mod.client_key_pem("token-http")
    (tmp_path / "t.pem").write_bytes(cert_pem)
    (tmp_path / "t.key").write_bytes(key_pem)
    fp = ca_mod.fingerprint_of_pem(cert_pem) if hasattr(ca_mod, "fingerprint_of_pem") else None
    if fp is None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        cert = x509.load_pem_x509_certificate(cert_pem)
        fp = cert.fingerprint(hashes.SHA256()).hex()
    agents = cfg.load_json(cfg.AGENTS_FILE, {})
    agents[fp] = {"name": "token-http", "allowed_targets": [], "rate_per_min": 30}
    cfg.save_json_atomic(cfg.AGENTS_FILE, agents)

    import ssl as ssl_mod
    srv = AgentServer(core)

    def client_ctx():
        ctx = ssl_mod.create_default_context(cafile=str(cfg.AGENT_CA_PEM))
        ctx.load_cert_chain(certfile=str(tmp_path / "t.pem"),
                            keyfile=str(tmp_path / "t.key"))
        return ctx

    async def req(body):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", cfg.AGENT_PORT, ssl=client_ctx())
        head = (f"POST /api/v1/approval/request HTTP/1.1\r\nHost: x\r\n"
                f"Connection: close\r\nContent-Length: {len(body)}\r\n\r\n").encode()
        writer.write(head + body)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(65536), timeout=10)
        writer.close()
        raw = data.split(b" ", 2)
        code = int(raw[1])
        payload = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
        return code, (json.loads(payload) if payload else None)

    async def run():
        await srv.start()
        try:
            # 未知 auth 字段 → 400（agent_server 层白名单先拒）
            body = json.dumps({"item_ref": "x", "auth": {
                "type": "session_login", "login_toke": "typo"}}).encode()
            code, obj = await req(body)
            assert code == 400 and obj["error_code"] == "BAD_REQUEST"
            assert "未知字段" in obj.get("message", "") or "未知字段" in json.dumps(obj, ensure_ascii=False)

            # 新扩展字段通过白名单 → 深入 approval 校验（无此条目 → 404，证明已过白名单）
            body = json.dumps({"item_ref": "no-such-item", "auth": {
                "type": "session_login", "content_type": "json", **_JSON_LOGIN_SPEC}}).encode()
            code, obj = await req(body)
            assert code == 404, f"预期深入后 404（条目不存在），实际 {code}: {obj}"
        finally:
            await srv.stop()

    asyncio.run(run())


# ---------- 3. request_adhoc → pending/to_public 透传 ----------
def test_adhoc_request_records_extra(core):
    _, _, fp = register_agent(core, "token-req", [], [])
    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "svc-login-ref": {"name": "svc.example.com",
                          "username": UP_USER, "password": UP_PASS,
                          "uris": ["http://svc.example:9000"]}})
    p = core.approval.request_adhoc(fp, item_ref="svc-login-ref",
                                     auth_type="session_login",
                                     auth_extra=_JSON_LOGIN_SPEC)
    pub = p.to_public()
    assert pub["auth_extra"]["login_path"] == "/api/auth"
    assert pub["auth_extra"]["session"] == {"kind": "json", "path": "jwt"}
    # basic 模式带扩展字段 → 400（防御纵深：HTTP 层之外的直接调用同样拒绝）
    with pytest.raises(PolicyError) as ei:
        core.approval.request_adhoc(fp, item_ref="svc-login-ref",
                                     auth_type="basic", auth_extra=_JSON_LOGIN_SPEC)
    assert ei.value.code == 400


# ---------- 4. JSON 登录形态全链路：批准 → Bearer 注入 → 业务 200 → 吊销即断 ----------
def test_token_api_e2e_json_login(core, monkeypatch):
    monkeypatch.setattr(cfg, "FETCH_ASYNC", False)
    monkeypatch.setattr(cfg, "OLLAMA_EMBED_URL", "")
    _, _, fp = register_agent(core, "port-e2e", [], [])
    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "jsonlogin-e2e-ref": {"name": "svc.example.com",
                              "username": UP_USER, "password": UP_PASS,
                              "uris": ["http://svc.example:9000"]}})

    authn = FakeAuthenticator()
    cred_id = _b64u(b"port-cred")
    core.webauthn._creds[cred_id] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-21T00:00:00+00:00",
    }

    p = core.approval.request_adhoc(fp, item_ref="jsonlogin-e2e-ref",
                                     auth_type="session_login",
                                     auth_extra=_JSON_LOGIN_SPEC)
    alias = p.alias
    cred = authn.assertion(p.challenge)
    cred["id"] = cred_id
    cred["rawId"] = cred_id
    res = core.verify_assertion_and_open(p.cid, cred)
    assert res["user_verified"] is True

    # finalize 出的绑定 cfg.auth 应携带完整扩展规格
    binding = core.policy.adhoc_binding(alias)
    assert binding is not None
    a = binding["cfg"]["auth"]
    assert a["type"] == "session_login"
    assert a["login_path"] == "/api/auth"
    assert a["login_body"] == {"Username": "{user}", "Password": "{pass}"}
    assert a["session"] == {"kind": "json", "path": "jwt"}

    # 把绑定改指本地模拟上游后走 proxy_call：JSON 登录 → jwt 提取 → Bearer 注入 → 200
    import broker.proxy as proxy_mod
    proxy_mod._SESSIONS.clear()
    srv_port = _start_tmp_upstream()
    core.policy.register_adhoc(fp.lower(), alias, {
        "upstream": f"http://127.0.0.1:{srv_port}",
        "auth": {"type": "session_login", **_JSON_LOGIN_SPEC},
        "bw_item": "jsonlogin-e2e-ref", "_adhoc": True})

    async def run():
        status, _h, body = await core.proxy_call(
            fp, alias, "GET", "/api/users/1", "", [], b"")
        assert status == 200
        assert json.loads(body) == {"users": ["admin"]}

    asyncio.run(run())
    assert FakeTokenUpstream.login_count >= 1
    assert FakeTokenUpstream.last_seen.get("login") == "json"
    assert FakeTokenUpstream.last_seen.get("biz_auth") == "bearer"
    _stop_tmp_upstream()

    # 吊销即断（默认拒绝兜底语义不变）
    assert core.approval.close_window(fp.lower(), alias) is True
    core.policy.revoke_adhoc(alias)
    with pytest.raises(PolicyError) as ei:
        asyncio.run(core.proxy_call(fp, alias, "GET", "/api/users/1", "", [], b""))
    assert ei.value.code == 404


# ---------- 5. form+查询串形态：form 编码登录路径、data.sid 提取 → cookie 注入 ----------
def test_form_query_style_sid_cookie():
    srv_port = _start_tmp_upstream()
    try:
        auth = {"type": "session_login", "content_type": "form", **_FORM_QUERY_SPEC}
        cfg_fq = {"upstream": f"http://127.0.0.1:{srv_port}", "auth": auth}

        async def run():
            # 业务请求带查询参数（真实上游路由靠 query 选择 API）
            status, _h, body = await forward(
                cfg_fq, "GET", "/webapi/entry",
                "api=demo.Info&version=1&method=getinfo", [], b"",
                UP_USER, UP_PASS, target="t-fq")
            assert status == 200
            return json.loads(body)

        out = asyncio.run(run())
        assert out["success"] is True
        assert FakeTokenUpstream.login_count >= 1
        # 上游实收：form 编码登录体、查询串路由参数、Cookie id=<sid> 注入
        assert FakeTokenUpstream.last_seen.get("login_ct") == "application/x-www-form-urlencoded"
        assert FakeTokenUpstream.last_seen.get("form_fields") == ["account", "format", "passwd"]
        assert FakeTokenUpstream.last_seen.get("query_api") == "demo.Auth"
        assert FakeTokenUpstream.last_seen.get("biz_auth") == "cookie"

        # 凭证错误 → SessionLoginError，错误文本无密码值、无会话缓存（防投毒）
        import broker.proxy as proxy_mod
        proxy_mod._SESSIONS.pop("t-fq-bad", None)
        cfg_bad = {"upstream": f"http://127.0.0.1:{srv_port}",
                   "auth": {"type": "session_login", "content_type": "form", **_FORM_QUERY_SPEC}}
        with pytest.raises(SessionLoginError) as ei:
            asyncio.run(forward(cfg_bad, "GET", "/webapi/entry",
                                "api=demo.Info&version=1&method=getinfo",
                                [], b"", UP_USER, "wrong-fq-pw",
                                target="t-fq-bad"))
        assert "wrong-fq-pw" not in str(ei.value)
        assert "t-fq-bad" not in proxy_mod._SESSIONS
    finally:
        _stop_tmp_upstream()
