"""session_login content_type=form（浏览器忠实表单登录）测试（2026-12-22，calibre-web 实证配套）。

覆盖：_effective_auth 归一/未知 ct 拒绝、_do_login form 全流程（GET 登录页收割
CSRF 隐藏域+会话 cookie → 表单 POST → setcookie 提取 → cookie 注入）、凭证错误
不泄值、request_adhoc content_type 门禁（basic+form → 400）、ad-hoc(form) 全链路
（请求→WebAuthn 验签→proxy 注入→吊销即断）。

模拟上游是 Flask-WTF 形态：GET /login 发隐藏 csrf_token（HTML 转义值）+ Set-Cookie；
POST /login 强校验 form 编码/CSRF 回显/预取 cookie/凭证 → 302 + Set-Cookie session。
"""
import asyncio
import base64
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import broker.config as cfg
from broker import ca as ca_mod
from broker.approval import PendingApproval  # noqa: F401  (确认 __slots__ 含 content_type)
from broker.policy import PolicyError
from broker.proxy import SessionLoginError, _effective_auth, forward
from test_e2e import FakeAuthenticator, register_agent, _b64u

UP_USER = "calibrereader"
UP_PASS = "s3cret-pw"
RAW_CSRF = "T0K3N<X>"          # 页面中 HTML 转义为 T0K3N&lt;X&gt;，验证反转义链路


@pytest.fixture(scope="module", autouse=True)
def _no_webauthn_leak():
    """同 test_adhoc_search：本模块种入的测试凭证不得泄漏给后续模块。"""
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


class FakeCSRFUpstream(BaseHTTPRequestHandler):
    """Flask-WTF/calibre-web 形态模拟上游。忠实还原 2026-12-22 实证观察：
    凭证错误时登录 POST 返回 200 重渲染（flash "Wrong Username or Password"）
    而非 4xx；未认证业务路由返回 302→/login?next=… 而非 401。"""

    login_count = 0
    last_seen: dict = {}
    valid_session = "good-session"   # 当前被认可的业务会话值（测试可轮换模拟过期）
    login_ua: str = ""               # 最近一次成功登录 POST 的 UA（模拟 flask_login strong 会话保护绑定）
    prefetch_ua: str = ""            # 最近一次 GET 登录页（预取）的 UA——身份一致性应全程同一 UA

    def log_message(self, *args):
        pass

    def _json(self, code: int, obj: dict):
        import json
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _session_ok(self) -> bool:
        cookie = self.headers.get("Cookie") or ""
        if f"session={type(self).valid_session}" not in cookie:
            return False
        # 模拟 flask_login strong 会话保护：业务请求 UA 必须与登录 UA 一致
        # （真实上游按 SHA-512(IP|UA) 生成 session['_id']，不一致即清空会话强制登出）
        return bool(type(self).login_ua) and (self.headers.get("User-Agent") or "") == type(self).login_ua

    def do_GET(self):
        if self.path == "/login":
            type(self).prefetch_ua = self.headers.get("User-Agent") or ""
            page = ('<html><body><form method="POST">'
                    '<input type="hidden" name="next" value="/books">'
                    f'<input type="hidden" name="csrf_token" value="{RAW_CSRF.replace("<", "&lt;").replace(">", "&gt;")}">'
                    '<input type="text" name="username">'
                    '<input type="password" name="password">'
                    '<input type="checkbox" name="remember_me" checked>'
                    '</form></body></html>')
            body = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "prefetch=pf1; HttpOnly; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in ("/protected", "/web"):
            if self._session_ok():
                # 记录业务请求头（小写键）——身份一致性断言用（XFF 等不得出现、UA 钉扎）
                type(self).last_seen["biz_headers"] = {k.lower(): v for k, v in self.headers.items()}
                return self._json(200, {"books": ["b1", "b2"]})
            if self.path == "/protected":
                return self._json(401, {"error": "unauthenticated"})
            # calibre-web 型 Web 路由：302 弹回登录页（非 401）
            self.send_response(302)
            self.send_header("Location", "/login?next=%2Fweb")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        type(self).login_count += 1
        ctype = self.headers.get("Content-Type") or ""
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        type(self).last_seen = {"content_type": ctype,
                                "cookie": self.headers.get("Cookie") or "",
                                "origin": self.headers.get("Origin") or "",
                                "referer": self.headers.get("Referer") or "",
                                "ua": self.headers.get("User-Agent") or ""}
        if self.path != "/login":
            return self._json(404, {"error": "not found"})
        if "application/x-www-form-urlencoded" not in ctype:
            type(self).last_seen["reject"] = "content-type"
            return self._json(400, {"error": "need form encoding"})
        form = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode()).items()}
        type(self).last_seen["form"] = form
        if ("prefetch=pf1" not in (self.headers.get("Cookie") or "")):
            type(self).last_seen["reject"] = "cookie"
            return self._json(400, {"error": "missing prefetch cookie"})
        if form.get("csrf_token") != RAW_CSRF:
            type(self).last_seen["reject"] = "csrf"
            return self._json(400, {"error": "csrf failed"})
        if (form.get("username") != UP_USER or form.get("password") != UP_PASS):
            type(self).last_seen["reject"] = "creds"
            # calibre-web 真实失败形态：200 重渲染登录页（flash 错误）+ Set-Cookie
            body = b'<html><body><div class="alert">Wrong Username or Password</div></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "session=junk-flash; HttpOnly; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        # 登录成功 → 记录 UA（会话保护绑定基准）→ 302 + Set-Cookie（浏览器忠实语义）
        type(self).login_ua = self.headers.get("User-Agent") or ""
        self.send_response(302)
        self.send_header("Location", "/books")
        self.send_header("Set-Cookie", f"session={type(self).valid_session}; HttpOnly; Path=/")
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture()
def upstream():
    FakeCSRFUpstream.login_count = 0
    FakeCSRFUpstream.last_seen = {}
    FakeCSRFUpstream.valid_session = "good-session"
    FakeCSRFUpstream.login_ua = ""
    FakeCSRFUpstream.prefetch_ua = ""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeCSRFUpstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    import broker.proxy as proxy_mod
    proxy_mod._SESSIONS.clear()
    yield srv.server_address[1]
    srv.shutdown()
    proxy_mod._SESSIONS.clear()


def _cfg_form(port: int, **auth_over):
    auth = {"type": "session_login", "content_type": "form"}
    auth.update(auth_over)
    return {"upstream": f"http://127.0.0.1:{port}", "auth": auth}


# ---------- 1. _effective_auth 归一 ----------
def test_effective_auth_form_defaults():
    a = _effective_auth({"type": "session_login", "content_type": "form"})
    assert a["content_type"] == "form"
    assert a["session"] == {"kind": "setcookie"}   # form 默认：cookie 会话
    assert a["inject"] == {"kind": "cookie"}
    # 显式规格优先（不被默认覆盖）
    b = _effective_auth({"type": "session_login", "content_type": "form",
                          "session": {"kind": "json", "path": "token"},
                          "inject": {"kind": "bearer"}})
    assert b["session"] == {"kind": "json", "path": "token"}
    assert b["inject"] == {"kind": "bearer"}
    # basic/bearer 透传不变；未知 content_type 拒绝
    assert _effective_auth({"type": "basic"}) == {"type": "basic"}
    from broker.proxy import UpstreamError
    with pytest.raises(UpstreamError):
        _effective_auth({"type": "session_login", "content_type": "multipart"})


# ---------- 2. form 登录全链路（单元级：forward 直调） ----------
def test_form_login_happy_path_and_cache(upstream):
    status, _h, body = asyncio.run(forward(
        _cfg_form(upstream), "GET", "/protected", "", [], b"",
        UP_USER, UP_PASS, target="t-form"))
    assert status == 200
    import json
    assert json.loads(body) == {"books": ["b1", "b2"]}
    seen = FakeCSRFUpstream.last_seen
    assert "application/x-www-form-urlencoded" in seen["content_type"]
    assert "prefetch=pf1" in seen["cookie"]            # 预取 cookie 被携带
    form = seen["form"]
    assert form["csrf_token"] == RAW_CSRF             # HTML 转义值正确反转义回显
    assert form["next"] == "/books"                   # 其余隐藏域也收割
    assert form["username"] == UP_USER and form["password"] == UP_PASS
    assert FakeCSRFUpstream.login_count == 1
    # 会话缓存：第二次调用不再登录
    status2, _h2, _b2 = asyncio.run(forward(
        _cfg_form(upstream), "GET", "/protected", "", [], b"",
        UP_USER, UP_PASS, target="t-form"))
    assert status2 == 200 and FakeCSRFUpstream.login_count == 1


def test_form_login_wrong_password_no_leak(upstream):
    # calibre-web 真实形态：凭证错误时登录 POST 是 200 重渲染（非 4xx）——
    # broker 无法在登录层面辨伪，靠业务响应的未认证信号（401）报错且不留缓存
    with pytest.raises(SessionLoginError) as ei:
        asyncio.run(forward(_cfg_form(upstream), "GET", "/protected", "", [], b"",
                            UP_USER, "wrong-pass", target="t-form"))
    assert "wrong-pass" not in str(ei.value)          # 错误只含结构信息，无凭证值
    assert FakeCSRFUpstream.last_seen.get("reject") == "creds"
    import broker.proxy as proxy_mod
    assert "t-form" not in proxy_mod._SESSIONS        # 防投毒：无效会话不入缓存


def test_form_login_webapp_302_flavor_no_poisoning(upstream):
    """Flask 型 Web 路由未认证是 302→/login?next=…（非 401）——重定向信号同样触发防投毒。"""
    with pytest.raises(SessionLoginError) as ei:
        asyncio.run(forward(_cfg_form(upstream), "GET", "/web", "", [], b"",
                            UP_USER, "wrong-pw-2", target="t-web"))
    assert "wrong-pw-2" not in str(ei.value)
    import broker.proxy as proxy_mod
    assert "t-web" not in proxy_mod._SESSIONS


def test_form_login_cached_expiry_relogin_via_redirect(upstream):
    """已缓存会话被上游作废（模拟过期）→ 业务 302→登录页 → 清缓存重登一次成功。"""
    assert asyncio.run(forward(_cfg_form(upstream), "GET", "/web", "", [], b"",
                               UP_USER, UP_PASS, target="t-exp"))[0] == 200
    assert FakeCSRFUpstream.login_count == 1
    FakeCSRFUpstream.valid_session = "rotated-session-2"   # 上游轮换 → 缓存失效
    status, _h, body = asyncio.run(forward(_cfg_form(upstream), "GET", "/web", "", [], b"",
                                           UP_USER, UP_PASS, target="t-exp"))
    assert status == 200
    import json
    assert json.loads(body) == {"books": ["b1", "b2"]}
    assert FakeCSRFUpstream.login_count == 2                # 重登发生
    import broker.proxy as proxy_mod
    # setcookie 提取产出 "name=value" 组合串（注入时原样作 Cookie 头）
    assert proxy_mod._SESSIONS.get("t-exp") == "session=rotated-session-2"


# ---------- 2b. UA 一致性（flask_login strong 会话保护回归） ----------
def test_form_login_pins_ua_against_client_mismatch(upstream):
    """2026-12-22 calibre-web 实证根因回归：calibre-web 设 session_protection='strong'，
    flask_login 以 SHA-512(IP|UA) 绑定会话——业务请求 UA 与登录 UA 不一致即被强制登出。
    客户端（bw_curl→curl UA）自带 UA 时，broker 必须两侧钉同一 UA。"""
    # 客户端提供冲突 UA：无修复时登录(httpx UA)≠业务(curl UA) → mock 按 strong 保护拒绝
    status, _h, body = asyncio.run(forward(
        _cfg_form(upstream), "GET", "/protected", "",
        [("User-Agent", "curl/8.4.0")], b"", UP_USER, UP_PASS, target="t-ua"))
    assert status == 200
    import json
    assert json.loads(body) == {"books": ["b1", "b2"]}
    assert FakeCSRFUpstream.login_count == 1
    # auth.user_agent 显式覆盖同样两侧一致
    status2, _h2, _b2 = asyncio.run(forward(
        _cfg_form(upstream, user_agent="CustomUA/1.0"), "GET", "/protected", "",
        [("User-Agent", "curl/8.4.0")], b"", UP_USER, UP_PASS, target="t-ua2"))
    assert status2 == 200
    assert FakeCSRFUpstream.login_ua == "CustomUA/1.0"


# ---------- 2c. 请求身份一致性（2026-12-22 系统化梳理） ----------
_SPOOF_IDENTITY = [("User-Agent", "curl/8.4.0"),
                   ("X-Forwarded-For", "1.2.3.4"), ("X-Real-IP", "1.2.3.4"),
                   ("Forwarded", "for=9.9.9.9"), ("CF-Connecting-IP", "5.6.7.8"),
                   ("True-Client-IP", "5.6.7.8")]


def test_form_login_identity_headers_stripped_and_pinned(upstream):
    """客户端可控的 IP 标识头一律不得到达上游——flask_login 取 XFF 首值作 remote_addr
    参与 SHA-512(IP|UA) 会话绑定，透传即破坏一致性且留伪造面；UA 全程钉扎同一值
    （预取 GET → 登录 POST → 业务请求）。"""
    status, _h, body = asyncio.run(forward(
        _cfg_form(upstream), "GET", "/protected", "",
        _SPOOF_IDENTITY, b"", UP_USER, UP_PASS, target="t-ident"))
    assert status == 200
    biz = FakeCSRFUpstream.last_seen["biz_headers"]
    for h in ("x-forwarded-for", "x-real-ip", "forwarded",
              "cf-connecting-ip", "true-client-ip"):
        assert h not in biz, f"客户端主张 {h} 泄漏到上游"
    # UA 三段一致：预取/登录 POST/业务请求全是钉扎 UA，客户端 curl UA 被覆盖
    pinned = FakeCSRFUpstream.login_ua
    assert pinned and pinned.startswith("Mozilla/5.0")
    assert FakeCSRFUpstream.prefetch_ua == pinned
    assert FakeCSRFUpstream.last_seen["ua"] == pinned
    assert biz.get("user-agent") == pinned


def test_form_login_posts_browser_origin_referer(upstream):
    """浏览器同源表单 POST 必带 Origin+Referer；部分上游 CSRF/WAF 策略校验缺失即拒。"""
    asyncio.run(forward(_cfg_form(upstream), "GET", "/protected", "", [], b"",
                        UP_USER, UP_PASS, target="t-origin"))
    seen = FakeCSRFUpstream.last_seen
    assert seen["origin"] == f"http://127.0.0.1:{upstream}"
    assert seen["referer"] == f"http://127.0.0.1:{upstream}/login"


def test_upstream_clients_built_with_trust_env_false(monkeypatch, upstream):
    """trust_env=False 硬保证（构造级验证）：httpx 的 trust_env 同时控制代理环境变量
    与 ~/.netrc；macOS/容器环境的 no_proxy 语义各异（系统配置可自动 bypass loopback），
    行为级测试不可移植，故直接断言 proxy 模块构造的每个上游客户端都带 trust_env=False
    ——form 路径 3 处（预取/登录 POST/业务）+ 静态 basic 路径 1 处。"""
    import httpx as _httpx
    import broker.proxy as proxy_mod
    real_cls = _httpx.AsyncClient
    seen: list = []

    class RecordingClient(real_cls):
        def __init__(self, *a, **kw):
            seen.append(kw.get("trust_env"))
            super().__init__(*a, **kw)

    monkeypatch.setattr(proxy_mod.httpx, "AsyncClient", RecordingClient)
    # session_login 路径：预取 GET + 登录 POST + 业务请求 = 3 个客户端
    status, _h, _b = asyncio.run(forward(
        _cfg_form(upstream), "GET", "/protected", "", [], b"",
        UP_USER, UP_PASS, target="t-env"))
    assert status == 200
    # 静态 basic 路径：1 个客户端（mock 无 cookie 校验 → 401，证明请求直达上游）
    status2, _h2, _b2 = asyncio.run(forward(
        {"upstream": f"http://127.0.0.1:{upstream}", "auth": {"type": "basic"}},
        "GET", "/protected", "", [], b"", UP_USER, UP_PASS, target=""))
    assert status2 == 401
    assert len(seen) >= 4 and all(v is False for v in seen), f"trust_env 未钉 False: {seen}"


# ---------- 3. request_adhoc content_type 门禁 ----------
def test_adhoc_content_type_validation(core):
    fps = []
    _, _, fp = register_agent(core, "form-validate", [], fps)
    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "books-ref": {"name": "books.example", "username": UP_USER,
                      "password": UP_PASS,
                      "uris": ["https://books.example.com:8083/"]}})
    # basic + form → 400（content_type 仅对 session_login 有意义）
    with pytest.raises(PolicyError) as ei:
        core.approval.request_adhoc(fp, item_ref="books-ref", auth_type="basic",
                                     content_type="form")
    assert ei.value.code == 400
    # 未知 content_type → 400
    with pytest.raises(PolicyError) as ei:
        core.approval.request_adhoc(fp, item_ref="books-ref",
                                     auth_type="session_login", content_type="multipart")
    assert ei.value.code == 400
    # session_login + form → 记录进 pending；别名全称形态归一为 form
    p = core.approval.request_adhoc(
        fp, item_ref="books-ref", auth_type="session_login",
        content_type="application/x-www-form-urlencoded")
    assert isinstance(p, PendingApproval) and p.content_type == "form"
    assert p.to_public()["content_type"] == "form"


# ---------- 4. ad-hoc(form) 全链路：请求→验签→proxy cookie 注入→吊销即断 ----------
def test_adhoc_form_e2e(core, monkeypatch):
    monkeypatch.setattr(cfg, "FETCH_ASYNC", False)
    monkeypatch.setattr(cfg, "OLLAMA_EMBED_URL", "")
    fps = []
    _, _, fp = register_agent(core, "form-e2e", [], fps)

    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "books-form-ref": {"name": "books.example.com",
                           "username": UP_USER, "password": UP_PASS,
                           "uris": ["https://books.example.com:8083/login"]}})

    authn = FakeAuthenticator()
    cred_id = _b64u(b"form-cred")
    core.webauthn._creds[cred_id] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-21T00:00:00+00:00",
    }

    p = core.approval.request_adhoc(fp, item_ref="books-form-ref",
                                     auth_type="session_login", content_type="form")
    alias = p.alias
    cred = authn.assertion(p.challenge)
    cred["id"] = cred_id
    cred["rawId"] = cred_id
    res = core.verify_assertion_and_open(p.cid, cred)
    assert res["user_verified"] is True

    # finalize 出的绑定 cfg：auth 带 content_type=form（proxy 归一时补 setcookie/cookie 默认）
    binding = core.policy.adhoc_binding(alias)
    assert binding is not None
    assert binding["cfg"]["auth"] == {"type": "session_login", "content_type": "form"}

    # 把绑定改指本地 CSRF 模拟上游后走 proxy_call：登录→cookie 注入→200
    import broker.proxy as proxy_mod
    proxy_mod._SESSIONS.clear()
    srv_port = _start_tmp_upstream()
    core.policy.register_adhoc(fp.lower(), alias, {
        "upstream": f"http://127.0.0.1:{srv_port}",
        "auth": {"type": "session_login", "content_type": "form"},
        "bw_item": "books-form-ref", "_adhoc": True})

    async def run():
        status, _h, body = await core.proxy_call(
            fp, alias, "GET", "/protected", "", [], b"")
        assert status == 200
        import json
        assert json.loads(body) == {"books": ["b1", "b2"]}

    asyncio.run(run())
    _stop_tmp_upstream()

    # 吊销即断（默认拒绝兜底语义不变）
    assert core.approval.close_window(fp.lower(), alias) is True
    core.policy.revoke_adhoc(alias)
    with pytest.raises(PolicyError) as ei:
        asyncio.run(core.proxy_call(fp, alias, "GET", "/x", "", [], b""))
    assert ei.value.code == 404


_TMP = {}


def _start_tmp_upstream():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeCSRFUpstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _TMP["srv"] = srv
    return srv.server_address[1]


def _stop_tmp_upstream():
    srv = _TMP.pop("srv", None)
    if srv:
        srv.shutdown()
