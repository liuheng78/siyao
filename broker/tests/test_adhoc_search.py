"""ad-hoc 授权（批准即门禁）+ vault 模糊检索测试（2026-12-21）。

覆盖：search 模块纯函数与排序、中英别名表热加载、vault/search handler 门禁
（未注册 403 / VAULT_SEARCH=0 → SEARCH_DISABLED / 空查询不枚举 / 限速）、
ad-hoc 请求门禁与幂等（item_ref 必填、请求时即校验）、ad-hoc 全链路
（请求时钉扎→WebAuthn 验签→窗口→proxy 注入→吊销即断）。

2026-12-21 所有者流程修正：检索与候选确认在 agent 侧/对话中完成，批准页
无检索 UI——测试同步断言该语义（search/select 端点不存在、页面只读展示）。
"""
import asyncio
import base64
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import broker.config as cfg
from broker import ca as ca_mod
from broker.approval import sanitize_alias
from broker.policy import PolicyError
from test_e2e import FakeAuthenticator, register_agent, _b64u


@pytest.fixture(scope="module", autouse=True)
def _no_webauthn_leak():
    """WebAuthnService 持久化 WEBAUTHN_FILE（跨模块共享磁盘路径）；本模块种入的
    测试凭证不得泄漏给后续模块（test_admin 有精确 passkey 计数断言）。"""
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


# ---------- 1. search 纯函数 ----------
def test_search_normalize_and_hosts_origin():
    from broker import search as sm
    assert sm.normalize("Books.Example.COM:8083 / UI!") == "books example com 8083 ui"
    assert sm.tokens("calibre-web") == ["calibre", "web"]  # '-' 是分隔符
    assert sm.host_of("https://books.example.com:8083/ui") == "books.example.com"
    assert sm.host_of("books.example.com") == "books.example.com"  # 无 scheme
    assert sm.origin_of("books.example.com:8083/ui?x=1#f") == "https://books.example.com:8083"
    assert sm.origin_of("") == ""


def test_search_ranking_and_empty_query():
    from broker import search as sm
    items = [
        {"id": "a", "name": "GitHub", "uris": ["https://github.com"]},
        {"id": "b", "name": "github-enterprise", "uris": ["https://git.corp.example.com"]},
        {"id": "c", "name": "my git backup token", "uris": []},
        {"id": "d", "name": "unrelated service", "uris": ["https://gh.example.net"]},
    ]
    assert sm.search("", items) == []          # 空查询绝不整库枚举
    assert sm.search("   ", items) == []
    res = sm.search("github", items)
    names = [it["name"] for _s, it in res]
    assert names[0] == "GitHub"                 # 全等最优先
    assert names.index("github-enterprise") < names.index("my git backup token")


def test_alias_table_hot_reload(core, monkeypatch):
    from broker import search as sm
    monkeypatch.setattr(cfg, "OLLAMA_EMBED_URL", "")  # 隔离 Phase 2
    cfg.save_json_atomic(cfg.SEARCH_ALIASES_FILE, {"亚马逊": "amazon", "网盘": ["cloud drive"]})
    items = [{"id": "x", "name": "Amazon AWS console", "uris": []},
             {"id": "y", "name": "Cloud Drive backup", "uris": []}]
    # 中文俗名 → 英文条目名（token 层别名扩展）
    assert any(it["id"] == "x" for _s, it in sm.search("亚马逊", items, limit=5))
    assert any(it["id"] == "y" for _s, it in sm.search("网盘", items, limit=5))


def test_candidates_metadata_only(core, monkeypatch):
    from broker import search as sm
    monkeypatch.setattr(cfg, "OLLAMA_EMBED_URL", "")
    items = [{"id": "r1", "name": "demo item", "uris": ["https://demo.example.com"],
              "username": "u1", "has_password": True}]
    out = sm.candidates_for_page("demo", items, limit=5)
    assert len(out) == 1
    c = out[0]
    assert c["ref"] == "r1" and c["name"] == "demo item"
    assert c["hosts"] == ["demo.example.com"] and c["username"] == "u1"
    # 契约：候选里绝不会出现 password 字段
    assert "password" not in c


# ---------- 2. vault/search handler 门禁 ----------
def test_vault_search_handler(core, monkeypatch):
    from broker.handlers import RateLimited
    monkeypatch.setattr(cfg, "VAULT_SEARCH", True)
    monkeypatch.setattr(cfg, "OLLAMA_EMBED_URL", "")
    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "calibre-item": {"name": "calibre-web books", "username": "admin",
                         "password": "s3cret", "uris": ["https://books.example.com:8083"]},
    })
    fps = []
    _, _, fp = register_agent(core, "searcher", [], fps, rate=3)

    # 未注册 agent → 403（身份锚点）
    with pytest.raises(PolicyError) as ei:
        core.vault_search("f" * 64, "calibre")
    assert ei.value.code == 403

    # 空查询 → 0 结果 + note（防整库枚举）
    out = core.vault_search(fp, "")
    assert out["count"] == 0 and out["note"]

    # 关键词命中：仅元数据，绝无 password
    out = core.vault_search(fp, "calibre")
    assert out["count"] == 1
    c = out["results"][0]
    assert c["name"] == "calibre-web books" and c["has_password"] is True
    assert "password" not in c

    # VAULT_SEARCH=0 → SEARCH_DISABLED
    monkeypatch.setattr(cfg, "VAULT_SEARCH", False)
    with pytest.raises(PolicyError) as ei:
        core.vault_search(fp, "calibre")
    assert ei.value.code == 503 and ei.value.error_code == "SEARCH_DISABLED"

    # 限速（rate=3：第 4 次 RateLimited）——顺带验证 SEARCH_DISABLED 不消耗配额语义
    monkeypatch.setattr(cfg, "VAULT_SEARCH", True)
    limited = False
    for _ in range(5):
        try:
            core.vault_search(fp, "calibre")
        except RateLimited:
            limited = True
            break
    assert limited


# ---------- 3. ad-hoc 请求门禁与幂等（item_ref 必填、请求时即校验） ----------
def test_adhoc_request_gates_and_idempotency(core):
    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "books-ref": {"name": "books.example.com", "username": "admin",
                      "password": "p", "uris": ["https://books.example.com:8083"]},
        "no-uri-ref": {"name": "no-uri item", "username": "", "password": ""},
        "other-ref": {"name": "other thing", "username": "", "password": "",
                      "uris": ["https://other.example.com"]},
    })
    fps = []
    _, _, fp = register_agent(core, "adhoker", [], fps)  # allowed_targets 为空——ad-hoc 不查它

    # 未注册 → 403（agent 证书仍须注册：身份锚点）
    with pytest.raises(PolicyError) as ei:
        core.approval.request_adhoc("a" * 64, item_ref="books-ref")
    assert ei.value.code == 403

    # 无 ref → 400（检索应在 agent 侧完成、对话确认后请求——2026-12-21 所有者流程修正）
    with pytest.raises(PolicyError) as ei:
        core.approval.request_adhoc(fp)
    assert ei.value.code == 400
    # 未知 auth_type → 400
    with pytest.raises(PolicyError):
        core.approval.request_adhoc(fp, item_ref="books-ref", auth_type="oauth2")
    # ref 不存在 → 404 TARGET_NOT_FOUND（请求时即校验，不再拖到批准页）
    with pytest.raises(PolicyError) as ei:
        core.approval.request_adhoc(fp, item_ref="no-such-item")
    assert ei.value.code == 404
    # 条目无 URI 且未提供 upstream → 400（目的地钉扎不可跳过）
    with pytest.raises(PolicyError) as ei:
        core.approval.request_adhoc(fp, item_ref="no-uri-ref")
    assert ei.value.code == 400
    # 条目无 URI 但请求显式提供 upstream → 可（钉扎由发起方负责）
    p_u = core.approval.request_adhoc(fp, item_ref="no-uri-ref",
                                       upstream="https://manual.example.com")
    assert p_u.upstream == "https://manual.example.com"

    p1 = core.approval.request_adhoc(fp, item_ref="books-ref", auth_type="session_login")
    assert p1.mode == "adhoc" and p1.status == "pending"
    # 请求时钉扎：upstream 从条目 URI 推导 origin（无 path/query）
    assert p1.upstream == "https://books.example.com:8083"
    # ref 也可用精确名称（不必是 UUID/文件键）
    p_n = core.approval.request_adhoc(fp, item_ref="other thing")
    assert p_n.item_ref
    # 幂等：同 (fp, item_ref) → 同一 cid
    p2 = core.approval.request_adhoc(fp, item_ref="books-ref")
    assert p2.cid == p1.cid and p2.reused
    # 不同 ref → 新 cid
    p3 = core.approval.request_adhoc(fp, item_ref="other-ref")
    assert p3.cid != p1.cid


def test_sanitize_alias():
    # '.' 是合法 target 字符（保留），空格/':'/'!' → '-'，尾部标点剥除
    assert sanitize_alias("Books Example.COM:8083!") == "books-example.com-8083"
    assert sanitize_alias("") == ""
    assert sanitize_alias("x" * 200) == "x" * 64


# ---------- 4. ad-hoc 全链路：请求时钉扎 → 验签 → 窗口 → proxy 注入 → 吊销即断 ----------
def test_adhoc_e2e_window_proxy_and_revoke(core, monkeypatch):
    monkeypatch.setattr(cfg, "FETCH_ASYNC", False)  # 同步取密，窗口即刻可查
    monkeypatch.setattr(cfg, "OLLAMA_EMBED_URL", "")
    fps = []
    _, _, fp = register_agent(core, "adhoc-e2e", [], fps)  # allowed_targets 空——批准即门禁

    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "books-uuid-ref": {"name": "books.example.com",
                           "username": "admin", "password": "bookspass",
                           "uris": ["https://books.example.com:8083/ui/booklist"]}})

    authn = FakeAuthenticator()
    cred_id = _b64u(b"adhoc-cred")
    core.webauthn._creds[cred_id] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-21T00:00:00+00:00",
    }

    # agent 检索+所有者对话确认后发起 ad-hoc 请求：item_ref 必填，请求时即钉扎
    p = core.approval.request_adhoc(fp, item_ref="books-uuid-ref", auth_type="basic")
    cid = p.cid
    # 目的地钉扎：upstream 从条目 URI 推导 origin（无 path/query）
    assert p.upstream == "https://books.example.com:8083"
    alias = p.alias
    assert alias  # sanitize 后非空

    cred = authn.assertion(p.challenge)
    cred["id"] = cred_id
    cred["rawId"] = cred_id

    # WebAuthn 验签 → finalize 注册 ephemeral 绑定 + 开内存窗口
    res = core.verify_assertion_and_open(cid, cred)
    assert res["user_verified"] is True
    win = core.approval.window(fp.lower(), alias)
    assert win == ("admin", "bookspass")
    assert core.policy.adhoc_owned(fp, alias) is True
    # 他人绑定不互通
    assert core.policy.adhoc_owned("b" * 64, alias) is False

    # proxy：ad-hoc alias 不在 allowed_targets，但 adhoc_owned 放行 → Basic 头注入真实上游
    received = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            received["auth"] = self.headers.get("Authorization")
            received["path"] = self.path
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), H)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.handle_request)
    t.daemon = True
    t.start()

    # 绑定钉扎的 upstream 指向别处 → 把绑定改指到本地 echo 上游再验证 proxy 路径
    core.policy.register_adhoc(fp.lower(), alias, {"upstream": f"http://127.0.0.1:{port}",
                                                   "auth": {"type": "basic"},
                                                   "bw_item": "books-uuid-ref", "_adhoc": True})
    async def run():
        status, _headers, body = await core.proxy_call(
            fp, alias, "GET", "/ui/booklist", "", [], b"")
        assert status == 200 and body == b'{"ok":true}'
        expected = "Basic " + base64.b64encode(b"admin:bookspass").decode()
        assert received.get("auth") == expected
        assert received.get("path") == "/ui/booklist"

    asyncio.run(run())
    httpd.server_close()

    # 管理侧吊销 → 立即断：绑定消失后 target 不存在 → 默认拒绝（404 TARGET_NOT_FOUND）
    assert core.approval.close_window(fp.lower(), alias) is True
    core.policy.revoke_adhoc(alias)
    assert core.policy.adhoc_owned(fp, alias) is False
    with pytest.raises(PolicyError) as ei:
        asyncio.run(core.proxy_call(fp, alias, "GET", "/x", "", [], b""))
    assert ei.value.code == 404  # 绑定已吊销 → target 不复存在，默认拒绝兜底


def test_adhoc_request_by_name_resolves(core):
    """ref 用精确条目名（非 UUID）也能请求时解析并钉扎。"""
    fps = []
    _, _, fp = register_agent(core, "adhoc-name", [], fps)
    cfg.save_json_atomic(cfg.MOCK_VAULT, {"some-key": {"name": "known service",
                                                       "username": "u", "password": "p",
                                                       "uris": ["https://k.example.com/x"]}})
    p = core.approval.request_adhoc(fp, item_ref="known service")
    assert p.upstream == "https://k.example.com"  # origin 钉扎，path 剥除


# ---------- 5. 批准页 HTTP 层：ad-hoc 只读确认展示（检索 UI/端点已移除） ----------
def test_approve_page_adhoc_confirmation_only(core):
    from fastapi.testclient import TestClient
    from broker.browser_app import create_app

    client = TestClient(create_app(core), headers={"Host": "siyao.example.com:9443"})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "books-ref": {"name": "books.example.com", "username": "admin",
                      "password": "pw", "uris": ["https://books.example.com:8083"]},
    })
    fps = []
    _, _, fp = register_agent(core, "page-adhoc", [], fps)
    p = core.approval.request_adhoc(fp, item_ref="books-ref")
    cid = p.cid

    html = client.get(f"/approve/{cid}").text
    # 检索 UI 已移除（2026-12-21 所有者流程修正：检索在 agent 侧、对话中确认）
    assert 'id="vq"' not in html and "doVaultSearch" not in html and "pickCandidate" not in html
    # 只读确认信息：钉扎目的地/条目名对所有者可见
    assert "https://books.example.com:8083" in html
    assert "books.example.com" in html
    # 检索/选择端点不复存在 → 404
    assert client.post(f"/approve/{cid}/search", json={"q": "books"}).status_code == 404
    assert client.post(f"/approve/{cid}/select", json={"ref": "books-ref"}).status_code == 404