"""本地取密通道 POST /api/v1/secret 测试（2026-12-23 浏览器登录能力）。

覆盖：门禁矩阵（未注册 403 / VAULT_SECRET_DELIVERY=0 → SECRET_DELIVERY_DISABLED 503 /
限速 429 / 无窗口 409 WindowMissing）、legacy 与 ad-hoc 全链路（WebAuthn 验签 →
窗口 → 明文正确）、滚动续期语义、审计永不含密值、路由层校验（405/400/200/403）。
"""
import asyncio
import json
import time

import pytest

import broker.config as cfg
from broker import ca as ca_mod
from broker.handlers import RateLimited, WindowMissing
from broker.policy import PolicyError
from test_e2e import FakeAuthenticator, register_agent, _b64u


@pytest.fixture(scope="module", autouse=True)
def _no_webauthn_leak():
    """同 test_adhoc_search 守护：种入的测试凭证不得泄漏给后续模块（test_admin 有精确计数断言）。"""
    before = cfg.load_json(cfg.WEBAUTHN_FILE, {})
    yield
    cfg.save_json_atomic(cfg.WEBAUTHN_FILE, before)


@pytest.fixture(scope="module", autouse=True)
def _ca():
    ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()
    cfg.ensure_dirs()
    return True


@pytest.fixture(autouse=True)
def _sync_fetch(monkeypatch):
    """同步取密：验签即开窗，测试确定性（异步路径由 test_async_fetch 覆盖）。"""
    monkeypatch.setattr(cfg, "FETCH_ASYNC", False)


@pytest.fixture()
def core():
    from broker.handlers import Core
    return Core()


# ---------- 辅助 ----------
def _open_window(core, fp, target, item_ref, creds, trust_ttl=None):
    """全流程开窗：targets.json + mock vault + WebAuthn 验签（legacy 批准路径）。"""
    authn = FakeAuthenticator()
    cid = _b64u(f"secret-cred-{target}".encode())
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-22T00:00:00+00:00",
    }
    tgt = {"upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}, "bw_item": item_ref}
    if trust_ttl is not None:
        tgt["trust_ttl"] = trust_ttl
    targets = cfg.load_json(cfg.TARGETS_FILE, {})
    targets[target] = tgt
    cfg.save_json_atomic(cfg.TARGETS_FILE, targets)
    vault = cfg.load_json(cfg.MOCK_VAULT, {})
    vault[item_ref] = {"username": creds[0], "password": creds[1]}
    cfg.save_json_atomic(cfg.MOCK_VAULT, vault)
    p = core.approval.request(fp, target, "secret delivery test")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid
    cred["rawId"] = cid
    core.verify_assertion_and_open(p.cid, cred)
    assert core.approval.window(fp.lower(), target) == creds


def _deliver(core, fp, target):
    return asyncio.run(core.secret_delivery(fp, target))


# ---------- 1. 门禁矩阵 ----------
def test_unregistered_fp_denied(core):
    with pytest.raises(PolicyError) as ei:
        _deliver(core, "f" * 64, "secret-demo")
    assert ei.value.code == 403
    assert ei.value.error_code == "AGENT_UNREGISTERED"


def test_switch_off_delivery_disabled(core, monkeypatch):
    monkeypatch.setattr(cfg, "VAULT_SECRET_DELIVERY", False)
    fps = []
    _, _, fp = register_agent(core, "secret-off", ["secret-demo"], fps)
    _open_window(core, fp, "secret-demo", "demo-item-off", ("u", "p"))
    with pytest.raises(PolicyError) as ei:
        _deliver(core, fp, "secret-demo")
    assert ei.value.code == 503
    assert ei.value.error_code == "SECRET_DELIVERY_DISABLED"


def test_window_missing_409(core):
    fps = []
    _, _, fp = register_agent(core, "secret-nowin", ["secret-demo"], fps)
    with pytest.raises(WindowMissing):
        _deliver(core, fp, "secret-demo")


def test_rate_limited(core):
    fps = []
    _, _, fp = register_agent(core, "secret-rate", ["secret-demo"], fps, rate=1)
    _open_window(core, fp, "secret-demo", "demo-item-rate", ("u1", "p1"))
    assert _deliver(core, fp, "secret-demo")["username"] == "u1"
    with pytest.raises(RateLimited):
        _deliver(core, fp, "secret-demo")


# ---------- 2. 全链路（legacy 预注册目标） ----------
def test_full_delivery_and_audit_never_contains_secret(core):
    fps = []
    _, _, fp = register_agent(core, "secret-full", ["secret-demo"], fps)
    PW = "s3cr3t-pw-Z9xQ"
    _open_window(core, fp, "secret-demo", "demo-item", ("calibrereader", PW))
    out = _deliver(core, fp, "secret-demo")
    assert out["target"] == "secret-demo"
    assert out["username"] == "calibrereader"
    assert out["password"] == PW
    assert out["window_seconds"] > 0
    # 目的地钉扎随密交付（2026-12-23 补强）：客户端注入器据此 fail-closed
    assert out["pinned_origin"] == "http://127.0.0.1:1"
    # 审计：secret_delivered 事件存在；密值绝不落审计日志
    entries = core.audit_query(fp, 100)["entries"]
    assert any(e.get("event") == "secret_delivered" for e in entries)
    with open(core.audit._path, "r", encoding="utf-8") as f:  # noqa: SLF001——同包兄弟模块，只读
        audit_text = f.read()
    assert PW not in audit_text


def test_delivery_rolls_window(core):
    fps = []
    _, _, fp = register_agent(core, "secret-roll", ["secret-demo"], fps)
    _open_window(core, fp, "secret-demo", "demo-item", ("u", "p"), trust_ttl=60)
    key = (fp.lower(), "secret-demo")
    before = core.approval._window[key][2]
    time.sleep(0.01)
    _deliver(core, fp, "secret-demo")
    after = core.approval._window[key][2]
    assert after > before  # 滚动续期：交付同 proxy 命中即刷新过期时间


def test_delivery_secret_window_missing_audited(core):
    fps = []
    _, _, fp = register_agent(core, "secret-audit409", ["secret-demo"], fps)
    with pytest.raises(WindowMissing):
        _deliver(core, fp, "secret-demo")
    entries = core.audit_query(fp, 100)["entries"]
    assert any(e.get("event") == "secret_window_missing" for e in entries)


# ---------- 3. 全链路（ad-hoc 批准即门禁） ----------
def test_full_delivery_adhoc(core, monkeypatch):
    monkeypatch.setattr(cfg, "OLLAMA_EMBED_URL", "")
    fps = []
    _, _, fp = register_agent(core, "secret-adhoc", [], fps)  # allowed_targets 空——批准即门禁
    cfg.save_json_atomic(cfg.MOCK_VAULT, {
        "cw-uuid-ref": {"name": "books.example.com", "username": "calibrereader",
                        "password": "cw-pass-7", "uris": ["https://books.example.com:8443/login"]}})
    authn = FakeAuthenticator()
    cid = _b64u(b"secret-adhoc-cred")
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-22T00:00:00+00:00",
    }
    p = core.approval.request_adhoc(fp, item_ref="cw-uuid-ref",
                                     auth_type="session_login", content_type="form")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid
    cred["rawId"] = cid
    core.verify_assertion_and_open(p.cid, cred)
    alias = p.target  # 验签钉扎后的最终别名
    out = _deliver(core, fp, alias)
    assert out["username"] == "calibrereader"
    assert out["password"] == "cw-pass-7"
    # ad-hoc：条目 URI → origin 钉扎，随密交付（无显式 --upstream 时的回落路径）
    assert out["pinned_origin"] == "https://books.example.com:8443"


# ---------- 4. 路由层 ----------
def test_route_layer(core):
    from broker.agent_server import AgentServer
    srv = AgentServer(core)
    fps = []
    _, _, fp = register_agent(core, "secret-route", ["secret-demo"], fps)
    _open_window(core, fp, "secret-demo", "demo-item", ("u-r", "p-r"))
    # GET → 405
    status, _h, _b = asyncio.run(srv._route(fp, "GET", "/api/v1/secret", [], b""))
    assert status == 405
    # POST 缺 target → 400
    status, _h, body = asyncio.run(srv._route(fp, "POST", "/api/v1/secret", [], json.dumps({}).encode()))
    assert status == 400
    assert json.loads(body)["error_code"] == "BAD_REQUEST"
    # POST 无效 JSON → 400
    status, _h, body = asyncio.run(srv._route(fp, "POST", "/api/v1/secret", [], b"{invalid"))
    assert status == 400
    assert json.loads(body)["error_code"] == "INVALID_JSON"
    # 合法 → 200 含密值（契约：仅本地管道消费）
    status, _h, body = asyncio.run(srv._route(
        fp, "POST", "/api/v1/secret", [], json.dumps({"target": "secret-demo"}).encode()))
    assert status == 200
    assert json.loads(body)["password"] == "p-r"
    # 无客户端证书 → 403 CLIENT_CERT_REQUIRED（路由层前置检查）
    status, _h, body = asyncio.run(srv._route(None, "POST", "/api/v1/secret", [], b"{}"))
    assert status == 403