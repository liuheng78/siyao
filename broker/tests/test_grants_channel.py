"""Grant 通道集成测试（M1 W2，2026-12-24）。

覆盖：验签落库（grant_opts 权威序/TTL 钳制）、grant 免重批通道（内存窗口
失效后 proxy/secret 透明重取密）、能力维方法闸（CAPABILITY_EXCEEDED）、
GRANT_ENABLED=0 回落、撤销即失效、agent_server intent 字段校验。
"""
import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import broker.config as cfg
from broker import ca as ca_mod
from broker.policy import PolicyError
from test_e2e import FakeAuthenticator, register_agent, _b64u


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


def _setup(core, agent="grant-agent", target="gdemo"):
    """登记 agent + 假 passkey + target/mock vault，返回 (fp, authn)。"""
    fps = []
    _, _, fp = register_agent(core, agent, [target], fps)
    authn = FakeAuthenticator()
    cid = _b64u(b"grant-cred")
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-24T00:00:00+00:00",
    }
    cfg.save_json_atomic(cfg.TARGETS_FILE, {target: {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
        "bw_item": f"{target}-item"}})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {f"{target}-item": {
        "username": "u-g", "password": "p-g"}})
    return fp, authn


def _approve(core, fp, authn, target="gdemo", grant_opts=None):
    """走完整批准验签：返回 verify 结果（含 grant 元数据）。"""
    p = core.approval.request(fp, target, "测试授权")
    cred = authn.assertion(p.challenge)
    cred["id"] = _b64u(b"grant-cred")
    cred["rawId"] = cred["id"]
    return core.verify_assertion_and_open(p.cid, cred, grant_opts=grant_opts)


# ---------- 验签落库 ----------
def test_verify_creates_grant_with_opts(core):
    fp, authn = _setup(core)
    res = _approve(core, fp, authn, grant_opts={
        "ttl_seconds": 7200, "capability": "write", "purpose": "  Ａ股复盘　" * 1})
    assert res.get("grant", {}).get("capability") == "write"
    assert res["grant"]["purpose"] == "a股复盘"
    assert res["grant"]["ttl_seconds"] == 7200
    g = core.approval.grant_lookup(fp, "gdemo", "readonly")
    assert g is not None and g["agent_id"] == fp.lower()  # v1 注册表：agent_id=fp


def test_grant_ttl_clamped_server_side(core, monkeypatch):
    fp, authn = _setup(core)
    monkeypatch.setattr(cfg, "GRANT_MAX_TTL", 60)
    res = _approve(core, fp, authn, grant_opts={"ttl_seconds": 10 ** 9})
    assert res["grant"]["ttl_seconds"] == 60  # 用户可设短不可设超上限


def test_grant_disabled_no_persist(core, monkeypatch):
    fp, authn = _setup(core)
    monkeypatch.setattr(cfg, "GRANT_ENABLED", 0)
    res = _approve(core, fp, authn, grant_opts={"ttl_seconds": 3600})
    assert "grant" not in res
    assert core.approval.grant_lookup(fp, "gdemo") is None


# ---------- grant 免重批通道 ----------
def _one_shot_upstream(received: dict):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            received["auth"] = self.headers.get("Authorization")
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    return srv


def test_grant_channel_proxy_without_reapproval(core):
    fp, authn = _setup(core)
    received = {}
    srv = _one_shot_upstream(received)
    port = srv.server_address[1]
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"gdemo": {
        "upstream": f"http://127.0.0.1:{port}", "auth": {"type": "basic"},
        "bw_item": "gdemo-item"}})
    _approve(core, fp, authn)
    # 模拟重启/过期：清空内存窗口 → grant 仍在，proxy 应透明重取密放行
    core.approval._window.pop((fp.lower(), "gdemo"), None)
    status, _h, _b = asyncio.run(
        core.proxy_call(fp, "gdemo", "GET", "/x", "", [], b""))
    assert status == 200
    assert received["auth"] is not None  # 上游收到注入的认证头
    g = core.approval.grant_lookup(fp, "gdemo")
    assert g is not None and g["use_count"] >= 1


def test_grant_channel_secret_delivery(core):
    fp, authn = _setup(core)
    _approve(core, fp, authn)
    core.approval._window.pop((fp.lower(), "gdemo"), None)
    out = asyncio.run(core.secret_delivery(fp, "gdemo"))
    assert out["username"] == "u-g" and out["password"] == "p-g"


def test_capability_gate_blocks_write_on_readonly(core):
    fp, authn = _setup(core)
    _approve(core, fp, authn, grant_opts={"capability": "readonly"})
    core.approval._window.pop((fp.lower(), "gdemo"), None)
    with pytest.raises(PolicyError) as ei:
        asyncio.run(core.proxy_call(fp, "gdemo", "POST", "/x", "", [], b"{}"))
    assert ei.value.code == 403 and ei.value.error_code == "CAPABILITY_EXCEEDED"


def test_capability_gate_blocks_write_with_live_window(core):
    """回归（2026-12-24 生产实锤）：方法闸曾只在 window=None 分支生效——
    批准后的活窗口让 readonly 档 POST 直通。闸必须无条件执行，与窗口状态无关。"""
    fp, authn = _setup(core)
    received = {}
    srv = _one_shot_upstream(received)
    port = srv.server_address[1]
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"gdemo": {
        "upstream": f"http://127.0.0.1:{port}", "auth": {"type": "basic"},
        "bw_item": "gdemo-item"}})
    _approve(core, fp, authn, grant_opts={"capability": "readonly"})
    # 不清窗口：活窗口在场（生产批准后的真实状态）——POST 仍必须被闸拦
    with pytest.raises(PolicyError) as ei:
        asyncio.run(core.proxy_call(fp, "gdemo", "POST", "/x", "", [], b"{}"))
    assert ei.value.code == 403 and ei.value.error_code == "CAPABILITY_EXCEEDED"
    # 同一授权下 GET（readonly 档）应正常放行 → 闸不得过度拦截
    status, _h, _b = asyncio.run(core.proxy_call(fp, "gdemo", "GET", "/x", "", [], b""))
    assert status == 200 and received.get("auth") is not None


def test_revoked_grant_falls_back_to_window_missing(core):
    fp, authn = _setup(core)
    _approve(core, fp, authn)
    core.approval.grants.revoke_all(agent_id=fp.lower(), reason="test_kill")
    core.approval._window.pop((fp.lower(), "gdemo"), None)
    from broker.handlers import WindowMissing
    with pytest.raises(WindowMissing):
        asyncio.run(core.proxy_call(fp, "gdemo", "GET", "/x", "", [], b""))


# ---------- agent_server intent 字段校验 ----------
def test_intent_route_validation(core):
    from broker.agent_server import AgentServer
    srv = AgentServer(core)
    fps = []
    _, _, fp = register_agent(core, "intent-agent", ["gdemo"], fps)
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"gdemo": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
        "bw_item": "gdemo-item"}})

    async def post(body):
        return await srv._route(
            fp, "POST", "/api/v1/approval/request", [], json.dumps(body).encode())

    async def run():
        # 非法 capability 枚举 → 400（fail-closed）
        status, _h, b = await post({"target": "gdemo", "reason": "x",
                                    "intent": {"capability": "superuser"}})
        assert status == 400 and json.loads(b)["error_code"] == "BAD_REQUEST"
        # 未知 intent 字段 → 400
        status, _h, b = await post({"target": "gdemo", "reason": "x",
                                    "intent": {"owner": "me"}})
        assert status == 400
        # intent 非对象 → 400
        status, _h, b = await post({"target": "gdemo", "reason": "x", "intent": "readonly"})
        assert status == 400
        # 合法声明 → 200 且 to_public 带 capability/purpose
        status, _h, b = await post({"target": "gdemo", "reason": "x",
                                    "intent": {"capability": "WRITE", "purpose": "Daily review"}})
        assert status == 200
        obj = json.loads(b)
        assert obj["capability"] == "write" and obj["purpose"] == "daily review"
    asyncio.run(run())