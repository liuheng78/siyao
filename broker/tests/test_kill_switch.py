"""W5 kill switch / Grant 治理测试（M1，2026-12-24）。

覆盖：管理 API 鉴权门、grant 列表（人话名注入）、单条/整档案吊销、
kill switch 全库吊销+清内存窗口、吊销后 grant 通道即断（fail-closed）。
"""
import time

import pytest
from fastapi.testclient import TestClient

import broker.admin as badmin
import broker.config as cfg
from broker import ca as ca_mod
from test_admin import FakePassModule, ADMIN_PW
from test_e2e import FakeAuthenticator, register_agent, _b64u


@pytest.fixture(scope="module", autouse=True)
def _ca():
    ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()
    cfg.ensure_dirs()
    return True


@pytest.fixture()
def fakepass(monkeypatch):
    fp = FakePassModule()
    monkeypatch.setattr(badmin, "subprocess", fp)
    return fp


@pytest.fixture()
def core(fakepass, monkeypatch, tmp_path):
    # Grant DB 每测试独立文件：防全会程共享 grants.db 的跨模块计数污染
    monkeypatch.setattr(cfg, "GRANTS_DB", tmp_path / f"grants-{time.time_ns()}.db")
    from broker.handlers import Core
    return Core()


@pytest.fixture()
def client(core):
    from broker.browser_app import create_app
    return TestClient(create_app(core), headers={"Host": "siyao.example.com:9443"})


@pytest.fixture()
def authed(client):
    client.post("/admin/api/bootstrap", json={"password": ADMIN_PW})
    client.post("/admin/api/login", json={"password": ADMIN_PW})
    return client


def seed_grant(core, agent="ks-agent", target="ks-demo"):
    fps = []
    _, _, fp = register_agent(core, agent, [target], fps)
    authn = FakeAuthenticator()
    cid = _b64u(b"cred-ks")
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-24T00:00:00+00:00",
    }
    cfg.save_json_atomic(cfg.TARGETS_FILE, {target: {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
        "bw_item": f"{target}-item"}})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {f"{target}-item": {
        "username": "u-ks", "password": "p-ks"}})
    p = core.approval.request(fp, target, "kill switch 测试")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid; cred["rawId"] = cid
    core.verify_assertion_and_open(p.cid, cred)
    return fp


# ---------- 鉴权门 ----------
def test_grants_api_requires_auth(client):
    assert client.get("/admin/api/grants").status_code == 401
    assert client.post("/admin/api/grants/revoke", json={"all": True}).status_code == 401


# ---------- 列表 + 单条吊销 ----------
def test_grant_list_and_revoke(authed, core):
    fp = seed_grant(core)
    r = authed.get("/admin/api/grants")
    assert r.status_code == 200
    gs = r.json()["grants"]
    assert len(gs) == 1
    assert gs[0]["agent_name"] == "ks-agent"   # agent_id → 人话名注入
    assert gs[0]["capability"] == "write" and gs[0]["revoked"] is False  # 2026-12-25：能力缺省=可读写
    r = authed.post("/admin/api/grants/revoke", json={"id": gs[0]["id"]})
    assert r.json()["ok"] is True
    assert authed.get("/admin/api/grants").json()["grants"] == []  # 默认只看活跃
    # 幂等：再吊一次 → 404
    assert authed.post("/admin/api/grants/revoke", json={"id": gs[0]["id"]}).status_code == 404
    # fail-closed：grant 已死 → grant_lookup 落空
    assert core.approval.grant_lookup(fp, "ks-demo") is None


# ---------- kill switch ----------
def test_kill_switch_revokes_everything(authed, core):
    fp1 = seed_grant(core)
    # 第二个 agent 的 grant 也进库
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"ks-demo2": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
        "bw_item": "ks-demo2-item"}})
    fp2 = seed_grant(core, agent="ks-agent2", target="ks-demo2")
    assert len(core.approval.grants.list_grants()) == 2
    # 内存窗口在场（验签刚开过窗）
    r = authed.post("/admin/api/grants/revoke", json={"all": True})
    j = r.json()
    assert j["ok"] and j["revoked"] == 2 and j["windows_closed"] >= 1
    assert core.approval.grants.list_grants() == []
    # fail-closed：跨 agent 的 grant 查询全部落空、内存窗口已清（吊销即断）
    assert core.approval.grant_lookup(fp1, "ks-demo") is None
    assert core.approval.grant_lookup(fp2, "ks-demo2") is None
    assert core.approval.window(fp1, "ks-demo") is None
    assert core.approval.window(fp2, "ks-demo2") is None


def test_kill_switch_blocks_grant_channel(authed, core):
    import asyncio
    from broker.handlers import WindowMissing
    fp = seed_grant(core)
    authed.post("/admin/api/grants/revoke", json={"all": True})
    core.approval._window.pop((fp.lower(), "ks-demo"), None)  # 模拟窗口过期
    with pytest.raises(WindowMissing):
        asyncio.run(core.proxy_call(fp, "ks-demo", "GET", "/x", "", [], b""))


# ---------- 整档案吊销 ----------
def test_revoke_by_agent_id(authed, core):
    fp = seed_grant(core)
    r = authed.post("/admin/api/grants/revoke", json={"agent_id": fp.lower()})
    j = r.json()
    assert j["ok"] and j["revoked"] == 1 and j["windows_closed"] >= 1
    assert core.approval.grant_lookup(fp, "ks-demo") is None