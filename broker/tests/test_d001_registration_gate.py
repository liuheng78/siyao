"""D-001 回归测试（2026-12-26）：passkey 注册的管理员会话闸。

漏洞原始形态：4 个镜像注册端点（/approve|/enroll × begin|finish-registration）
完全公开 → LAN 任意设备可伪造 attestation(fmt=none) 自注册「所有者凭证」→
自批入驻/自批取密 → 领取 agent 证书；且 _register_agent 对已存在 agent_id
执行 fps 追加（轮换语义）→ 可完全接管现有 agent 身份。

修复：镜像端点统一要求管理员会话 cookie（无会话 → 401 + 指引）；
新增 /admin/api/passkeys/register-begin|finish（_auth_err+_origin_err）；
cookie path 从 /admin 放宽到 /（浏览器才会向镜像路径回发会话）。
本文件锁定：无会话必 401、有会话按业务语义放行、登录 cookie path=/。
"""
import subprocess  # noqa: F401  (fixture 隔离用，保持与 test_admin 同款手法)

import pytest
from fastapi.testclient import TestClient

import broker.admin as badmin
import broker.config as cfg
from broker import ca as ca_mod


class FakePassModule:
    """假 subprocess：仅服务 PassClient 的 pass show/insert/rm。"""

    def __init__(self):
        self.store = {}

    class _P:
        def __init__(self, rc, out="", err=""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    def run(self, cmd, capture_output=True, text=True, env=None, input=None, timeout=None):
        assert cmd[0] == "pass"
        op, entry = cmd[1], cmd[-1]
        if op == "show":
            if entry in self.store:
                return self._P(0, self.store[entry] + "\n")
            return self._P(1, "", "not found")
        if op == "insert":
            self.store[entry] = (input or "").rstrip("\n")
            return self._P(0)
        if op == "rm":
            self.store.pop(entry, None)
            return self
        raise AssertionError(f"unexpected pass op: {cmd}")


@pytest.fixture()
def fakepass(monkeypatch):
    fp = FakePassModule()
    monkeypatch.setattr(badmin, "subprocess", fp)
    return fp


@pytest.fixture(scope="module")
def ca_init():
    ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()
    cfg.ensure_dirs()
    return True


@pytest.fixture(scope="module", autouse=True)
def _isolate_agents_file(tmp_path_factory):
    """本模块期间把注册表指到独立文件（test_self_enroll 同款），零污染共享注册表。"""
    p = tmp_path_factory.mktemp("d001-agents") / "agents.json"
    old = cfg.AGENTS_FILE
    cfg.AGENTS_FILE = p
    yield
    cfg.AGENTS_FILE = old


@pytest.fixture()
def core(ca_init):
    from broker.handlers import Core
    return Core()


@pytest.fixture()
def client(core):
    return TestClient(create_app_fresh(core), headers={"Host": "siyao.example.com:9443"})


def create_app_fresh(core):
    from broker.browser_app import create_app
    return create_app(core)


ADMIN_PW = "d001-gate-correct-horse"
MIRROR_REG_ENDPOINTS = None  # 在 fixture 里按记录构造


def _seed_demo_target():
    """approval.request 要求目标已注册（policy 默认拒绝）——种一个最小 demo target。"""
    cfg.save_json_atomic(cfg.TARGETS_FILE, {
        "demo": {"upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
                 "bw_item": "demo-item", "display_name": "演示系统", "trust_ttl": 900}})


def _admin_cookie(client, core):
    return core.admin_guard.make_cookie()


# ---------- 闸：无管理员会话 → 401（4 个镜像端点全数把守） ----------
def test_mirror_endpoints_reject_without_session(client, core, fakepass):
    from test_e2e import register_agent
    from test_self_enroll import make_csr, PAIR_CODE
    _seed_demo_target()
    n_before = len(core.webauthn.credentials())  # 凭证库文件跨测试持久化，断言增量
    _, _, fp = register_agent(core, "gate-agent", ["demo"], [])
    p = core.approval.request(fp, "demo", "x")
    rec = core.enroll.submit(make_csr("gate-agent").encode(), PAIR_CODE, "1.2.3.4")

    targets = [
        f"/approve/{p.cid}/begin-registration",
        f"/approve/{p.cid}/finish-registration",
        f"/enroll/{rec.eid}/begin-registration",
        f"/enroll/{rec.eid}/finish-registration",
    ]
    for url in targets:
        r = client.post(url, json={"state": "x", "credential": {"id": "bogus"}})
        assert r.status_code == 401, f"{url} 应 401，实际 {r.status_code}"
        j = r.json()
        assert j["ok"] is False and j.get("error_code") == "UNAUTHENTICATED"
    # 注册库零增长：攻击者无法在无会话时落入任何凭证
    # （凭证库文件跨测试持久化，故断言增量而非空库）
    assert len(core.webauthn.credentials()) == n_before


def test_mirror_endpoints_reject_with_forged_cookie(client, core, fakepass):
    """伪造/过期 cookie 同样被拒（cookie_valid 恒时比较 + exp 校验）。"""
    client.cookies.set("broker_admin", "forged.body.sig")
    r = client.post("/approve/any-cid/begin-registration")
    assert r.status_code == 401


# ---------- 放行：持会话 → 按业务语义（不再是无差别拒绝） ----------
def test_mirror_endpoints_accept_with_session(client, core, fakepass):
    from test_e2e import register_agent
    from test_self_enroll import make_csr, PAIR_CODE
    _seed_demo_target()
    _, _, fp = register_agent(core, "gate-agent2", ["demo"], [])
    p = core.approval.request(fp, "demo", "x")
    rec = core.enroll.submit(make_csr("gate-agent2").encode(), PAIR_CODE, "1.2.3.4")
    client.cookies.set("broker_admin", _admin_cookie(client, core))

    r = client.post(f"/approve/{p.cid}/begin-registration")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert r.json()["options"]["challenge"]

    r = client.post(f"/enroll/{rec.eid}/begin-registration")
    assert r.status_code == 200 and r.json()["ok"] is True

    # 会话成立后，业务校验仍在：随机 cid/eid → 404（闸不掩盖语义）
    assert client.post("/approve/no-such/begin-registration").status_code == 404
    assert client.post("/enroll/no-such/begin-registration").status_code == 404


# ---------- 管理页注册端点：同样要求会话 ----------
def test_admin_register_endpoints_require_session(client, fakepass):
    r = client.post("/admin/api/passkeys/register-begin")
    assert r.status_code == 401 and r.json()["ok"] is False


def test_admin_register_begin_with_session(client, core, fakepass):
    client.post("/admin/api/bootstrap", json={"password": ADMIN_PW})
    lg = client.post("/admin/api/login", json={"password": ADMIN_PW})
    assert lg.status_code == 200
    # D-001 关键：cookie path 必须是 /，浏览器才会向 /approve/*、/enroll/* 回发
    sc = lg.headers.get("set-cookie", "")
    assert "path=/" in sc.lower() and "path=/admin" not in sc.lower()
    r = client.post("/admin/api/passkeys/register-begin")
    assert r.status_code == 200
    j = r.json()
    assert j["ok"] is True and j["state"] and j["options"]["challenge"]


# ---------- 真实登录流（bootstrap→login）后镜像端点放行 ----------
def test_login_then_mirror_flow(client, core, fakepass):
    from test_e2e import register_agent
    from test_self_enroll import make_csr, PAIR_CODE
    client.post("/admin/api/bootstrap", json={"password": ADMIN_PW})
    assert client.post("/admin/api/login", json={"password": ADMIN_PW}).status_code == 200
    _, _, fp = register_agent(core, "gate-agent3", ["demo"], [])
    p = core.approval.request(fp, "demo", "x")
    r = client.post(f"/approve/{p.cid}/begin-registration")
    assert r.status_code == 200
