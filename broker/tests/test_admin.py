"""Admin 管理页集成测试（2026-12-21）：bootstrap/登录/锁定、状态、密钥存储、passkey 撤销守卫、日志过滤、秘密不落地。

TestClient 走 http://testserver（conftest 已设 ADMIN_COOKIE_SECURE=0）；pass 用假 subprocess。
"""
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import broker.admin as badmin
import broker.config as cfg


class FakePassModule:
    """假 subprocess 模块：仅服务 PassClient 的 pass show/insert/rm 调用。"""

    def __init__(self):
        self.store = {}

    @staticmethod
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
            assert "-f" in cmd and "-m" in cmd
            self.store[entry] = (input or "").rstrip("\n")
            return self._P(0)
        if op == "rm":
            self.store.pop(entry, None)
            return self._P(0)
        raise AssertionError(f"unexpected pass op: {cmd}")


@pytest.fixture()
def fakepass(monkeypatch):
    fp = FakePassModule()
    monkeypatch.setattr(badmin, "subprocess", fp)
    return fp


@pytest.fixture(autouse=True)
def gpg_isolate(monkeypatch):
    """GPG 相关路径每测试全新短路径目录隔离。

    短路径是硬约束：pytest tmp_path 落 TCC 长路径（/private/var/folders/...）→
    macOS AF_UNIX bind 上限 ~103 字符 → gpg-agent socket 起不来（记忆 2026-12-21）。
    GpgStore 经 python subprocess 调 gpg（=生产形态，干净）。
    """
    base = tempfile.mkdtemp(prefix="/tmp/admg-")
    monkeypatch.setattr(cfg, "BW_HOME", Path(base))
    monkeypatch.setattr(cfg, "GPG_CANARY", Path(base) / "admin" / "store_canary.gpg")
    monkeypatch.setattr(cfg, "GPG_BACKUP_DIR", Path(base) / "admin" / "backups")
    yield base
    subprocess.run(["gpgconf", "--homedir", str(Path(base) / "gnupg"), "--kill", "gpg-agent"],
                   capture_output=True, timeout=10)
    time.sleep(0.2)
    shutil.rmtree(base, ignore_errors=True)


@pytest.fixture()
def core(fakepass):
    from broker.handlers import Core
    return Core()


@pytest.fixture()
def client(core):
    from broker.browser_app import create_app
    return TestClient(create_app(core), headers={"Host": "siyao.example.com:9443"})


ADMIN_PW = "correct-horse-battery"  # ≥10 位


def bootstrap(client, pw=ADMIN_PW):
    return client.post("/admin/api/bootstrap", json={"password": pw})


def login(client, pw=ADMIN_PW):
    return client.post("/admin/api/login", json={"password": pw})


# ---------- bootstrap / 登录 / 锁定 ----------
def test_bootstrap_then_login_flow(client, fakepass):
    assert client.get("/admin/api/session").json()["bootstrap"] is True
    r = bootstrap(client, "short")           # <10 位 → 400
    assert r.status_code == 400
    r = bootstrap(client)
    assert r.status_code == 200 and r.json()["ok"] is True
    assert client.get("/admin/api/session").json()["bootstrap"] is False
    assert bootstrap(client).status_code == 409   # 不可重复初始化
    assert login(client, "wrong-pw!!!").status_code == 401
    assert login(client).status_code == 200
    assert client.get("/admin/api/status").status_code == 200


def test_login_lockout_after_max_fails(client, fakepass):
    bootstrap(client)
    codes = [login(client, f"bad-{i}").status_code for i in range(cfg.ADMIN_MAX_FAILS)]
    # 前 N-1 次 401；第 N 次失败触发锁定 → 该次即 429
    assert codes[:-1] == [401] * (cfg.ADMIN_MAX_FAILS - 1)
    assert codes[-1] == 429
    r = login(client, ADMIN_PW)               # 锁定中即使正确密码也 429
    assert r.status_code == 429 and r.json()["retry_after"] >= 1


def test_admin_logout_clears_session(client, fakepass):
    bootstrap(client)
    login(client)
    assert client.get("/admin/api/status").status_code == 200
    assert client.post("/admin/api/logout").status_code == 200
    client.cookies.clear()
    assert client.get("/admin/api/status").status_code == 401


def test_unauthenticated_endpoints_401(client, fakepass):
    bootstrap(client)
    client.cookies.clear()  # bootstrap 响应自带会话 cookie——清掉模拟未登录
    for m, url in (("get", "/admin/api/status"), ("get", "/admin/api/passkeys"),
                   ("get", "/admin/api/logs"), ("post", "/admin/api/bw/login"),
                   ("post", "/admin/api/secrets/master"), ("delete", "/admin/api/secrets/apikey"),
                   ("get", "/admin/api/agents"), ("post", "/admin/api/agents/targets"),
                   ("post", "/admin/api/agents/revoke"), ("post", "/admin/api/agents/rate")):
        r = client.request(m, url)
        assert r.status_code == 401, url


# ---------- origin 校验 ----------
def test_origin_mismatch_rejected(client, fakepass):
    bootstrap(client)
    login(client)
    r = client.post("/admin/api/bw/login", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


# ---------- 状态 ----------
def test_status_payload(client, fakepass, core):
    bootstrap(client)
    login(client)
    # 种入主密码 + apikey + 两条 passkey
    client.post("/admin/api/secrets/master", json={"password": "bw-master-pw"})
    client.post("/admin/api/secrets/apikey",
                json={"client_id": "user.cid-x", "client_secret": "csec-x"})
    core.webauthn._creds["aa"] = {"public_key": "cHVi", "sign_count": 0,
                                   "label": "d1", "created": "2026-12-21T00:00:00+00:00"}
    core.webauthn._creds["bb"] = {"public_key": "cHVi", "sign_count": 0,
                                   "label": "d2", "created": "2026-12-21T00:00:01+00:00"}
    d = client.get("/admin/api/status").json()
    assert d["has_master"] is True and d["has_apikey"] is True
    assert d["passkeys"] == 2
    assert d["bw"] == {"status": "unlocked", "serverUrl": "mock"}
    assert d["uptime_s"] >= 0


# ---------- 秘密不落地 ----------
def test_secrets_never_in_audit_log(client, fakepass):
    bootstrap(client)
    login(client, "wrong-on purpose1")        # 失败登录不记录密码值
    client.post("/admin/api/secrets/master", json={"password": "sup3r-s3cret-pw"})
    client.post("/admin/api/secrets/apikey",
                json={"client_id": "user.cid-x", "client_secret": "top-secret-val"})
    login(client)
    log = (cfg.AUDIT_DIR / "audit.log").read_text()
    for secret in ("sup3r-s3cret-pw", "top-secret-val", "wrong-on purpose1", ADMIN_PW):
        assert secret not in log, f"审计日志泄露秘密值: {secret[:6]}…"
    # 长度类字段存在（master_len）或被脱敏——两者皆可接受，但不得有值
    assert "master_len" in log


# ---------- bw login/logout（mock adapter no-op） ----------
def test_bw_login_logout_endpoints(client, fakepass):
    bootstrap(client)
    login(client)
    assert client.post("/admin/api/bw/login").json()["ok"] is True
    assert client.post("/admin/api/bw/logout").json()["ok"] is True


# ---------- passkey 列表/使用记录/撤销守卫 ----------
def test_passkeys_list_usage_and_revoke_guard(client, fakepass, core):
    bootstrap(client)
    login(client)
    core.webauthn._creds["c1"] = {"public_key": "cHVi", "sign_count": 3,
                                   "label": "dev-1", "created": "2026-12-20T00:00:00+00:00"}
    core.webauthn._creds["c2"] = {"public_key": "cHVi", "sign_count": 0,
                                   "label": "dev-2", "created": "2026-12-21T00:00:00+00:00"}
    # 伪造审计使用记录：c1 两次 approval_verified（ts 由 Audit 生成无法注入——直接写文件构造历史）
    with open(cfg.AUDIT_DIR / "audit.log", "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": "2026-12-20T10:00:00+08:00", "event": "approval_verified",
                            "cred_id": "c1", "target": "demo"}) + "\n")
        f.write(json.dumps({"ts": "2026-12-21T09:00:00+08:00", "event": "approval_verified",
                            "cred_id": "c1", "target": "demo"}) + "\n")
    d = client.get("/admin/api/passkeys").json()
    by_id = {c["cred_id"]: c for c in d["credentials"]}
    assert by_id["c1"]["uses"]["count"] == 2
    assert by_id["c1"]["uses"]["last"].startswith("2026-12-21")
    assert by_id["c2"]["uses"]["count"] == 0
    # 撤销 c1 → 成功；再撤最后一条 c2 → 409（硬规则）
    assert client.post("/admin/api/passkeys/c1/revoke").status_code == 200
    r = client.post("/admin/api/passkeys/c2/revoke")
    assert r.status_code == 409 and "最后一条" in r.json()["error"]
    # 未知 cid → 404
    assert client.post("/admin/api/passkeys/nope/revoke").status_code == 404


# ---------- 日志过滤 ----------
def test_logs_filter_and_order(client, fakepass, core):
    bootstrap(client)
    login(client)
    core.audit.log("test_event_a", target="t1")
    core.audit.log("test_event_b", target="t2")
    core.audit.log("test_event_a", target="t1")
    d = client.get("/admin/api/logs", params={"limit": 1000}).json()
    assert d["total"] >= 3
    # 倒序：最新在前（本测试内写入顺序 a,b,a → 倒序后首条为 a、次条为 b）
    events = [x["event"] for x in d["items"]]
    assert events[:2] == ["test_event_a", "test_event_b"]
    # event 前缀过滤
    d2 = client.get("/admin/api/logs", params={"event": "test_event_a", "limit": 1000}).json()
    assert all(x["event"] == "test_event_a" for x in d2["items"]) and d2["total"] >= 2
    # target 子串过滤
    d3 = client.get("/admin/api/logs", params={"target": "t2"}).json()
    assert all(x.get("target") == "t2" for x in d3["items"])


# ---------- 页面 ----------
def test_admin_page_served(client):
    r = client.get("/admin")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert "Broker 管理" in r.text
    assert client.get("/admin/").status_code in (200, 307)


# ---------- GPG 凭证库口令（方案三：双模式登录 + set/update） ----------
GPG_PW = "gpg-store-pw-1"


def test_passphrase_set_switches_login_to_gpg_mode(client, fakepass):
    s = client.get("/admin/api/session").json()
    assert s["bootstrap"] is True and s["passphrase_set"] is False
    bootstrap(client)  # legacy 管理员密码 → 会话 cookie
    assert client.post("/admin/api/passphrase/set", json={"password": "short"}).status_code == 400
    r = client.post("/admin/api/passphrase/set", json={"password": GPG_PW})
    assert r.status_code == 200 and r.json()["ok"] is True
    # legacy 条目 best-effort 删除；session 端点翻转
    assert fakepass.store.get(cfg.ADMIN_PASS_ENTRY) is None
    s = client.get("/admin/api/session").json()
    assert s["bootstrap"] is False and s["passphrase_set"] is True
    # 登录切 GPG 模式：GPG 口令可登录；legacy 管理员密码失效
    client.cookies.clear()
    assert login(client, GPG_PW).status_code == 200
    client.cookies.clear()
    assert client.post("/admin/api/login", json={"password": ADMIN_PW}).status_code == 401


def test_passphrase_set_closes_after_canary(client, fakepass):
    bootstrap(client)
    assert client.post("/admin/api/passphrase/set", json={"password": GPG_PW}).status_code == 200
    r = client.post("/admin/api/passphrase/set", json={"password": "another-pw-123"})
    assert r.status_code == 409


def test_status_exposes_passphrase_set(client, fakepass):
    bootstrap(client)
    assert client.get("/admin/api/status").json()["passphrase_set"] is False
    client.post("/admin/api/passphrase/set", json={"password": GPG_PW})
    assert client.get("/admin/api/status").json()["passphrase_set"] is True


def test_passphrase_update_flow(client, fakepass):
    bootstrap(client)
    client.post("/admin/api/passphrase/set", json={"password": GPG_PW})
    client.cookies.clear()
    # 无会话 → 401
    r = client.post("/admin/api/passphrase/update", json={"old": GPG_PW, "new": "brand-new-pw-2"})
    assert r.status_code == 401
    # 已登录：错误旧口令 → 401；新旧相同 → 400；正确旧口令 → 200
    login(client, GPG_PW)
    r = client.post("/admin/api/passphrase/update",
                    json={"old": "wrong-old-pw!", "new": "another-new-pw-3"})
    assert r.status_code == 401
    r = client.post("/admin/api/passphrase/update", json={"old": GPG_PW, "new": GPG_PW})
    assert r.status_code == 400
    r = client.post("/admin/api/passphrase/update", json={"old": GPG_PW, "new": "rotated-pw-2"})
    assert r.status_code == 200 and r.json()["ok"] is True
    # 新口令接管登录；旧口令立即失效
    client.cookies.clear()
    assert login(client, "rotated-pw-2").status_code == 200
    client.cookies.clear()
    assert client.post("/admin/api/login", json={"password": GPG_PW}).status_code == 401


def test_gpg_mode_login_lockout_shared(client, fakepass):
    """GPG 模式错误口令计入与 legacy 相同的锁定计数（共享 _fails）。"""
    bootstrap(client)
    client.post("/admin/api/passphrase/set", json={"password": GPG_PW})
    client.cookies.clear()
    codes = [client.post("/admin/api/login", json={"password": f"bad-{i}-pw!!"}).status_code
             for i in range(cfg.ADMIN_MAX_FAILS)]
    assert codes[:-1] == [401] * (cfg.ADMIN_MAX_FAILS - 1)
    assert codes[-1] == 429


# ---------- 批 A-8：激活态（store_ready）与 /admin/api/unlock ----------
def test_store_ready_lifecycle(client, fakepass, core):
    """store_ready 三态（真实探测语义）：legacy=None → set 后即热 → 杀 agent 冷=False → unlock 暖=True。

    「set 后即热」是诚实语义：set_passphrase 经 --passphrase-fd 产钥，gpg-agent 缓存已暖。
    生产中的冷态来自容器重启/错误口令探测杀 agent（E10）——用 kill_agent 模拟。
    """
    bootstrap(client)
    # legacy 模式：不适用 → None
    assert client.get("/admin/api/status").json()["store_ready"] is None
    assert client.get("/admin/api/session").json().get("store_ready") is None
    # 设置口令 → GPG 模式；agent 已随 set 流程暖机 → True
    assert client.post("/admin/api/passphrase/set", json={"password": GPG_PW}).status_code == 200
    assert client.get("/admin/api/status").json()["store_ready"] is True
    # 模拟容器重启/错误口令探测（E10 杀 agent）→ 冷 → False
    core.admin_guard.gpg.kill_agent()
    assert client.get("/admin/api/status").json()["store_ready"] is False
    # unlock 暖机（probe 语义：不签发会话 cookie）→ True；且未产生新会话
    client.cookies.clear()
    r = client.post("/admin/api/unlock", json={"password": GPG_PW})
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["store_ready"] is True
    assert client.get("/admin/api/status").status_code == 401  # unlock 不改变登录态


def test_unlock_wrong_pw_and_lockout_shared(client, fakepass):
    """unlock 错误口令计入共享锁定计数（与 login 同一 _fails）；锁定中即使正确也 429。"""
    bootstrap(client)
    client.post("/admin/api/passphrase/set", json={"password": GPG_PW})
    codes = [client.post("/admin/api/unlock", json={"password": f"bad-{i}-pw!!"}).status_code
             for i in range(cfg.ADMIN_MAX_FAILS)]
    assert codes[:-1] == [401] * (cfg.ADMIN_MAX_FAILS - 1)
    assert codes[-1] == 429
    # 锁定中：正确口令也 429（共享锁定，不绕过）
    r = client.post("/admin/api/unlock", json={"password": GPG_PW})
    assert r.status_code == 429 and r.json()["retry_after"] >= 1


# ---------- agent 注册表治理（2026-12-26 P0：清单/白名单/吊销/限速） ----------
@pytest.fixture()
def agents_file(tmp_path, monkeypatch):
    """本组测试独立注册表文件（不污染会话级共享 DATA）。"""
    p = tmp_path / "agents.json"
    monkeypatch.setattr(cfg, "AGENTS_FILE", p)
    return p


@pytest.fixture()
def admin_client(client, fakepass, agents_file):
    bootstrap(client)
    login(client)
    return client


def seed_registry(agents_file, aid="demo-agent", fps=("ab12cd34",), targets=("demo",),
                  rate=30, codename=""):
    rec = {"name": aid, "fps": list(fps), "allowed_targets": list(targets),
           "rate_per_min": rate}
    if codename:
        rec["codename"] = codename
    cfg.save_json_atomic(agents_file, {"version": 2, "agents": {aid: rec}})


def test_agents_list_shows_registry(admin_client, agents_file):
    seed_registry(agents_file, codename="演示代号")
    r = admin_client.get("/admin/api/agents")
    assert r.status_code == 200
    ags = r.json()["agents"]
    assert len(ags) == 1
    a = ags[0]
    assert a["agent_id"] == "demo-agent" and a["name"] == "demo-agent"
    assert a["codename"] == "演示代号"
    assert a["fps"] == ["ab12cd34"]
    assert a["allowed_targets"] == ["demo"]
    assert a["rate_per_min"] == 30 and a["revoked"] is False


def test_agents_targets_replace_and_unknown_hint(admin_client, agents_file):
    seed_registry(agents_file)
    r = admin_client.post("/admin/api/agents/targets",
                          json={"agent_id": "demo-agent", "targets": ["demo", " demo ", "bwt", ""]})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert r.json()["targets"] == ["demo", "bwt"]        # strip+去重+去空
    doc = cfg.load_json(agents_file, {})
    assert doc["agents"]["demo-agent"]["allowed_targets"] == ["demo", "bwt"]
    assert set(r.json()["unknown_targets"]) <= {"demo", "bwt"}   # targets 注册表为空→只提示不拦
    # 缺参/坏参
    assert admin_client.post("/admin/api/agents/targets", json={}).status_code == 400
    assert admin_client.post("/admin/api/agents/targets",
                             json={"agent_id": "no-such", "targets": []}).status_code == 404


def test_agents_rate_update_and_zero_blocks(admin_client, agents_file, core):
    seed_registry(agents_file, fps=("ff00",), rate=30)
    r = admin_client.post("/admin/api/agents/rate",
                          json={"agent_id": "demo-agent", "rate_per_min": 5})
    assert r.status_code == 200 and r.json()["rate_per_min"] == 5
    assert core.policy.agent_by_id("demo-agent")["rate_per_min"] == 5
    # 0 = 软封锁：档案在但 rate_ok 全拒
    admin_client.post("/admin/api/agents/rate", json={"agent_id": "demo-agent", "rate_per_min": 0})
    assert core.policy.rate_ok("ff00") is False
    assert admin_client.post("/admin/api/agents/rate",
                            json={"agent_id": "demo-agent", "rate_per_min": "abc"}).status_code == 400


def test_agents_revoke_unrevoke_default_deny(admin_client, agents_file, core):
    seed_registry(agents_file, fps=("beef01",))
    assert core.policy.agent("beef01") is not None        # 基线可用
    r = admin_client.post("/admin/api/agents/revoke",
                          json={"agent_id": "demo-agent", "revoked": True})
    assert r.status_code == 200 and r.json()["revoked"] is True
    assert core.policy.agent("beef01") is None            # 吊销→fp 索引剔除=默认拒绝
    assert core.policy.agent_by_id("demo-agent")["revoked"] is True
    assert admin_client.get("/admin/api/agents").json()["agents"][0]["revoked"] is True
    r = admin_client.post("/admin/api/agents/revoke",
                          json={"agent_id": "demo-agent", "revoked": False})
    assert r.status_code == 200 and r.json()["revoked"] is False
    assert core.policy.agent("beef01") is not None        # 解除恢复


def test_agent_mutations_audited(admin_client, agents_file, core):
    seed_registry(agents_file)
    admin_client.post("/admin/api/agents/targets", json={"agent_id": "demo-agent", "targets": ["x"]})
    admin_client.post("/admin/api/agents/rate", json={"agent_id": "demo-agent", "rate_per_min": 7})
    admin_client.post("/admin/api/agents/revoke", json={"agent_id": "demo-agent", "revoked": True})
    with open(core.audit._path, "r", encoding="utf-8") as f:  # noqa: SLF001
        evs = [json.loads(l).get("event") for l in f.read().splitlines() if l.strip()]
    for ev in ("admin_agent_targets_set", "admin_agent_rate_set", "admin_agent_revoked"):
        assert ev in evs
