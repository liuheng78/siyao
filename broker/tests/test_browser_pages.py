"""UX 整合改造测试（2026-12-20）：批准页单页 hub、cid 绑定注册、终态展示。

复用 test_e2e 的 FakeAuthenticator/register_agent（同目录 tests/ 可被 pytest prepend 导入）。
"""
import base64
import json
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes

import broker.config as cfg
from broker import ca as ca_mod

from test_e2e import FakeAuthenticator, _b64u, register_agent


@pytest.fixture(scope="module")
def ca_init():
    ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()
    cfg.ensure_dirs()
    return True


@pytest.fixture()
def core(ca_init):
    from broker.handlers import Core
    return Core()


@pytest.fixture()
def client(core):
    from fastapi.testclient import TestClient
    from broker.browser_app import create_app
    return TestClient(create_app(core), headers={"Host": "siyao.example.com:9443"})


def seed_env(core, target="demo", display="演示系统", trust=1800):
    """注册 agent + 种入凭证 + targets（含 display_name/trust_ttl）+ mock vault。"""
    fps = []
    _, _, fp = register_agent(core, "ux-agent", [target], fps)
    authn = FakeAuthenticator()
    cid = _b64u(b"cred-ux-1")
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(),
        "sign_count": 0,
        "label": "ux-device",
        "created": "2026-12-20T00:00:00+00:00",
    }
    cfg.save_json_atomic(cfg.TARGETS_FILE, {target: {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
        "bw_item": f"{target}-item",
        "display_name": display, "trust_ttl": trust}})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {f"{target}-item": {
        "username": "u-ux", "password": "p-ux"}})
    return fp, authn, cid


# ---------- 批准页：用户友好、无技术参数 ----------
def test_approval_page_user_friendly(client, core):
    fp, _, _ = seed_env(core)
    p = core.approval.request(fp, "demo", "帮我取演示系统的登录密码")
    r = client.get(f"/approve/{p.cid}")
    assert r.status_code == 200
    html = r.text
    # 用户需确认的信息以易懂方式呈现
    assert "ux-agent" in html            # 请求方
    assert "演示系统" in html             # display_name 而非内部 target 名
    assert "未经验证" in html              # agent 自述理由已标注不可信
    assert "待批准" in html
    assert "安装根证书" in html and "注册本设备凭证" in html  # 一体化设置步骤
    assert "/ca.crt" in html
    # 技术参数一律不上页面
    for leak in ("challenge_sha256", "agent_fp", "sign_count", "webauthn.get"):
        assert leak not in html, f"页面泄露技术字段: {leak}"


def test_invalid_cid_page(client):
    r = client.get("/approve/does-not-exist")
    assert r.status_code == 200
    assert "无此待批记录" in r.text


# ---------- 注册绑定待批 cid（替代旧 reg_token）+ D-001 会话闸 ----------
def test_registration_requires_pending_cid(client, core):
    fp, _, _ = seed_env(core)
    p = core.approval.request(fp, "demo", "x")
    # D-001：无管理员会话 → 401（注册端点不再匿名可用）
    r0 = client.post(f"/approve/{p.cid}/begin-registration")
    assert r0.status_code == 401
    assert r0.json()["ok"] is False
    # 持管理员会话 → 待批 cid 200 + options
    client.cookies.set("broker_admin", core.admin_guard.make_cookie())
    r = client.post(f"/approve/{p.cid}/begin-registration")
    assert r.status_code == 200
    j = r.json()
    assert j["ok"] is True and j["state"] and j["options"]["challenge"]
    # 会话成立后，随机 cid 仍按业务语义 404（闸不放行任意路径）
    r2 = client.post("/approve/no-such-cid/begin-registration")
    assert r2.status_code == 404
    assert r2.json()["ok"] is False


# ---------- verify → 窗口（真实 trust_ttl 回传，修硬编码） ----------
def test_verify_endpoint_opens_window(client, core, monkeypatch):
    monkeypatch.setattr(cfg, "FETCH_ASYNC", False)  # 同步取密，断言窗口即时可用
    fp, authn, cid_b64 = seed_env(core, trust=900)
    p = core.approval.request(fp, "demo", "x")
    cred = authn.assertion(p.challenge)
    cred["id"] = _b64u(b"cred-ux-1")
    cred["rawId"] = cred["id"]
    r = client.post(f"/approve/{p.cid}/verify", json={"credential": cred})
    assert r.status_code == 200
    j = r.json()
    assert j["ok"] is True
    assert j["window_seconds"] == 900  # targets.trust_ttl 真实值，非全局硬编码
    win = core.approval.window(fp.lower(), "demo")
    assert win == ("u-ux", "p-ux")


def test_verify_rejects_bad_credential(client, core):
    fp, _, _ = seed_env(core)
    p = core.approval.request(fp, "demo", "x")
    r = client.post(f"/approve/{p.cid}/verify", json={"credential": {"id": "bogus"}})
    assert r.status_code == 403
    assert r.json()["ok"] is False


# ---------- 拒绝 → 终态页 ----------
def test_deny_then_terminal_page(client, core):
    fp, _, _ = seed_env(core)
    p = core.approval.request(fp, "demo", "x")
    r = client.post(f"/approve/{p.cid}/deny")
    assert r.status_code == 200 and r.json()["ok"] is True
    # 终态保留：刷新页面仍显示状态
    html = client.get(f"/approve/{p.cid}").text
    assert "已拒绝" in html
    # 已结束记录不可再验签/注册（D-001：持会话后按业务语义 404）
    client.cookies.set("broker_admin", core.admin_guard.make_cookie())
    assert client.post(f"/approve/{p.cid}/begin-registration").status_code == 404


# ---------- UA → 设备标签（零输入负担） ----------
def test_label_from_ua():
    from broker.browser_app import _label_from_ua
    ua_android = ("Mozilla/5.0 (Linux; Android 13; ALN-AL00; HarmonyOS; HUAWEI)"
                  " AppleWebKit/537.36 Chrome/114 Mobile Safari/537.36")
    assert _label_from_ua(ua_android) == "ALN-AL00"
    assert _label_from_ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64)") == "Windows PC"
    assert _label_from_ua("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)") == "iPhone"
    assert _label_from_ua("") == "unknown-device"


# ---------- CA 下载 + health ----------
def test_ca_download_and_health(client):
    r = client.get("/ca.crt")
    assert r.status_code == 200
    assert "BEGIN CERTIFICATE" in r.text
    h = client.get("/health").json()
    assert h["ok"] is True and h["registered_credentials"] >= 1