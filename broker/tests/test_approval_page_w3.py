"""W3 批准页信息架构测试（M1，2026-12-24）：人话区/风险标注/KYA 身份卡片/TTL 档位。"""
import time

import pytest

import broker.config as cfg
from broker import ca as ca_mod
from test_e2e import FakeAuthenticator, _b64u, register_agent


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


@pytest.fixture()
def client(core):
    from fastapi.testclient import TestClient
    from broker.browser_app import create_app
    return TestClient(create_app(core), headers={"Host": "siyao.example.com:9443"})


def seed(core, agent="w3-agent", target="demo", display="演示系统"):
    fps = []
    _, _, fp = register_agent(core, agent, [target], fps)
    authn = FakeAuthenticator()
    cid = _b64u(b"cred-w3")
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-24T00:00:00+00:00",
    }
    cfg.save_json_atomic(cfg.TARGETS_FILE, {target: {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
        "bw_item": f"{target}-item", "display_name": display}})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {f"{target}-item": {
        "username": "u-w3", "password": "p-w3"}})
    return fp, authn, cid


# ---------- 人话区 + KYA + 风险标注 ----------
def test_page_human_zone_kya_risk(client, core):
    fp, _, _ = seed(core)
    p = core.approval.request(fp, "demo", "帮我取密码")
    html = client.get(f"/approve/{p.cid}").text
    # 人话区：请求方大字 + display_name（不用内部 target 名做主信息）
    assert '<b>w3-agent</b>' in html
    assert "演示系统" in html
    # KYA 身份卡片：首次出现 + 完整指纹折叠区
    assert "首次出现" in html
    assert "完整身份指纹" in html and fp in html
    # 风险标注（服务器计算）：新身份首见 → 首次请求 chip
    assert "此身份首次请求" in html
    # TTL 档位选择器（GRANT_ENABLED=1 缺省开）
    assert 'id="ttl-sel"' in html
    assert "<option" in html and "7 天" in html


def test_kya_profile_after_history(client, core):
    fp, authn, cid = seed(core)
    # 造两条历史批准记录 → KYA 画像从"首次出现"变"认识它"
    p1 = core.approval.request(fp, "demo", "x")
    c1 = authn.assertion(p1.challenge)
    c1["id"] = cid; c1["rawId"] = cid
    core.verify_assertion_and_open(p1.cid, c1)
    p2 = core.approval.request(fp, "demo", "x")
    html = client.get(f"/approve/{p2.cid}").text
    assert "认识它" in html and "1</b> 次历史批准" in html
    assert "首次出现" not in html


def test_high_freq_and_homograph_chips(client, core):
    fp, _, _ = seed(core)
    # 24h 内 ≥10 次批准请求 → 高频 chip
    for _ in range(10):
        core.audit.log("approval_request", agent_fp=fp[:16], target="demo")
    p = core.approval.request(fp, "demo", "x")
    html = client.get(f"/approve/{p.cid}").text
    assert "高频请求" in html
    # 混文同形字域名（拉丁+西里尔）检测函数
    from broker.browser_app import _mixed_script_host, _host_of
    assert _mixed_script_host(_host_of("https://gitea.examp1e\u0430.example.com"))
    assert not _mixed_script_host(_host_of("https://gitea.example.com"))


# ---------- TTL 选择端到端：verify 带 ttl_seconds → grant 落库 ----------
def test_ttl_choice_persists_grant(client, core):
    fp, authn, cid = seed(core)
    p = core.approval.request(fp, "demo", "x")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid; cred["rawId"] = cid
    r = client.post(f"/approve/{p.cid}/verify",
                    json={"credential": cred, "ttl_seconds": 900})
    assert r.status_code == 200
    j = r.json()
    assert j.get("grant", {}).get("ttl_seconds") == 900
    g = core.approval.grant_lookup(fp, "demo")
    assert g is not None and 890 <= g["expires_at"] - time.time() <= 900


def test_ttl_choice_clamped_server_side(client, core, monkeypatch):
    fp, authn, cid = seed(core)
    monkeypatch.setattr(cfg, "GRANT_MAX_TTL", 120)
    p = core.approval.request(fp, "demo", "x")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid; cred["rawId"] = cid
    r = client.post(f"/approve/{p.cid}/verify",
                    json={"credential": cred, "ttl_seconds": 10 ** 9})
    assert r.json().get("grant", {}).get("ttl_seconds") == 120


# ---------- 用途选择端到端（2026-12-25 所有者决策：能力档不再页面可选，缺省可读写） ----------
def test_page_renders_purpose_control_only(client, core):
    fp, _, _ = seed(core)
    p = core.approval.request(fp, "demo", "x", capability="write", purpose="每日复盘")
    html = client.get(f"/approve/{p.cid}").text
    assert 'id="purpose-inp"' in html       # 用途短语：用户可写、为权威
    assert 'id="cap-sel"' not in html      # 能力档：页面不再提供选择（缺省可读写）
    assert 'id="ttl-sel"' in html           # TTL 选择保留


def test_user_purpose_overwrites_declared(client, core):
    fp, authn, cid = seed(core)
    p = core.approval.request(fp, "demo", "x", purpose="agent 声明")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid; cred["rawId"] = cid
    r = client.post(f"/approve/{p.cid}/verify",
                    json={"credential": cred, "purpose": " 每日模拟盘复盘 "})
    assert r.status_code == 200
    g = core.approval.grant_lookup(fp, "demo")
    assert g is not None and g["capability"] == "write"  # 新缺省：可读写
    assert g["purpose"] == "每日模拟盘复盘"  # 空白折叠，用户值覆盖声明值


def test_capability_default_write_explicit_declaration_respected(client, core):
    fp, authn, cid = seed(core)
    # 未声明 → 缺省 write（2026-12-25 决策）
    p = core.approval.request(fp, "demo", "x")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid; cred["rawId"] = cid
    r = client.post(f"/approve/{p.cid}/verify", json={"credential": cred})
    assert r.json().get("grant", {}).get("capability") == "write"
    # API 显式声明 readonly 仍被尊重（fail-closed 契约保留，方法闸代码不删）
    p2 = core.approval.request(fp, "demo", "x", capability="readonly")
    cred2 = authn.assertion(p2.challenge)
    cred2["id"] = cid; cred2["rawId"] = cid
    r2 = client.post(f"/approve/{p2.cid}/verify", json={"credential": cred2})
    assert r2.json().get("grant", {}).get("capability") == "readonly"