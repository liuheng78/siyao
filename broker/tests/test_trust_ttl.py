"""方案2（每目标 trust_ttl + 滚动窗口）单测。

覆盖：per-target TTL 生效、缺省回退全局 CRED_WINDOW、touch 滚动续期、
过期窗口不复活、WindowMissing 错误消息带每目标 TTL。
"""
import time

import pytest

import broker.config as cfg
from broker import ca as ca_mod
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


def _open_window(core, fp, target="demo", trust_ttl=None, cred_id=b"cred-ttl"):
    """登记 agent + 假 passkey + target，走完整验签开窗流程，返回窗口 key。"""
    register_agent(core, "ttl-agent", [target], [])
    authn = FakeAuthenticator()
    cid = _b64u(cred_id)
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-20T00:00:00+00:00",
    }
    tgt = {"upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}, "bw_item": "demo-item"}
    if trust_ttl is not None:
        tgt["trust_ttl"] = trust_ttl
    cfg.save_json_atomic(cfg.TARGETS_FILE, {target: tgt})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {"demo-item": {"username": "u", "password": "p"}})
    p = core.approval.request(fp, target, "ttl test")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid
    cred["rawId"] = cid
    core.verify_assertion_and_open(p.cid, cred)
    # 方案1（异步取密默认开）：验签即返回，窗口由后台线程安装 → 等待就绪
    assert core.approval.wait_for_window(fp.lower(), target, timeout=5)
    return (fp.lower(), target), authn


def test_per_target_trust_ttl(core):
    fps = []
    _, _, fp = register_agent(core, "ttl-a", ["demo"], fps)
    _open_window(core, fp, trust_ttl=77)
    key = (fp.lower(), "demo")
    user, pw, expiry = core.approval._window[key]
    assert (user, pw) == ("u", "p")
    assert abs((expiry - time.time()) - 77) < 5  # 每目标 TTL 生效


def test_default_falls_back_to_global_cred_window(core):
    fps = []
    _, _, fp = register_agent(core, "ttl-b", ["demo"], fps)
    _open_window(core, fp, trust_ttl=None)
    key = (fp.lower(), "demo")
    _, _, expiry = core.approval._window[key]
    assert abs((expiry - time.time()) - cfg.CRED_WINDOW) < 5  # 未配置 → 全局默认


def test_touch_rolls_expiry_and_expired_not_resurrected(core):
    fps = []
    _, _, fp = register_agent(core, "ttl-c", ["demo"], fps)
    _open_window(core, fp, trust_ttl=77)
    key = (fp.lower(), "demo")
    before = core.approval._window[key][2]
    time.sleep(0.01)
    assert core.approval.touch_window(fp.lower(), "demo") is True
    after = core.approval._window[key][2]
    assert after > before  # 滚动续期：过期时间被推后
    # 人工置为已过期 → touch 不复活，window() 返回 None
    user, pw, _ = core.approval._window[key]
    core.approval._window[key] = (user, pw, time.time() - 1)
    assert core.approval.touch_window(fp.lower(), "demo") is False
    assert core.approval.window(fp.lower(), "demo") is None
    # 无窗口时 touch → False
    assert core.approval.touch_window(fp.lower(), "ghost-target") is False


def test_window_missing_message_shows_target_ttl(core):
    import asyncio
    from broker.handlers import WindowMissing
    fps = []
    _, _, fp = register_agent(core, "ttl-d", ["demo"], fps)
    # 显式写一份无 trust_ttl 的配置（前面用例可能留下 77），断言回退全局默认
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}, "bw_item": "demo-item"}})
    with pytest.raises(WindowMissing) as ei:
        asyncio.run(core.proxy_call(fp, "demo", "GET", "/x", "", [], b""))
    assert str(cfg.CRED_WINDOW) in str(ei.value)
