"""方案1（异步取密）+ 适配器单例 + 启动预热 单测（2026-12-20）。

背景：get_adapter() 此前每次新建实例 → 会话缓存永不跨批准生效，且取密同步阻塞
批准页 HTTP 响应（冷路径 ~20s）。三件套修复：单例、异步取密、启动预热。
"""
import time

import pytest

import broker.config as cfg
from broker import ca as ca_mod
from broker.approval import ApprovalError
from broker.bw_adapter import BwError, MockAdapter, get_adapter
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


class SlowAdapter(MockAdapter):
    """可注入延迟/失败的假适配器（记录调用）。"""

    def __init__(self, delay=0.0, fail=False):
        self.delay = delay
        self.fail = fail
        self.calls = []

    def get_credential(self, item_ref):
        self.calls.append(item_ref)
        if self.delay:
            time.sleep(self.delay)
        if self.fail:
            raise BwError("injected fetch failure")
        return ("u", "p")


def _setup(core, target="demo"):
    cfg.save_json_atomic(cfg.TARGETS_FILE, {target: {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}, "bw_item": "demo-item"}})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {"demo-item": {"username": "u", "password": "p"}})


def _verify_once(core, fp, target="demo"):
    """登记假 passkey → 请求批准 → 验签（返回即验签完成，取密可能仍在后台）。"""
    authn = FakeAuthenticator()
    cid = _b64u(b"async-cred-id")  # webauthn_svc 对 credential id 做 b64 解码 → 必须合法 b64u
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test", "created": "2026-12-20T00:00:00+00:00",
    }
    p = core.approval.request(fp, target, "async test")
    cred = authn.assertion(p.challenge)
    cred["id"] = cid
    cred["rawId"] = cid
    core.verify_assertion_and_open(p.cid, cred)


def test_async_approval_returns_fast_and_window_opens(core, monkeypatch):
    monkeypatch.setattr(cfg, "FETCH_ASYNC", True)
    fps = []
    _, _, fp = register_agent(core, "as-a", ["demo"], fps)
    _setup(core)
    slow = SlowAdapter(delay=0.5)
    monkeypatch.setattr("broker.bw_adapter.get_adapter", lambda: slow)
    t0 = time.time()
    _verify_once(core, fp)
    assert time.time() - t0 < 0.3  # 验签响应不等 0.5s 的取密
    assert core.approval.wait_for_window(fp.lower(), "demo", timeout=5)
    assert core.approval.window(fp.lower(), "demo") == ("u", "p")
    assert slow.calls == ["demo-item"]  # 单次取密（list 路径或注入桩，恰一次）


def test_sync_mode_preserves_old_error_semantics(core, monkeypatch):
    monkeypatch.setattr(cfg, "FETCH_ASYNC", False)
    fps = []
    _, _, fp = register_agent(core, "as-b", ["demo"], fps)
    _setup(core)
    monkeypatch.setattr("broker.bw_adapter.get_adapter", lambda: SlowAdapter(fail=True))
    with pytest.raises(ApprovalError):
        _verify_once(core, fp)


def test_async_fetch_failure_leaves_no_window(core, monkeypatch):
    monkeypatch.setattr(cfg, "FETCH_ASYNC", True)
    fps = []
    _, _, fp = register_agent(core, "as-c", ["demo"], fps)
    _setup(core)
    monkeypatch.setattr("broker.bw_adapter.get_adapter", lambda: SlowAdapter(fail=True))
    _verify_once(core, fp)  # 验签成功即返回；后台取密失败
    assert core.approval.wait_for_window(fp.lower(), "demo", timeout=5) is False
    assert core.approval.is_fetching(fp.lower(), "demo") is False
    assert core.approval.window(fp.lower(), "demo") is None


def test_get_adapter_is_singleton():
    assert get_adapter() is get_adapter()  # conftest: BW_ADAPTER=mock


def test_prewarm_body_fetches_registered_item(core, monkeypatch):
    fps = []
    register_agent(core, "as-d", ["demo"], fps)
    _setup(core)
    spy = SlowAdapter()
    monkeypatch.setattr("broker.bw_adapter.get_adapter", lambda: spy)
    core.approval._prewarm_body()  # 同步直调（线程派发由 prewarm() 负责）
    assert spy.calls == ["demo-item"]


def test_prewarm_gate_off(monkeypatch):
    monkeypatch.setattr(cfg, "PREWARM", False)
    # 门控关闭时 prewarm() 不应派线程——用一个会抛错的 policy 验证无副作用即可
    from broker.approval import ApprovalManager

    class BoomPolicy:
        def targets(self):
            raise AssertionError("PREWARM=0 时不应触碰 targets")

    mgr = ApprovalManager.__new__(ApprovalManager)
    mgr.policy = BoomPolicy()
    mgr.prewarm()  # 不抛异常、不启动线程即通过
    time.sleep(0.05)