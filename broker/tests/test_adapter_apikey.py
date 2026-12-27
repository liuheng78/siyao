"""BwCliAdapter personal API key 登录单测。

覆盖：凭证齐备→--apikey 登录；缺/缺半凭证→登录阶段快速报错（主密码登录回落已于
2026-12-21 按所有者决定移除——生产实测 apikey 登录后 status 仍 locked、读条目必须
主密码 unlock，--passwordenv 登录分支对 2FA 账号是死路）；
has_apikey 布尔语义；logout 重置缓存状态；status 解析。
全程 monkeypatch subprocess（pass）与 _run（bw），不触真实 CLI、不触网络。
"""
import json

import pytest

import broker.bw_adapter as ba
from broker import config


class FakePass:
    """假 pass 存储：{entry: value}；show 不存在条目 → returncode 1。记录调用。"""

    def __init__(self, store=None):
        self.store = dict(store or {})
        self.calls = []

    def run(self, cmd, capture_output=True, text=True, env=None, input=None, timeout=None):
        assert cmd[0] == "pass"
        entry = cmd[2]
        self.calls.append(entry)
        if entry in self.store:
            return type("P", (), {"returncode": 0,
                                  "stdout": self.store[entry] + "\n", "stderr": ""})()
        return type("P", (), {"returncode": 1, "stdout": "",
                              "stderr": "not found in password store"})()


class FakeBW:
    """记录 (命令key, env_extra)；status 按预置序列返回，用尽后重复末值。"""

    def __init__(self, status_seq=("unlocked",)):
        self.calls = []          # [(key, env_extra)]
        self._status_seq = list(status_seq)

    def __call__(self, args, stdin=None, timeout=60, env_extra=None):
        key = " ".join(args[:2]) if args[0] in ("get", "login") else args[0]
        self.calls.append((key, dict(env_extra or {})))
        if args[0] == "status":
            s = self._status_seq.pop(0) if len(self._status_seq) > 1 else self._status_seq[0]
            return json.dumps({"status": s})
        if args[0] in ("login", "logout", "sync"):
            return ""
        if args[0] == "unlock":
            return "sess-key"
        if args[0] == "list":
            ref = args[args.index("--search") + 1]
            return json.dumps([{"id": "uuid-x", "name": ref,
                                "login": {"username": "u1", "password": "p1"}}])
        raise AssertionError(f"unexpected bw call: {args}")


def make_adapter(monkeypatch, tmp_path, pass_store=None, status_seq=("unlocked",)):
    monkeypatch.setattr(ba.shutil, "which", lambda name: "/usr/local/bin/bw")
    monkeypatch.setattr(config, "BW_HOME", tmp_path)
    fake_pass = FakePass(pass_store)
    monkeypatch.setattr(ba, "subprocess", fake_pass)
    a = ba.BwCliAdapter()
    fake_bw = FakeBW(status_seq)
    a._run = fake_bw
    return a, fake_pass, fake_bw


def _keys(fake_bw):
    return [k for k, _ in fake_bw.calls]


def test_apikey_login_preferred_and_env_injected(monkeypatch, tmp_path):
    a, fp, fb = make_adapter(monkeypatch, tmp_path,
                             pass_store={config.BW_PASS_CLIENT_ID: "user.cid",
                                         config.BW_PASS_CLIENT_SECRET: "csec",
                                         config.BW_PASS_ENTRY: "mpw"},
                             status_seq=("unauthenticated", "unlocked"))
    assert a.has_apikey() is True
    assert a.get_credential("item-x") == ("u1", "p1")
    login_calls = [(k, e) for k, e in fb.calls if k == "login --apikey" or k == "login"]
    assert any(k == "login --apikey" for k, _ in fb.calls)
    env = dict(fb.calls[[k for k, _ in fb.calls].index("login --apikey")][1])
    assert env == {"BW_CLIENTID": "user.cid", "BW_CLIENTSECRET": "csec"}
    # apikey 登录后 status→unlocked，不再走 unlock
    assert "unlock" not in _keys(fb)


def test_no_apikey_raises_fast(monkeypatch, tmp_path):
    """主密码登录回落已移除（2026-12-21）：无 API key 凭证 → 登录阶段直接报错，不再调 bw login。"""
    a, fp, fb = make_adapter(monkeypatch, tmp_path,
                             pass_store={config.BW_PASS_ENTRY: "mpw"},
                             status_seq=("unauthenticated",))
    assert a.has_apikey() is False
    with pytest.raises(ba.BwError):
        a.get_credential("item-x")
    assert not any(k.startswith("login") for k in _keys(fb))


def test_partial_apikey_creds_not_used(monkeypatch, tmp_path):
    """只配了 client_id（缺 secret）→ has_apikey False，登录阶段报错（无主密码回落）。"""
    a, fp, fb = make_adapter(monkeypatch, tmp_path,
                             pass_store={config.BW_PASS_CLIENT_ID: "user.cid",
                                         config.BW_PASS_ENTRY: "mpw"},
                             status_seq=("unauthenticated",))
    assert a.has_apikey() is False
    with pytest.raises(ba.BwError):
        a.get_credential("item-x")


def test_no_creds_raises(monkeypatch, tmp_path):
    a, fp, fb = make_adapter(monkeypatch, tmp_path, pass_store={},
                             status_seq=("unauthenticated",))
    assert a.has_apikey() is False
    with pytest.raises(ba.BwError):
        a.get_credential("item-x")


def test_status_method_parses_json(monkeypatch, tmp_path):
    a, fp, fb = make_adapter(monkeypatch, tmp_path, status_seq=("unlocked",))
    st = a.status()
    assert st["status"] == "unlocked"


def test_logout_resets_cache_state(monkeypatch, tmp_path):
    a, fp, fb = make_adapter(monkeypatch, tmp_path, status_seq=("unlocked",))
    a.get_credential("item-x")           # 建缓存 + BW_SESSION? unlocked 路径不设 session
    assert a._unlocked_at > 0
    a.logout()
    assert a._unlocked_at == 0.0
    assert a._last_sync == 0.0
    assert "BW_SESSION" not in a._base_env
    assert ("logout", {}) in fb.calls
    fb.calls.clear()
    a.get_credential("item-x")           # 登出后自动重走 status（登录路径）
    assert "status" in _keys(fb)


def test_mock_adapter_admin_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "MOCK_VAULT", tmp_path / "mock-vault.json")
    config.save_json_atomic(config.MOCK_VAULT, {"item-x": {"username": "u", "password": "p"}})
    m = ba.MockAdapter()
    assert m.status()["status"] == "unlocked"
    assert m.has_apikey() is False
    m.logout()          # no-op，不抛
    m.ensure_ready()    # no-op，不抛
