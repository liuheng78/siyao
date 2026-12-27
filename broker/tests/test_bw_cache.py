"""BwCliAdapter 提速改造单测：会话缓存 / sync 节流 / 模板单次取密+回退 / 会话失效自愈。

用假 _run 记录 bw 调用序列，断言缓存命中时跳过 status/sync、TTL 过期后重走全路径、
云端作废会话时自愈重试成功。不触真实 bw CLI、不触网络。
"""
import json
import time
from pathlib import Path

import pytest

import broker.bw_adapter as ba
from broker import config


class FakeBW:
    """记录调用序列；按参数返回假结果；可注入一次性失败模拟会话作废/搜索故障。"""

    def __init__(self):
        self.calls = []
        self.fail_list_once = False
        self.fail_username_once = False

    def __call__(self, args, stdin=None, timeout=60):
        if args[0] == "get":
            key = " ".join(args[:2])
        elif args[0] == "list":
            key = "list items"
        else:
            key = args[0]
        self.calls.append(key)
        if args[0] == "status":
            return json.dumps({"status": "unlocked"})
        if args[0] == "sync":
            return ""
        if args[0] == "unlock":
            return "sess-key"
        if key == "list items":
            if self.fail_list_once:
                self.fail_list_once = False
                raise ba.BwError("session expired")
            ref = args[args.index("--search") + 1]
            return json.dumps([{"id": "uuid-x", "name": ref,
                                "login": {"username": "u1", "password": "p1"}}])
        if args[:2] == ["get", "username"]:
            if self.fail_username_once:
                self.fail_username_once = False
                raise ba.BwError("session expired")
            return "u1"
        if args[:2] == ["get", "password"]:
            return "p1"
        raise AssertionError(f"unexpected bw call: {args}")


@pytest.fixture()
def adapter(monkeypatch, tmp_path):
    monkeypatch.setattr(ba.shutil, "which", lambda name: "/usr/local/bin/bw")
    monkeypatch.setattr(config, "BW_HOME", Path(tmp_path))
    a = ba.BwCliAdapter()
    fake = FakeBW()
    a._run = fake  # 实例属性遮蔽方法
    a._fake = fake
    return a


def test_warm_path_skips_status_and_sync(adapter):
    fake = adapter._fake
    assert adapter.get_credential("item-x") == ("u1", "p1")
    assert fake.calls == ["status", "sync", "list items"]  # 冷路径：全量
    fake.calls.clear()
    assert adapter.get_credential("item-x") == ("u1", "p1")
    assert fake.calls == ["list items"]  # 缓存命中：只剩单次取密


def test_ttl_expiry_reruns_full_path_but_sync_throttled(adapter):
    fake = adapter._fake
    adapter.get_credential("item-x")
    assert fake.calls == ["status", "sync", "list items"]
    fake.calls.clear()
    adapter._unlocked_at = time.time() - 10**6  # 模拟缓存过期
    adapter.get_credential("item-x")
    # status 重跑（会话状态需重新确认），但 sync 仍在节流窗口内 → 不再调用
    assert fake.calls == ["status", "list items"]


def test_list_failure_falls_back_to_two_gets(adapter):
    fake = adapter._fake
    fake.fail_list_once = True
    assert adapter.get_credential("item-x") == ("u1", "p1")
    assert fake.calls == ["status", "sync", "list items", "get username", "get password"]
    fake.calls.clear()
    # 回退只救一次性失败；后续仍走 list 单次路径
    assert adapter.get_credential("item-x") == ("u1", "p1")
    assert fake.calls == ["list items"]


def test_self_heal_on_invalidated_session(adapter):
    fake = adapter._fake
    adapter.get_credential("item-x")  # 冷启动建缓存
    fake.calls.clear()
    fake.fail_list_once = True
    fake.fail_username_once = True  # list+回退双失败 → 异常上抛 → get_credential 自愈
    assert adapter.get_credential("item-x") == ("u1", "p1")
    # 自愈重走了全路径（status 再次出现），最终成功
    assert fake.calls.count("status") == 1
    assert fake.calls[-1] == "list items"
