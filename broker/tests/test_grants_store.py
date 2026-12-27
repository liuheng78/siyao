"""GrantStore 单测（M1 W2，2026-12-24）。

覆盖：TTL 服务端钳制、能力覆盖矩阵方向性、supersede 顶替、
用途规范化、撤销通道（单条/单目标/kill switch）、使用计数。
"""
import time

import pytest

import broker.config as cfg
from broker.grants import (CAPABILITIES, GrantStore, covers,
                           normalize_capability, normalize_purpose)


@pytest.fixture()
def store(tmp_path):
    return GrantStore(db_path=tmp_path / "grants.db")


# ---------- 规范化与矩阵 ----------
def test_normalize_capability_fail_closed():
    assert normalize_capability("READONLY") == "readonly"
    assert normalize_capability("  export ") == "export"
    with pytest.raises(ValueError):
        normalize_capability("superuser")
    with pytest.raises(ValueError):
        normalize_capability("")


def test_normalize_purpose_nfkc_casefold_whitespace():
    assert normalize_purpose("  Ａ股　模拟盘  复盘 ") == normalize_purpose("a股 模拟盘 复盘")
    assert normalize_purpose("Daily Review") == normalize_purpose("daily review")
    assert len(normalize_purpose("x" * 500)) == 200


def test_covers_matrix_direction():
    # readonly 请求：任何授权档都满足（存在性语义）
    for cap in CAPABILITIES:
        assert covers(cap, "readonly")
    # write 请求：write/admin 授权满足；readonly/export 不满足
    assert covers("write", "write") and covers("admin", "write")
    assert not covers("readonly", "write") and not covers("export", "write")
    # admin 请求：仅 admin
    assert covers("admin", "admin")
    assert not covers("write", "admin") and not covers("export", "admin")
    # export 请求：仅 export（admin 也不行——导出须显式批准）
    assert covers("export", "export")
    assert not covers("admin", "export")


# ---------- CRUD 语义 ----------
def test_upsert_active_touch(store):
    g = store.upsert("agent-a", "target-x", "readonly", "每日复盘", 3600)
    assert g["capability"] == "readonly" and g["purpose"] == "每日复盘"
    assert g["use_count"] == 0 and g["revoked"] == 0
    hit = store.active("agent-a", "target-x", "readonly")
    assert hit is not None and hit["id"] == g["id"]
    store.touch(g["id"])
    store.touch(g["id"])
    rows = store.list_grants(agent_id="agent-a")
    assert rows[0]["use_count"] == 2 and rows[0]["last_used_at"] > 0


def test_ttl_clamped_to_server_max(monkeypatch, store):
    monkeypatch.setattr(cfg, "GRANT_MAX_TTL", 100)
    g = store.upsert("a", "t", "readonly", "", 999999)
    assert g["expires_at"] - g["created_at"] == pytest.approx(100, abs=1)


def test_ttl_zero_falls_back_to_default(monkeypatch, store):
    monkeypatch.setattr(cfg, "GRANT_DEFAULT_TTL", 42)
    g = store.upsert("a", "t", "readonly", "", 0)
    assert g["ttl_seconds"] == 42
    g2 = store.upsert("a", "t2", "readonly", "", -5)
    assert g2["ttl_seconds"] == 42


def test_supersede_revokes_previous(store):
    g1 = store.upsert("a", "t", "readonly", "旧用途", 3600)
    g2 = store.upsert("a", "t", "write", "新用途", 7200)
    # 同 (agent_id,target) 只有一份活跃授权
    assert store.active("a", "t", "readonly")["id"] == g2["id"]
    all_rows = store.list_grants(agent_id="a", include_revoked=True)
    old = next(r for r in all_rows if r["id"] == g1["id"])
    assert old["revoked"] == 1 and old["revoke_reason"] == "superseded"


def test_revoke_channels(store):
    ga = store.upsert("a", "t1", "readonly", "", 3600)
    store.upsert("a", "t2", "readonly", "", 3600)
    store.upsert("b", "t1", "readonly", "", 3600)
    assert store.revoke(ga["id"]) is True
    assert store.revoke(ga["id"]) is False  # 幂等：已撤销
    assert store.active("a", "t1", "readonly") is None
    assert store.revoke_target("a", "t2") == 1
    assert store.active("a", "t2", "readonly") is None
    # kill switch：全库吊销（跨 agent）
    assert store.revoke_all() >= 1
    assert store.active("b", "t1", "readonly") is None


def test_expired_grant_not_active(store):
    # ttl 钳到最小正整数后人工过期：active 落空（绝对过期不复活）
    g = store.upsert("a", "t", "readonly", "", 1)
    time.sleep(1.05)
    assert store.active("a", "t", "readonly") is None


def test_capability_gating_at_lookup(store):
    store.upsert("a", "t", "readonly", "", 3600)
    assert store.active("a", "t", "readonly") is not None   # readonly 请求：命中
    assert store.active("a", "t", "write") is None           # write 请求：readonly grant 不覆盖
    assert store.active("a", "t", "export") is None
    assert store.active("ghost", "t", "readonly") is None     # 他人 agent_id 不命中
    assert store.active("", "t", "readonly") is None


def test_purge_expired_keeps_recent(store):
    for i in range(5):
        store.upsert(f"a{i}", "t", "readonly", "", 3600)
    assert store.purge_expired(keep=3) == 2
    assert len(store.list_grants()) == 3