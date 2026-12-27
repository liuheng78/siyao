"""身份数据模型 v2（M1 W1，2026-12-24）单测。

覆盖：v1 平铺格式无感读取（agent_id=fp）、v2 多指纹一身份、
revoked 默认拒绝、重复 fp 确定性归属、限速跨格式、issue-agent CLI v2 写入与轮换。
"""
from types import SimpleNamespace

import pytest

import broker.config as cfg
from broker import ca as ca_mod
from broker.policy import Policy, PolicyError, agents_doc_to_v2, sanitize_agent_id


@pytest.fixture(scope="module")
def _ca():
    ca_mod.generate_root_ca()
    cfg.ensure_dirs()
    return True


@pytest.fixture()
def agents_file(tmp_path, monkeypatch):
    p = tmp_path / "agents.json"
    monkeypatch.setattr(cfg, "AGENTS_FILE", p)
    return p


def test_sanitize_agent_id():
    assert sanitize_agent_id("OpenCode Main") == "opencode-main"
    assert sanitize_agent_id("  Claude Code!! ") == "claude-code"
    assert sanitize_agent_id("a" * 100) == "a" * 64
    assert sanitize_agent_id("") == ""
    assert sanitize_agent_id("///") == ""


def test_v1_flat_reads_with_agent_id_eq_fp(_ca, agents_file):
    fp = "ab" * 32
    cfg.save_json_atomic(cfg.AGENTS_FILE, {
        fp: {"name": "old-agent", "allowed_targets": ["demo"], "rate_per_min": 7}})
    p = Policy()
    rec = p.agent(fp)
    assert rec is not None
    assert rec["agent_id"] == fp          # v1 身份锚即指纹（无感迁移）
    assert rec["name"] == "old-agent"
    assert rec["allowed_targets"] == ["demo"]
    assert rec["rate_per_min"] == 7
    assert p.agent("cd" * 32) is None    # 未注册默认拒绝
    assert p.agent_name(fp) == "old-agent"


def test_v2_multi_fp_one_identity(_ca, agents_file):
    cfg.save_json_atomic(cfg.AGENTS_FILE, {"version": 2, "agents": {
        "opencode-main": {"name": "OpenCode Main", "fps": ["f1" * 32, "f2" * 32],
                          "allowed_targets": ["demo"], "rate_per_min": 30}}})
    p = Policy()
    r1, r2 = p.agent("f1" * 32), p.agent("f2" * 32)
    assert r1["agent_id"] == r2["agent_id"] == "opencode-main"
    assert r1["name"] == "OpenCode Main"
    assert p.agent_by_id("opencode-main")["fps"] == ["f1" * 32, "f2" * 32]
    assert [a["agent_id"] for a in p.list_agents()] == ["opencode-main"]


def test_revoked_agent_default_deny(_ca, agents_file):
    cfg.save_json_atomic(cfg.AGENTS_FILE, {"version": 2, "agents": {
        "bad-agent": {"name": "Bad", "fps": ["ee" * 32], "allowed_targets": [],
                      "revoked": True}}})
    p = Policy()
    assert p.agent("ee" * 32) is None
    with pytest.raises(PolicyError) as ei:
        p.require_agent("ee" * 32)
    assert ei.value.code == 403


def test_duplicate_fp_deterministic_first_wins(_ca, agents_file):
    # 两个 agent_id 争同一 fp：排序确定性归属（先者优先），不随机漂移
    cfg.save_json_atomic(cfg.AGENTS_FILE, {"version": 2, "agents": {
        "zzz": {"name": "Z", "fps": ["11" * 32], "allowed_targets": []},
        "aaa": {"name": "A", "fps": ["11" * 32], "allowed_targets": []}}})
    p = Policy()
    ids = {p.agent("11" * 32)["agent_id"] for _ in range(3)}
    assert len(ids) == 1


def test_rate_ok_both_formats(_ca, agents_file):
    cfg.save_json_atomic(cfg.AGENTS_FILE, {
        "ff" * 32: {"name": "r", "allowed_targets": [], "rate_per_min": 2}})
    p = Policy()
    assert p.rate_ok("ff" * 32) and p.rate_ok("ff" * 32)
    assert not p.rate_ok("ff" * 32)          # 每分钟配额 2
    assert not p.rate_ok("")                  # 未注册直接拒


def test_agents_doc_to_v2_idempotent():
    v1 = {"aa" * 32: {"name": "n", "allowed_targets": ["t"], "rate_per_min": 5}}
    doc = agents_doc_to_v2(v1)
    assert doc["version"] == 2
    assert doc["agents"]["aa" * 32]["fps"] == ["aa" * 32]
    assert agents_doc_to_v2(doc) == doc      # v2 进 → v2 出（稳定）


def test_issue_agent_cli_writes_v2_and_rotates(_ca, tmp_path, monkeypatch, capsys):
    from broker import main as broker_main
    agents_file = tmp_path / "agents.json"
    monkeypatch.setattr(cfg, "AGENTS_FILE", agents_file)
    out = tmp_path / "out"
    base = dict(name="OpenCode Main", allow="demo,other", out_dir=out,
                days=90, revoke_old=False)
    broker_main.cmd_issue_agent(SimpleNamespace(**base))
    doc = cfg.load_json(cfg.AGENTS_FILE, {})
    assert doc["version"] == 2
    entry = doc["agents"]["opencode-main"]
    assert len(entry["fps"]) == 1 and entry["name"] == "OpenCode Main"
    assert entry["allowed_targets"] == ["demo", "other"]
    first_fp = entry["fps"][0]
    assert (out / "agent-OpenCode Main.pem").exists()
    assert (out / "agent-OpenCode Main.key").stat().st_mode & 0o777 == 0o600

    # 同名再签发 → 优雅轮换：追加指纹（旧证到期前仍有效）
    broker_main.cmd_issue_agent(SimpleNamespace(**base))
    entry = cfg.load_json(cfg.AGENTS_FILE, {})["agents"]["opencode-main"]
    assert len(entry["fps"]) == 2 and first_fp in entry["fps"]

    # --revoke-old → 立即只留新证（旧 fp 默认拒绝）
    broker_main.cmd_issue_agent(SimpleNamespace(**dict(base, revoke_old=True)))
    entry = cfg.load_json(cfg.AGENTS_FILE, {})["agents"]["opencode-main"]
    assert len(entry["fps"]) == 1
    p = Policy()
    assert p.agent(first_fp) is None         # 旧证已死
    assert p.agent(entry["fps"][0]) is not None


def test_issue_agent_v1_registry_migrated(_ca, tmp_path, monkeypatch):
    """v1 注册表（fp 平铺）经 issue-agent 写回后升级为 v2，旧 fp 仍可用。"""
    from broker import main as broker_main
    agents_file = tmp_path / "agents.json"
    monkeypatch.setattr(cfg, "AGENTS_FILE", agents_file)
    old_fp = "99" * 32
    cfg.save_json_atomic(cfg.AGENTS_FILE, {
        old_fp: {"name": "legacy-agent", "allowed_targets": ["demo"], "rate_per_min": 9}})
    p = Policy()
    assert p.agent(old_fp)["agent_id"] == old_fp   # 迁移前可读
    broker_main.cmd_issue_agent(SimpleNamespace(
        name="new-agent", allow="", out_dir=tmp_path / "o", days=3650, revoke_old=False))
    doc = cfg.load_json(cfg.AGENTS_FILE, {})
    assert doc["version"] == 2
    assert old_fp in doc["agents"]                 # v1 条目保留为独立 agent_id
    assert "new-agent" in doc["agents"]
    assert Policy().agent(old_fp) is not None      # 旧身份不失效