"""GpgStore 真实密钥集成测试（2026-12-21，方案三）。

两条硬约束（记忆 2026-12-21 教训）：
1. GNUPGHOME 必须短路径（/tmp 前缀 tempfile）——pytest tmp_path 落在 TCC 长路径
   （/private/var/folders/...），macOS AF_UNIX bind 上限 ~103 字符 → gpg-agent
   socket 起不来，出现 "can't get input"/"IPC connect call failed" 等混乱错误。
2. gpg 密钥环写操作一律经 python subprocess（=生产路径 GpgStore._run 形态，干净）；
   harness shell 直接执行 gen-key 会污染整个 GNUPGHOME。

E10 语义提醒：agent 热缓存会掩盖错误口令——所有"错误口令必败"断言前，
probe/decrypt 路径内部都已先杀 agent（GpgStore.probe），确定性成立。
"""
import os
import shutil
import subprocess
import tempfile
import time

import pytest

from broker.gpg_pass import GpgError, GpgStore

pytestmark = pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg 不可用")

HEAD = ["--batch", "--yes", "--pinentry-mode", "loopback"]
SEED_EMAIL = "seed-empty@local.invalid"
PW1 = "first-store-pw-x"
PW2 = "second-store-pw-y"


@pytest.fixture()
def store():
    base = tempfile.mkdtemp(prefix="/tmp/gpgt-")  # 短路径！（TCC 长路径教训）
    gh = os.path.join(base, "gh")
    s = GpgStore(gh, base, os.path.join(base, "canary.gpg"), os.path.join(base, "backups"))
    yield s
    subprocess.run(["gpgconf", "--homedir", gh, "--kill", "gpg-agent"],
                   capture_output=True, timeout=10)
    time.sleep(0.2)
    shutil.rmtree(base, ignore_errors=True)


def _seed_key_fpr(s: GpgStore) -> str:
    """在 s 的密钥环生成空口令密钥（复现生产迁移前状态），返回指纹。

    fd 供空行（"\\n"×4）→ 真·空口令密钥（g22x 双重复实证：encrypt/headless decrypt 均通）。
    uid 与 _NEW_KEY_EMAIL 不同——避免同环双密钥同 uid 时 _fpr_of 歧义。
    """
    params = (f"Key-Type: RSA\nKey-Length: 2048\nKey-Usage: sign,encrypt\n"
              f"Name-Real: Seed Empty\nName-Email: {SEED_EMAIL}\nExpire-Date: 0\n%commit\n")
    fd, pwf = tempfile.mkstemp(dir=str(s._backups), prefix=".seedpw-")
    os.close(fd)
    with open(pwf, "w") as f:
        f.write("\n" * 4)
    os.chmod(pwf, 0o600)
    ofd = os.open(pwf, os.O_RDONLY)
    try:
        p = subprocess.run(["gpg", *HEAD, "--passphrase-fd", str(ofd), "--gen-key"],
                           input=params, env=s._env, capture_output=True, text=True,
                           timeout=120, pass_fds=(ofd,))
    finally:
        os.close(ofd)
        os.unlink(pwf)
    assert p.returncode == 0, (p.stderr or "")[-200:]
    fpr = s._fpr_of(SEED_EMAIL)
    assert fpr, "空口令种子密钥未生成"
    return fpr


def seed_store(s: GpgStore, entries: dict) -> str:
    """复现生产迁移前状态：空口令密钥 + .gpg-id + 已加密条目。返回种子指纹。"""
    fpr = _seed_key_fpr(s)
    for name, val in entries.items():
        path = s._store_dir / f"{name}.gpg"
        path.parent.mkdir(parents=True, exist_ok=True)
        p = subprocess.run(["gpg", *HEAD, "--encrypt", "-r", fpr, "--output", str(path)],
                           input=val, env=s._env, capture_output=True, text=True, timeout=30)
        assert p.returncode == 0, (p.stderr or "")[-200:]
    s._write_gpg_id(fpr)
    return fpr


ENTRIES = {"bw/master": "master-value-1", "bw/client_id": "cid-value",
           "deep/nested/x": "nested-value"}


# ---------- 基线 ----------
def test_probe_without_canary_raises(store):
    with pytest.raises(GpgError):
        store.probe("whatever-pw")
    assert store.store_ready() is False


def test_seed_roundtrip_headless(store):
    """空口令密钥态：headless 直解（old_pw=None 语义，迁移种子基础）。"""
    fpr = seed_store(store, ENTRIES)
    assert store.current_recipient() == fpr
    assert store.list_entries() == sorted(ENTRIES)
    for name, val in ENTRIES.items():
        assert store.decrypt_entry(name) == val  # pw=None → headless


# ---------- set（首设迁移） ----------
def test_set_passphrase_migrates(store):
    fpr0 = seed_store(store, ENTRIES)
    out = store.set_passphrase(PW1)
    assert out["entries"] == len(ENTRIES) and out["old_key_deleted"] is True

    # 收尾暖机（E6b）：set 返回后终态=agent 热缓存 → headless 取密立即恢复
    #（=「容器重启后管理页解锁一次」机制）
    assert store.store_ready() is True
    assert store.decrypt_entry("bw/master") == ENTRIES["bw/master"]

    # canary 探测正反（probe 内部先杀 agent → 确定性；E10）
    assert store.probe(PW1) is True
    assert store.probe("wrong pw!!") is False

    # 错误口令探测后 agent 缓存为空（冷态）：headless 直解必败（E6a）、fd 错口令干净失败
    assert store.store_ready() is False
    with pytest.raises(GpgError):
        store.decrypt_entry("bw/master")
    with pytest.raises(GpgError):
        store.decrypt_entry("bw/master", "totally-wrong")

    # 条目完整、新口令 fd 解正确；.gpg-id 已轮换；备份存在
    assert store.list_entries() == sorted(ENTRIES)
    for name, val in ENTRIES.items():
        assert store.decrypt_entry(name, PW1) == val
    assert store.current_recipient() != fpr0
    assert list(store._backups.glob("bw-home-*.tar"))


def test_set_passphrase_min_length(store):
    seed_store(store, ENTRIES)
    with pytest.raises(GpgError):
        store.set_passphrase("short")  # < PASSPHRASE_MIN_LEN=10
    # store 完好：仍为空口令 headless 态，canary 未生成
    assert store.decrypt_entry("bw/master") == ENTRIES["bw/master"]
    assert not store._canary.exists()


# ---------- update（轮换） ----------
def test_update_passphrase_rotates(store):
    seed_store(store, ENTRIES)
    store.set_passphrase(PW1)
    out = store.update_passphrase(PW1, PW2)
    assert out["entries"] == len(ENTRIES) and out["old_key_deleted"] is True
    # 新口令接管；旧口令作废（probe 先杀 agent → 冷诚实）
    assert store.probe(PW2) is True
    assert store.probe(PW1) is False
    for name, val in ENTRIES.items():
        assert store.decrypt_entry(name, PW2) == val


def test_update_same_password_rejected(store):
    seed_store(store, ENTRIES)
    store.set_passphrase(PW1)
    with pytest.raises(GpgError):
        store.update_passphrase(PW1, PW1)
    # store 完好：旧口令仍有效
    assert store.probe(PW1) is True


# ---------- 回滚 ----------
def test_rollback_on_rotation_failure(store, monkeypatch):
    """轮换核心失败 → 自动回滚：store 回到空口令 headless 态，canary 不出生，备份留存。"""
    seed_store(store, ENTRIES)

    def boom(pw):
        raise GpgError("injected failure")

    monkeypatch.setattr(store, "_gen_protected_key", boom)
    with pytest.raises(GpgError):
        store.set_passphrase(PW1)
    assert store.decrypt_entry("bw/master") == ENTRIES["bw/master"]  # headless 已恢复
    assert not store._canary.exists()
    assert list(store._backups.glob("bw-home-*.tar"))