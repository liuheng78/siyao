"""GPG 私钥口令管理（方案三，2026-12-21 定案）。

语义全部经 E 系列预验证背书（gpg 2.4.x/2.5.x 跨环境各 13/13 全绿）：
- 口令只经 --passphrase-fd 临时文件供给（0600、用即毁），绝不进日志/审计/响应；
- probe 验证前必杀 gpg-agent（E10：热缓存会掩盖错误口令，否则登录验证形同虚设）；
- 冷 agent headless 解密 = 干净失败非挂起（E5/E6a）；正确口令 fd 解密一次即预热
  agent，其后 headless 全通（E6b）——这就是「重启后管理页解锁一次」的机制；
- set/update 共用同一轮换核心（E9-PROD 确定性序列）：gen-key(新口令) → fd 解旧条目
  → 重加密到新公钥 → 直写 .gpg-id → 删旧私钥 → 重建 canary → 冷验证（新口令可解、
  旧口令/错误口令必败）→ 任一失败自动回滚（bw-home tar + canary prev）；
- canary = 随机 32 字节以新公钥加密：登录/解锁探测的稳定锚点，独立于 store 条目。
"""
from __future__ import annotations

import contextlib
import os
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from pathlib import Path

from . import config

_GPG_HEAD = ["--batch", "--yes", "--pinentry-mode", "loopback"]
_NEW_KEY_REAL = "Vault Broker Passphrase"
_NEW_KEY_EMAIL = "broker-passphrase@local.invalid"
_KEEP = 5  # 备份保留份数


class GpgError(Exception):
    pass


class GpgStore:
    """GPG 口令操作面：probe/unlock、set/update（密钥轮换）、canary、备份回滚。

    路径全部显式注入（可测试）；env 白名单与 PassClient 一致（PATH/HOME/GNUPGHOME）。
    """

    def __init__(self, gnupg_home, home, canary, backup_dir):
        self._gh = Path(gnupg_home)
        self._home = Path(home)
        self._canary = Path(canary)
        self._backups = Path(backup_dir)
        self._lock = threading.Lock()
        self._env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(self._home),
            "GNUPGHOME": str(self._gh),
        }
        self._mkdirs()

    # ---------- 基础 ----------
    def _mkdirs(self) -> None:
        for d in (self._gh, self._backups):
            d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._gh, 0o700)
            os.chmod(self._backups, 0o700)
        except OSError:
            pass

    @property
    def _store_dir(self) -> Path:
        return self._home / ".password-store"

    def _run(self, args, stdin=None, timeout: int = 30, pass_fds=(), text: bool = True):
        try:
            return subprocess.run(["gpg", *_GPG_HEAD, *args], capture_output=True,
                                  env=self._env, input=stdin, timeout=timeout,
                                  text=text, pass_fds=tuple(pass_fds))
        except subprocess.TimeoutExpired:
            raise GpgError("gpg 操作超时")
        except OSError as e:
            raise GpgError(f"gpg 不可用: {e}")

    @contextlib.contextmanager
    def _pw_fd(self, lines):
        """口令临时文件（mkstemp 0600）→ 只读 fd；用即毁。E4：每行带尾换行最稳。"""
        self._mkdirs()
        path = None
        try:
            fd, path = tempfile.mkstemp(dir=str(self._backups), prefix=".pw-", suffix=".tmp")
            os.close(fd)
            with open(path, "w") as f:
                for ln in lines:
                    f.write(ln + "\n")
            os.chmod(path, 0o600)
            ofd = os.open(path, os.O_RDONLY)
            try:
                yield ofd
            finally:
                os.close(ofd)
        finally:
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass

    def kill_agent(self) -> None:
        """E10：任何口令验证/轮换前必须冷启动 agent，否则热缓存掩盖错误口令。"""
        try:
            subprocess.run(["gpgconf", "--homedir", str(self._gh), "--kill", "gpg-agent"],
                           capture_output=True, env=self._env, timeout=10)
        except Exception:
            pass
        time.sleep(0.3)

    def ensure_conf(self) -> None:
        """gpg-agent.conf 放 GNUPGHOME（E7 验证此位置生效）：TTL 覆盖容器生命周期。"""
        self._mkdirs()
        want = (f"default-cache-ttl {config.GPG_AGENT_TTL}\n"
                f"max-cache-ttl {config.GPG_AGENT_TTL}\n"
                "allow-loopback-pinentry\n")
        conf = self._gh / "gpg-agent.conf"
        try:
            cur = conf.read_text() if conf.exists() else None
        except OSError:
            cur = None
        if cur != want:
            tmp = conf.with_name(".gpg-agent.conf.tmp")
            tmp.write_text(want)
            os.replace(tmp, conf)
            try:
                os.chmod(conf, 0o600)
            except OSError:
                pass
            self.kill_agent()  # E7：杀 agent 重启才加载新 conf
            self._ensure_agent_restarted()  # E7 补全（2026-12-26）：macOS 宿主 gpg 不会
            # 按需自动重启 agent，kill 后必须等旧实例退出再拉新并验证接管，否则 legacy
            # 登录（pass show headless 解密）恒败 503。Linux 容器内亦无害（幂等加固）。

    def _respawn_agent(self) -> None:
        try:
            subprocess.Popen(["gpg-agent", "--homedir", str(self._gh), "--daemon"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=self._env)
        except OSError:
            pass  # 拉不起不致命：_ensure_agent_restarted 会重试兜底

    def _ensure_agent_restarted(self, attempts: int = 3) -> bool:
        """conf 变更杀掉 agent 后必须确保新 agent 真正接管。

        macOS 宿主教训（2026-12-26）：gpg 不像 Linux 那样按需自动重启 agent——
        kill_agent 后旧 agent 清理未完成时立刻拉新的，新 agent 见旧实例还在
        （socket 仍有效）即「instance running」退出 → 旧 agent 随后清理完毕 →
        永久 NO-AGENT → legacy 登录（pass show headless 解密）恒败 503。
        Linux 容器内 gpg 会自动按需重启，此方法纯属加固、无副作用。
        """
        for _ in range(attempts):
            self._wait_agent_gone()
            self._respawn_agent()
            if self._wait_agent_up():
                return True
        return False

    def _agent_sock(self) -> Path:
        return self._gh / "S.gpg-agent"

    def _wait_agent_gone(self, timeout: float = 3.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not self._agent_sock().exists():
                return
            time.sleep(0.05)

    def _wait_agent_up(self, timeout: float = 2.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._agent_sock().exists():
                time.sleep(0.1)  # socket 文件出现≈bind 完成，稍候更稳
                return True
            time.sleep(0.05)
        return False

    # ---------- 探测 ----------
    def probe(self, pw: str) -> bool:
        """登录/解锁探测（诚实模式）：先杀 agent，再 fd 供口令解 canary。口令不出本进程。

        canary 是 secrets.token_bytes(32) 二进制——必须 text=False 捕获 bytes，
        否则 subprocess 的 UTF-8 解码会在 returncode 判定前抛 UnicodeDecodeError。
        """
        if not self._canary.exists():
            raise GpgError("canary 不存在——口令尚未设置")
        self.kill_agent()
        with self._pw_fd([pw]) as fd:
            p = self._run(["--passphrase-fd", str(fd), "--decrypt", str(self._canary)],
                          pass_fds=(fd,), timeout=15, text=False)
        return p.returncode == 0

    def store_ready(self) -> bool:
        """当前能否无交互取密（agent 热缓存）？冷 → 干净失败（E6a）。不杀 agent。

        canary 为二进制 → text=False（同 probe）。
        """
        if not self._canary.exists():
            return False
        try:
            return self._run(["--decrypt", str(self._canary)], timeout=10,
                             text=False).returncode == 0
        except GpgError:
            return False

    # ---------- store 结构 ----------
    def current_recipient(self):
        f = self._store_dir / ".gpg-id"
        if not f.exists():
            return None
        for ln in f.read_text().splitlines():
            if ln.strip():
                return ln.strip()
        return None

    def list_entries(self):
        base = self._store_dir
        out = []
        if not base.exists():
            return out
        for root, _dirs, files in os.walk(base):
            for fn in files:
                if fn.endswith(".gpg"):
                    rel = os.path.relpath(os.path.join(root, fn), base)[:-4]
                    out.append(rel.replace(os.sep, "/"))
        return sorted(out)

    def decrypt_entry(self, name: str, pw=None) -> str:
        """解密单个条目。pw=None：空口令密钥（迁移前）；pw 给定：fd 诚实供给（E10 语义）。"""
        path = self._store_dir / f"{name}.gpg"
        if not path.exists():
            raise GpgError(f"条目不存在: {name}")
        if pw is None:
            p = self._run(["--decrypt", str(path)], timeout=15)
        else:
            with self._pw_fd([pw]) as fd:
                p = self._run(["--passphrase-fd", str(fd), "--decrypt", str(path)],
                              pass_fds=(fd,), timeout=15)
        if p.returncode != 0:
            raise GpgError(f"条目解密失败: {name}")
        return p.stdout

    def _fpr_of(self, recipient: str):
        p = self._run(["--with-colons", "--list-keys", recipient], timeout=15)
        if p.returncode != 0:
            return None
        for line in p.stdout.splitlines():
            f = line.split(":")
            if f[0] == "fpr":
                return f[9]
        return None

    def _gen_protected_key(self, pw: str) -> str:
        """E3b/E3b-2：batch gen-key + passphrase-fd 直接生成口令保护密钥（[pw]*4 防 EOF 歧义）。

        uid 每次调用唯一（随机后缀）：轮换时序中新旧密钥短暂并存，同 uid 双密钥会让
        _fpr_of 取到错误密钥（2026-12-21 update 实测：canary 加密 No public key）。
        """
        email = f"{_NEW_KEY_EMAIL.split('@')[0]}-{secrets.token_hex(6)}@local.invalid"
        params = (f"Key-Type: RSA\nKey-Length: 2048\nKey-Usage: sign,encrypt\n"
                  f"Name-Real: {_NEW_KEY_REAL}\nName-Email: {email}\nExpire-Date: 0\n%commit\n")
        with self._pw_fd([pw] * 4) as fd:
            p = self._run(["--passphrase-fd", str(fd), "--gen-key"],
                          stdin=params, pass_fds=(fd,), timeout=120)
        fpr = self._fpr_of(email)
        if p.returncode != 0 or not fpr:
            raise GpgError("新密钥生成失败")
        return fpr

    def _reenc_entry(self, name: str, old_pw, new_fpr: str) -> None:
        plain = self.decrypt_entry(name, old_pw)
        src = self._store_dir / f"{name}.gpg"
        tmp = src.with_name(src.name + ".reenc-tmp")
        p = self._run(["--encrypt", "-r", new_fpr, "--output", str(tmp)],
                      stdin=plain, timeout=15)
        if p.returncode != 0:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise GpgError(f"重加密失败: {name}")
        os.replace(tmp, src)

    def _write_gpg_id(self, fpr: str) -> None:
        self._store_dir.mkdir(parents=True, exist_ok=True)
        gid = self._store_dir / ".gpg-id"
        tmp = gid.with_name(".gpg-id.tmp")
        tmp.write_text(fpr + "\n")
        os.replace(tmp, gid)
        try:
            os.chmod(gid, 0o600)
        except OSError:
            pass

    def _write_canary(self, fpr: str) -> None:
        self._canary.parent.mkdir(parents=True, exist_ok=True)
        data = secrets.token_bytes(32)
        p = self._run(["--encrypt", "-r", fpr], stdin=data, timeout=15, text=False)
        if p.returncode != 0:
            raise GpgError("canary 加密失败")
        tmp = self._canary.with_name(".canary-tmp")
        tmp.write_bytes(p.stdout)
        os.replace(tmp, self._canary)
        try:
            os.chmod(self._canary, 0o600)
        except OSError:
            pass

    def _delete_key(self, fpr: str) -> bool:
        """E9-PROD 实测：删除受保护私钥无需口令。公开环一并删除，防 uid 残留歧义。"""
        rc1 = self._run(["--delete-secret-keys", fpr], timeout=15).returncode
        rc2 = self._run(["--delete-keys", fpr], timeout=15).returncode
        return rc1 == 0 and rc2 == 0

    # ---------- 备份/回滚 ----------
    def _backup_home(self):
        self._backups.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y%m%d-%H%M%S")
        path = self._backups / f"bw-home-{ts}.tar"
        with tarfile.open(path, "w") as tf:
            tf.add(self._home, arcname=".")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self._prune("bw-home-", ".tar")
        return path

    def _backup_canary(self, had: bool):
        if not had or not self._canary.exists():
            return None
        ts = time.strftime("%Y%m%d-%H%M%S")
        path = self._backups / f"store_canary-{ts}.prev"
        shutil.copy2(self._canary, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self._prune("store_canary-", ".prev")
        return path

    def _prune(self, prefix: str, suffix: str) -> None:
        try:
            files = sorted((p for p in self._backups.iterdir()
                            if p.name.startswith(prefix) and p.name.endswith(suffix)),
                           key=lambda p: p.name)
            for p in files[:-_KEEP]:
                p.unlink(missing_ok=True)
        except OSError:
            pass

    def _rollback(self, backup, canary_prev, had_canary: bool) -> None:
        try:
            if backup is not None and backup.exists():
                with tarfile.open(backup) as tf:
                    try:
                        tf.extractall(self._home, filter="data")
                    except TypeError:  # Python < 3.12 无 filter 参数
                        tf.extractall(self._home)
            if had_canary and canary_prev is not None and canary_prev.exists():
                shutil.copy2(canary_prev, self._canary)
                try:
                    os.chmod(self._canary, 0o600)
                except OSError:
                    pass
            elif not had_canary and self._canary.exists():
                self._canary.unlink(missing_ok=True)
        finally:
            self.kill_agent()

    # ---------- 对外：set / update（同一轮换核心） ----------
    def set_passphrase(self, pw: str) -> dict:
        """首设：现网空口令密钥 → 口令保护新密钥（轮换）。"""
        return self._rotate(old_pw=None, new_pw=pw)

    def update_passphrase(self, old_pw: str, new_pw: str) -> dict:
        """更新：旧口令密钥 → 新口令密钥（轮换）。调用方应先 probe(old) 验明正身。"""
        if not old_pw:
            raise GpgError("旧口令不能为空")
        if old_pw == new_pw:
            raise GpgError("新口令须与旧口令不同")
        return self._rotate(old_pw=old_pw, new_pw=new_pw)

    def _rotate(self, old_pw, new_pw: str) -> dict:
        if len(new_pw) < config.PASSPHRASE_MIN_LEN:
            raise GpgError(f"口令至少 {config.PASSPHRASE_MIN_LEN} 位")
        with self._lock:
            return self._rotate_locked(old_pw, new_pw)

    def _rotate_locked(self, old_pw, new_pw: str) -> dict:
        had_canary = self._canary.exists()
        backup = self._backup_home()
        canary_prev = self._backup_canary(had_canary)
        old_recipient = self.current_recipient()
        old_fpr = self._fpr_of(old_recipient) if old_recipient else None
        try:
            self.kill_agent()  # E10：冷启动诚实模式
            new_fpr = self._gen_protected_key(new_pw)
            entries = self.list_entries()
            for name in entries:
                self._reenc_entry(name, old_pw, new_fpr)
            self._write_gpg_id(new_fpr)
            old_key_deleted = False
            if old_fpr:
                old_key_deleted = self._delete_key(old_fpr)
            self._write_canary(new_fpr)
            # 冷验证（每次 probe 内部先杀 agent）：新口令必可解；旧口令/错误口令必败
            if not self.probe(new_pw):
                raise GpgError("验证失败：新口令不能解锁")
            if old_pw is not None and self.probe(old_pw):
                raise GpgError("验证失败：旧口令仍有效")
            if old_pw is None and self.probe(new_pw + "-neg"):
                raise GpgError("验证失败：错误口令被接受")
            self.probe(new_pw)  # 收尾暖机（E6b）：终态=agent 热缓存，headless 取密立即恢复
            return {"entries": len(entries), "old_key_deleted": old_key_deleted}
        except Exception:
            self._rollback(backup, canary_prev, had_canary)
            raise
