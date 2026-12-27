"""Bitwarden 凭证取密适配器。接口统一，mock 用于测试/开发，cli 用官方 bw CLI。

安全边界：get() 返回的明文只进 broker 内存（批准窗口缓存），绝不写日志/回传 agent。
"""
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from abc import ABC, abstractmethod

from . import config


class BwError(Exception):
    pass


class BwAdapter(ABC):
    @abstractmethod
    def get_credential(self, item_ref: str) -> tuple[str, str]:
        """返回 (username, password)。item_ref = BW 条目 UUID 或精确名称。"""

    def list_items(self) -> list[dict]:
        """vault 模糊检索用：返回**仅元数据**条目列表
        [{id, name, uris, username, has_password}]。
        安全不变量：password / secure note / 卡片内容永不出现在返回值里——
        子类必须在此方法内完成字段过滤（bw list items 原始输出含明文，就地丢弃）。"""
        raise BwError("当前适配器不支持 vault 检索")

    # --- 管理页（admin UI）接口：默认实现，子类按需覆盖 ---
    def status(self) -> dict:
        raise BwError("当前适配器不支持状态查询")

    def logout(self) -> None:
        raise BwError("当前适配器不支持登出")

    def has_apikey(self) -> bool:
        return False

    def ensure_ready(self) -> None:
        raise BwError("当前适配器不支持登录管理")


class MockAdapter(BwAdapter):
    """读 data/mock-vault.json：{item_ref: {"username":..., "password":...}}"""

    def get_credential(self, item_ref: str) -> tuple[str, str]:
        vault = config.load_json(config.MOCK_VAULT, {})
        rec = vault.get(item_ref)
        if rec is None:
            raise BwError(f"mock vault 无条目: {item_ref}")
        return rec["username"], rec["password"]

    def list_items(self) -> list[dict]:
        """元数据 only（与 cli 适配器同契约）；mock 条目可带 uris 列表。"""
        vault = config.load_json(config.MOCK_VAULT, {})
        out = []
        for ref, rec in (vault or {}).items():
            if not isinstance(rec, dict):
                continue
            out.append({
                "id": ref,
                "name": rec.get("name") or ref,
                "uris": rec.get("uris") or [],
                "username": rec.get("username") or "",
                "has_password": bool(rec.get("password")),
            })
        return out

    def status(self) -> dict:
        return {"status": "unlocked", "serverUrl": "mock"}

    def ensure_ready(self) -> None:
        return None  # mock 无登录概念

    def logout(self) -> None:
        return None  # mock 无会话可登出（no-op，管理页按钮在开发模式不报错）


class BwCliAdapter(BwAdapter):
    """官方 bw CLI：确保已 unlock（主密码来自容器内 pass/GPG），再取条目。"""

    def __init__(self):
        if shutil.which("bw") is None:
            raise BwError("bw CLI 未安装")
        self._home = config.BW_HOME
        # D1 修复（2026-12-20 审计）：白名单构造 env，不继承全量 os.environ——
        # broker 进程的其他 secrets 不再传给 bw node 子进程；主密码绝不进入此持久 dict
        # （仅经 _run(env_extra=...) 一次性注入单次子调用，调用结束即随局部变量销毁）。
        self._base_env: dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(self._home),
            "GNUPGHOME": str(self._home / "gnupg"),
        }
        (self._home / "gnupg").mkdir(parents=True, exist_ok=True)
        os.chmod(self._home / "gnupg", 0o700)
        # 会话缓存状态（2026-12-20 提速）：旧路径每次取密都串行 status+sync+get×2，
        # 每调用 ~2-4s node 冷启动税，合计 ~20s——批准页点击后长等待的主因。
        self._unlocked_at = 0.0   # 上次确认 unlocked 的时刻（0=无缓存）
        self._last_sync = 0.0     # 上次 sync 尝试时刻（节流用）
        self._fetch_lock = threading.Lock()  # 预热线程与批准取密线程串行化
        self._items_cache: list[dict] = []   # list_items 元数据缓存（无密码字段）
        self._items_ts = 0.0

    def _run(self, args: list[str], stdin: str | None = None, timeout: int = 60,
             env_extra: dict[str, str] | None = None) -> str:
        env = {**self._base_env, **(env_extra or {})}  # 一次性合并：敏感值不驻留实例
        try:
            p = subprocess.run(["bw", *args], capture_output=True, text=True,
                               env=env, input=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise BwError("bw CLI 超时")
        if p.returncode != 0:
            raise BwError(f"bw {' '.join(args[:2])}… 失败: {(p.stderr or p.stdout).strip()[:200]}")
        return p.stdout.strip()

    def _master_password(self) -> str:
        # pass show 需要 GNUPGHOME 指向容器内 GPG home；_base_env 白名单已含 PATH/HOME/GNUPGHOME
        try:
            p = subprocess.run(["pass", "show", config.BW_PASS_ENTRY],
                               capture_output=True, text=True, env=self._base_env, timeout=30)
        except subprocess.TimeoutExpired:
            raise BwError("pass show 超时（GPG home 未初始化?）")
        if p.returncode != 0:
            raise BwError(f"pass 取主密码失败: {p.stderr.strip()[:120]}")
        return p.stdout.splitlines()[0] if p.stdout else ""

    def _pass_entry_value(self, entry: str) -> str | None:
        """pass show 取单行值；条目不存在/为空 → None（调用方只拿返回值做逻辑，绝不落日志）。"""
        try:
            p = subprocess.run(["pass", "show", entry],
                               capture_output=True, text=True, env=self._base_env, timeout=30)
        except subprocess.TimeoutExpired:
            raise BwError("pass show 超时（GPG home 未初始化?）")
        if p.returncode != 0:
            return None
        lines = [l for l in p.stdout.splitlines() if l.strip()]
        return lines[0] if lines else None

    def _apikey_env(self) -> dict[str, str] | None:
        """personal API 凭证齐备（bw/client_id + bw/client_secret）→ 返回一次性注入 env；否则 None。"""
        cid = self._pass_entry_value(config.BW_PASS_CLIENT_ID)
        sec = self._pass_entry_value(config.BW_PASS_CLIENT_SECRET)
        if cid and sec:
            return {"BW_CLIENTID": cid, "BW_CLIENTSECRET": sec}
        return None

    def has_apikey(self) -> bool:
        """API key 凭证是否已配置（管理页状态用）。只返回布尔，值不出此方法。"""
        try:
            return self._apikey_env() is not None
        except BwError:
            return False

    def status(self) -> dict:
        """管理页状态查询：解析 bw status（含 status/serverUrl/userEmail/lastSync）。"""
        st = self._run(["status"], timeout=30)
        try:
            return json.loads(st)
        except json.JSONDecodeError:
            return {"status": "unknown", "raw": st[:200]}

    def logout(self) -> None:
        """bw logout：清本地会话/密钥并重置缓存状态；下次取密自动重登（apikey 模式=无头，无 2FA 提示）。"""
        self._run(["logout"], timeout=30)
        self._unlocked_at = 0.0
        self._last_sync = 0.0
        self._base_env.pop("BW_SESSION", None)
        with self._fetch_lock:
            self._items_cache = []
            self._items_ts = 0.0

    def list_items(self) -> list[dict]:
        """全量条目 → **仅元数据**（TTL 缓存）。

        `bw list items` 在 unlocked 状态下返回含明文 password 的完整 JSON——
        本方法在此边界内立即过滤，密码/secure note/卡片字段就地丢弃、绝不缓存。
        未解锁时先走 _ensure_unlocked（与取密同一条自愈路径）。"""
        now = time.time()
        with self._fetch_lock:
            if self._items_cache and now - self._items_ts < config.BW_ITEMS_CACHE_TTL:
                return list(self._items_cache)
            self._ensure_unlocked()
            raw = self._run(["list", "items"], timeout=60)
            try:
                objs = json.loads(raw)
            except json.JSONDecodeError:
                raise BwError("bw list items 返回非 JSON（vault 可能未解锁）")
            if not isinstance(objs, list):
                raise BwError("bw list items 返回结构异常")
            out = []
            for o in objs:
                if not isinstance(o, dict):
                    continue
                login = o.get("login") if isinstance(o.get("login"), dict) else {}
                out.append({
                    "id": o.get("id") or "",
                    "name": o.get("name") or "",
                    "uris": [u.get("uri") for u in (o.get("uris") or [])
                             if isinstance(u, dict) and u.get("uri")] or [],
                    "username": login.get("username") or "",
                    "has_password": bool(login.get("password")),
                })
            self._items_cache = out
            self._items_ts = time.time()
            return list(out)

    def ensure_ready(self) -> None:
        """管理页「登录 bw」：完整跑一遍 确保已登录+unlock（auto：有 API key 凭证走 --apikey）。"""
        with self._fetch_lock:
            self._ensure_unlocked()

    def _ensure_unlocked(self) -> None:
        # 缓存命中：TTL 内已确认 unlocked → 跳过 status/sync（省 ~2 次冷启动 ≈11s）。
        # 会话若被云端作废，取密失败会在 get_credential 触发自愈重试（重置缓存走全路径）。
        if self._unlocked_at and time.time() - self._unlocked_at < config.BW_SESSION_CACHE_TTL:
            self._maybe_sync()
            return
        st = self._run(["status"], timeout=30)
        try:
            status = json.loads(st)
        except json.JSONDecodeError:
            status = {"status": "unknown"}
        if status.get("status") in ("unauthenticated",):
            apikey_env = self._apikey_env()
            if apikey_env is None:
                raise BwError("无 API key 凭证——请在管理页录入 bw/client_id + bw/client_secret")
            # personal API key 登录（2026-12-21）：官方为"CLI 不支持的 2FA 方法"场景设计，
            # 登录阶段无验证码提示 → headless 可行。主密码登录回落（--passwordenv）已按所有者
            # 决定移除：对 2FA 账号 headless 本就是死路。注意 API key 只替代"登录"，替代不了
            # "解锁"——2026-12-21 生产容器实测：apikey 登录后 status 仍为 "locked"，
            # bw list items 触发主密码提示且返回空（官方："Your API key is not a substitute
            # for your master password"）→ 下方 unlock --passwordenv 步骤必须保留。
            self._run(["login", "--apikey"], env_extra=apikey_env, timeout=90)
            st = self._run(["status"], timeout=30)
            try:
                status = json.loads(st)
            except json.JSONDecodeError:
                status = {"status": "unknown"}
        if status.get("status") != "unlocked":
            # D1 修复：BW_PW 同上仅一次性注入；返回的 session key 属会话凭证（设计内），
            # 存 _base_env 供后续 bw 调用免密使用。
            # 实测（headless 环境）：bw 的 hidden prompt 不读非 TTY stdin（循环重弹至失败），
            # 但 unlock --passwordenv 输出 session key，后续命令经 BW_SESSION 环境变量免密认证。
            session = self._run(["unlock", "--passwordenv", "BW_PW", "--raw"],
                                env_extra={"BW_PW": self._master_password()}, timeout=60)
            if not session:
                raise BwError("bw unlock --raw 返回空 session")
            self._base_env["BW_SESSION"] = session
        self._unlocked_at = time.time()
        # 新鲜度：本地缓存可能陈旧（云端轮换不可见），取密前同步（节流：至多每 BW_SYNC_INTERVAL 一次）。
        # best-effort：sync 是唯一网络步骤，云端限速/抖动时不得阻塞取密——
        # 失败/超时仅告警（stderr → 容器日志），继续用本地缓存。2026-12-20 实证一次瞬时超时废掉整轮批准。
        self._maybe_sync()

    def _maybe_sync(self) -> None:
        now = time.time()
        if now - self._last_sync < config.BW_SYNC_INTERVAL:
            return
        self._last_sync = now  # 先记时刻：连续失败时避免每调用都付 30s 卡顿
        try:
            self._run(["sync"], timeout=30)
        except BwError as e:
            print(f"[bw_adapter] sync 失败（best-effort，继续用本地缓存）: {e}", file=sys.stderr)

    def _fetch_creds(self, item_ref: str) -> tuple[str, str]:
        """单次取密：bw list items --search 一次返回完整条目 JSON（unlocked 状态下含明文
        login.username/password，实测 CLI 2026.11.2），比双 get 省一次 node 冷启动；
        客户端按名称/UUID 精确过滤防子串误配。注意 get template item 是"新建条目脚手架"
        （--itemid 被忽略、无 login 键），不能用于读凭证——2026-12-20 实测。
        搜索不可用/未命中时回退双 get（保留原语义，含条目缺字段报错）。"""
        try:
            raw = self._run(["list", "items", "--search", item_ref], timeout=60)
            objs = json.loads(raw)
            if isinstance(objs, list):
                for o in objs:
                    if not isinstance(o, dict):
                        continue
                    if o.get("id") == item_ref or o.get("name") == item_ref:
                        login = o.get("login") or {}
                        username = login.get("username") or ""
                        password = login.get("password") or ""
                        if username and password:
                            return username, password
        except (BwError, json.JSONDecodeError):
            pass  # 回退旧路径
        username = self._run(["get", "username", item_ref], timeout=60)
        password = self._run(["get", "password", item_ref], timeout=60)
        if not username or not password:
            raise BwError(f"条目缺少用户名/密码: {item_ref}")
        return username, password

    def get_credential(self, item_ref: str) -> tuple[str, str]:
        with self._fetch_lock:  # 多线程（预热/批准取密）串行：避免并发 unlock 竞态与重复冷启动税
            try:
                self._ensure_unlocked()
                return self._fetch_creds(item_ref)
            except BwError:
                # 会话缓存可能因云端作废而失明 → 重置后重试一次（自愈）。
                # 无缓存加持时失败是真实的，直接上抛不重试。
                had_cache = bool(self._unlocked_at)
                self._unlocked_at = 0.0
                if not had_cache:
                    raise
                self._ensure_unlocked()
                return self._fetch_creds(item_ref)


_ADAPTER: BwAdapter | None = None
_ADAPTER_LOCK = threading.Lock()


def get_adapter() -> BwAdapter:
    """单例（2026-12-20）：此前每次调用新建适配器 → 会话缓存/同步节流永不跨批准生效，
    每次点击批准都付全冷路径 ~20s。单例后 BW_SESSION_CACHE_TTL/BW_SYNC_INTERVAL 才真正起作用。"""
    global _ADAPTER
    with _ADAPTER_LOCK:
        if _ADAPTER is None:
            if config.BW_ADAPTER == "cli":
                _ADAPTER = BwCliAdapter()
            elif config.BW_ADAPTER == "mock":
                _ADAPTER = MockAdapter()
            else:
                raise BwError(f"未知 BW_ADAPTER: {config.BW_ADAPTER}")
        return _ADAPTER
