"""批准管理：待批挑战、人工批准/拒绝、批准后的凭证内存窗口。

安全不变量：
- 明文凭证只存内存窗口（CRED_WINDOW 秒），绝不落盘、绝不回传 agent
- 挑战绑定 (agent 指纹, target, 时间)；验签成功才开窗口
- 审计只记元数据（挑战哈希、签名计数），绝不记密码值
"""
import datetime
import hashlib
import re
import secrets
import threading
import time

from . import config
from .audit import Audit
from .bw_adapter import BwError
from .errors import ErrorCode
from .policy import Policy, PolicyError, b64u_encode


class ApprovalError(Exception):
    pass


class PendingApproval:
    __slots__ = ("cid", "challenge", "agent_fp", "agent_name", "target", "reason",
                 "created", "expires", "status", "attempts", "reused",
                 "mode", "item_name", "item_ref", "upstream", "auth_type",
                 "content_type", "alias", "auth_extra", "capability", "purpose")

    def __init__(self, agent_fp: str, agent_name: str, target: str, reason: str,
                 mode: str = "legacy"):
        self.cid = secrets.token_urlsafe(18)
        self.challenge = secrets.token_bytes(32)
        self.agent_fp = agent_fp
        self.agent_name = agent_name
        self.target = target
        self.reason = reason  # 不可信文本（agent 提供）——仅展示用，批准页须标注
        self.created = time.time()
        self.expires = self.created + config.APPROVAL_TTL
        self.status = "pending"  # pending|approved|denied|expired|failed
        self.attempts = 0
        self.reused = False  # 幂等语义：本次 request 返回的是既有 pending（批 A-2）
        # ad-hoc 模式（2026-12-21）：target 初始为提议别名；批准时钉扎为最终 alias
        self.mode = mode  # legacy | adhoc
        self.item_name = ""  # 请求时解析出的条目名（批准页展示，仅 adhoc）
        self.item_ref = ""    # 确定的 BW 条目引用（选择/请求指明后）
        self.upstream = ""    # 钉扎的 origin（选择时推导或 agent 提供）
        self.auth_type = "basic"  # 注入方式：basic | session_login（agent 声明，批准页展示）
        self.content_type = ""    # session_login 登录体编码：""(json) | form（form 启用 CSRF 预取）
        # token 型 API 登录扩展（2026-12-22 表单登录型上游对照实证）：
        # login_path/login_body/session/inject——_validate_auth_extra fail-closed 校验，
        # 批准后 _finalize_adhoc 并入绑定 cfg.auth（proxy.py 核心本就规格驱动，零改动）
        self.auth_extra: dict = {}
        self.alias = ""       # 提议别名（最终别名在验签时防撞解析）
        # 意图二维（M1，2026-12-24）：能力维=规范化枚举（agent 声明，服务端校验）；
        # 用途维=用户自定义短语（NFKC+casefold+空白折叠归一）。批准页上所有者可选定/
        # 修改——所有者的选择权威；验签通过后落 Grant 存储（硬比对依据）
        self.capability = ""   # readonly|write|admin|export（"" = agent 未声明）
        self.purpose = ""      # 用途短语（归一后；"" = 未声明）

    def to_public(self) -> dict:
        out = {
            "cid": self.cid,
            "status": self.status,
            "target": self.target,
            "agent": self.agent_name,
            "agent_fp": self.agent_fp[:16],
            "created": datetime.datetime.fromtimestamp(self.created).isoformat(timespec="seconds"),
            "expires_in": max(0, int(self.expires - time.time())),
            "challenge_sha256": hashlib.sha256(self.challenge).hexdigest()[:32],
        }
        if self.capability:
            out["capability"] = self.capability
        if self.purpose:
            out["purpose"] = self.purpose
        if self.mode == "adhoc":
            out["mode"] = "adhoc"
            out["alias"] = self.alias or self.target  # 批准后为钉扎的最终别名
            if self.content_type:
                out["content_type"] = self.content_type
            if self.auth_extra:
                out["auth_extra"] = self.auth_extra
            if self.item_name:
                out["item_name"] = self.item_name
            if self.upstream:
                out["upstream"] = self.upstream
        return out


_EXTRA_KEYS = ("login_path", "login_body", "session", "inject")
_SESSION_KINDS = ("json", "setcookie", "header")
_INJECT_KINDS = ("bearer", "header", "cookie")


def _validate_auth_extra(extra, auth_type: str) -> dict:
    """token 型 API 登录扩展规格校验（fail-closed，2026-12-22）。

    仅 session_login 接受扩展字段。login_path：以 / 开头的字符串（可带查询串）；
    login_body：平面 str→str 映射（值支持 {user}/{pass} 占位符或字面量）；
    session：{kind∈json|setcookie|header, path?:点路径}；inject：{kind∈bearer|header|cookie, name?:str}。
    """
    if extra is None:
        return {}
    if not isinstance(extra, dict):
        raise PolicyError(400, "auth 扩展字段须为对象", ErrorCode.BAD_REQUEST)
    unknown = sorted(set(extra) - set(_EXTRA_KEYS))
    if unknown:
        raise PolicyError(400, f"auth 扩展含未知字段: {unknown}"
                               "（允许 login_path/login_body/session/inject）",
                      ErrorCode.BAD_REQUEST)
    if auth_type != "session_login" and extra:
        raise PolicyError(400, "登录扩展字段仅对 session_login 有意义",
                          ErrorCode.BAD_REQUEST)
    out: dict = {}
    if "login_path" in extra:
        lp = str(extra["login_path"] or "")
        if not lp.startswith("/") or len(lp) > 500 or any(ord(c) < 32 for c in lp):
            raise PolicyError(400, "login_path 须为 / 开头的路径（≤500 字符，可带查询串）",
                              ErrorCode.BAD_REQUEST)
        out["login_path"] = lp
    if "login_body" in extra:
        lb = extra["login_body"]
        if not isinstance(lb, dict) or len(lb) > 32 or any(
                not isinstance(k, str) or not isinstance(v, str)
                for k, v in lb.items()):
            raise PolicyError(400, "login_body 须为平面字符串映射（≤32 字段；"
                                   "值支持 {user}/{pass} 占位符）", ErrorCode.BAD_REQUEST)
        out["login_body"] = {str(k): str(v) for k, v in lb.items()}
    if "session" in extra:
        se = extra["session"]
        if not isinstance(se, dict):
            raise PolicyError(400, "session 须为对象", ErrorCode.BAD_REQUEST)
        kind = str(se.get("kind") or "json")
        if kind not in _SESSION_KINDS:
            raise PolicyError(400, f"未知 session.kind: {kind}（支持 json/setcookie/header）",
                              ErrorCode.BAD_REQUEST)
        spec = {"kind": kind}
        if se.get("path") is not None:
            path = str(se["path"])
            if len(path) > 200 or not re.fullmatch(r"[\w.-]+(\.[\w.-]+)*", path):
                raise PolicyError(400, "session.path 须为点路径（字母数字与 _-.）",
                                  ErrorCode.BAD_REQUEST)
            spec["path"] = path
        out["session"] = spec
    if "inject" in extra:
        inj = extra["inject"]
        if not isinstance(inj, dict):
            raise PolicyError(400, "inject 须为对象", ErrorCode.BAD_REQUEST)
        kind = str(inj.get("kind") or "bearer")
        if kind not in _INJECT_KINDS:
            raise PolicyError(400, f"未知 inject.kind: {kind}（支持 bearer/header/cookie）",
                              ErrorCode.BAD_REQUEST)
        spec = {"kind": kind}
        if inj.get("name") is not None:
            name = str(inj["name"])
            if not name or len(name) > 100 or any(ord(c) < 32 for c in name):
                raise PolicyError(400, "inject.name 须为非空字符串（≤100 字符）",
                                  ErrorCode.BAD_REQUEST)
            spec["name"] = name
        out["inject"] = spec
    return out


def sanitize_alias(s: str) -> str:
    """agent 提供的别名/hint → 合法 target 名：小写，[a-z0-9._-]，≤64。空/非法 → ""。"""
    s = (s or "").strip().lower()
    s = re.sub(r"[^a-z0-9._-]+", "-", s).strip("-.")
    return s[:64]


def _normalize_intent(capability, purpose) -> tuple[str, str]:
    """意图二维规范化（fail-closed）：能力维非空声明必须是合法枚举，否则 400。"""
    from .grants import normalize_capability, normalize_purpose
    cap = ""
    if capability:
        try:
            cap = normalize_capability(capability)
        except ValueError as e:
            raise PolicyError(400, str(e), ErrorCode.BAD_REQUEST)
    return cap, normalize_purpose(purpose)


class ApprovalManager:
    def __init__(self, policy: Policy, audit: Audit, webauthn_svc, grants=None):
        self.policy = policy
        self.audit = audit
        self._webauthn = webauthn_svc
        from .grants import GrantStore
        self.grants = grants if grants is not None else GrantStore()
        self._lock = threading.Lock()
        self._pending: dict[str, PendingApproval] = {}
        # 终态保留（批 A-3）：approved/denied/expired/failed 记录留 TERMINAL_RETENTION 秒，
        # 使 status/wait API 可区分「已批准」与「链接无效」——修复 approved 即弹出的语义缺口
        self._terminal: dict[str, tuple[PendingApproval, float]] = {}
        self._window: dict[tuple[str, str], tuple[str, str, float]] = {}  # (fp,target)->(user,pass,expiry)
        self._fetching: dict[tuple[str, str], threading.Event] = {}  # 异步取密进行中（方案1，2026-12-20）
        self._finalized: set[str] = set()  # ad-hoc 已钉扎的 cid（幂等判据，见 _finalize_adhoc）

    # --- agent 侧 ---
    def request(self, fp: str, target: str, reason: str,
                 capability: str = "", purpose: str = "") -> PendingApproval:
        rec_agent = self.policy.require_agent(fp)          # 默认拒绝：未注册即 403
        cfg = self.policy.target(target)                    # None → 404
        if cfg is None:
            raise PolicyError(404, f"目标未注册: {target}", ErrorCode.TARGET_NOT_FOUND)
        if target not in rec_agent.get("allowed_targets", []):
            raise PolicyError(403, f"agent 无权访问目标: {target}", ErrorCode.TARGET_FORBIDDEN)
        cap, pur = _normalize_intent(capability, purpose)
        reused = False
        with self._lock:
            self._sweep()
            # 幂等语义（批 A-2）：同 (fp,target) 已有未过期 pending → 返回同一 cid，不新建、不重置 TTL
            existing = next((p for p in self._pending.values()
                            if p.status == "pending" and p.agent_fp == fp and p.target == target), None)
            if existing is not None:
                existing.reused = True
                reused = True
                p = existing
                if cap and not p.capability:
                    p.capability = cap  # 幂等复用不重置：仅补充缺失的意图声明
                if pur and not p.purpose:
                    p.purpose = pur
            else:
                p = PendingApproval(fp, rec_agent["name"], target, (reason or "")[:500])
                p.capability, p.purpose = cap, pur
                self._pending[p.cid] = p
        self.audit.log("approval_request_idempotent_reuse" if reused else "approval_request",
                       agent_fp=fp[:16], agent=p.agent_name, target=target,
                       cid=p.cid, challenge_sha256=p.to_public()["challenge_sha256"], reason=reason[:200],
                       capability=p.capability, purpose=p.purpose)
        return p

    def request_adhoc(self, fp: str, item_ref: str = "",
                      upstream: str = "", alias: str = "", auth_type: str = "basic",
                      content_type: str = "", auth_extra=None,
                      reason: str = "", capability: str = "", purpose: str = "") -> PendingApproval:
        """ad-hoc 批准请求（2026-12-21 所有者决定：批准即门禁，取消 target 预注册硬门槛）。

        与 legacy request() 的差别：不查 targets.json / allowed_targets——所有者的
        WebAuthn 批准就是门禁。agent 证书仍须注册（身份锚点+限速+审计归属）。

        **item_ref 必填且请求时即校验**（2026-12-21 所有者纠正流程）：候选检索在
        agent 侧完成（vault/search → 对话中列给所有者选择确认），批准后钉扎的条目
        必须是确定条目——批准页只承担确认，不承担探索。ref 解析不到 → 404；
        条目无 URI 且未提供 upstream → 400（目的地钉扎不可跳过）。
        幂等：同 (fp, item_ref) 已有 pending → 复用同一 cid。
        """
        rec_agent = self.policy.require_agent(fp)          # 身份锚点：未注册即 403
        if auth_type not in ("basic", "session_login"):
            raise PolicyError(400, f"未知 auth_type: {auth_type}（支持 basic/session_login）",
                              ErrorCode.BAD_REQUEST)
        ct = (content_type or "").strip().lower()
        if ct in ("form", "application/x-www-form-urlencoded", "x-www-form-urlencoded",
                  "urlencoded"):
            ct = "form"
        elif ct in ("", "json", "application/json"):
            ct = ""
        else:
            raise PolicyError(400, f"未知 content_type: {content_type}（支持 json/form）",
                              ErrorCode.BAD_REQUEST)
        if ct and auth_type != "session_login":
            raise PolicyError(400, "content_type 仅对 session_login 有意义",
                              ErrorCode.BAD_REQUEST)
        extra = _validate_auth_extra(auth_extra, auth_type)
        item_ref = (item_ref or "").strip()[:200]
        if not item_ref:
            raise PolicyError(400, "ad-hoc 请求须提供精确 item_ref"
                                   "（先经 vault/search 检索并由用户确认候选）",
                              ErrorCode.BAD_REQUEST)
        # 请求时解析条目：名称/UUID → (name, uris)。BwError（冷态/未解锁）自然
        # 传播给 agent_server _route 统一分类（PASS_COLD/ADAPTER_ERROR 503）。
        items = self._adapter().list_items()
        match = next((it for it in items
                      if it.get("id") == item_ref or (it.get("name") or "") == item_ref), None)
        if match is None:
            raise PolicyError(404, f"vault 中无此条目: {item_ref[:80]}",
                              ErrorCode.TARGET_NOT_FOUND)
        from . import search as search_mod
        resolved_upstream = (upstream or "").strip() or search_mod.origin_of(
            next((u for u in (match.get("uris") or []) if search_mod.origin_of(u)), ""))
        if not resolved_upstream:
            raise PolicyError(400, "条目无 URI 且请求未提供 upstream——无法钉扎目的地，拒绝",
                              ErrorCode.BAD_REQUEST)
        proposed = sanitize_alias(alias or match.get("name") or item_ref)
        cap, pur = _normalize_intent(capability, purpose)
        reused = False
        with self._lock:
            self._sweep()
            existing = next((p for p in self._pending.values()
                            if p.status == "pending" and p.mode == "adhoc"
                            and p.agent_fp == fp and (p.item_ref or "") == item_ref), None)
            if existing is not None:
                existing.reused = True
                reused = True
                p = existing
                if cap and not p.capability:
                    p.capability = cap  # 幂等复用不重置：仅补充缺失的意图声明
                if pur and not p.purpose:
                    p.purpose = pur
            else:
                p = PendingApproval(fp, rec_agent["name"], proposed,
                                    (reason or "")[:500], mode="adhoc")
                p.item_ref = match.get("id") or match.get("name") or item_ref
                p.item_name = match.get("name") or ""
                p.upstream = resolved_upstream
                p.auth_type = auth_type
                p.content_type = ct
                p.auth_extra = extra
                p.alias = proposed
                p.capability, p.purpose = cap, pur
                self._pending[p.cid] = p
        self.audit.log("adhoc_request_idempotent_reuse" if reused else "adhoc_request",
                       agent_fp=fp[:16], agent=p.agent_name, target=p.target,
                       item_ref=p.item_ref[:100], upstream=p.upstream,
                       cid=p.cid, reason=reason[:200],
                       capability=p.capability, purpose=p.purpose)
        return p

    def status(self, fp: str, cid: str) -> PendingApproval:
        with self._lock:
            p = self._get(cid)
        if p is None or p.agent_fp != fp:
            raise ApprovalError("无此待批记录")
        return p

    def trust_ttl(self, target: str) -> int:
        """方案2（2026-12-20）：每目标信任窗口秒数。targets.json 的 trust_ttl 优先，
        未配置回退全局 CRED_WINDOW。proxy 每次命中窗口即滚动续期（touch_window），
        只要查询间隔 < ttl 就无需重复批准；闲置超过 ttl → 窗口过期 → 需重新走批准。"""
        cfg_t = self.policy.target(target) or {}
        try:
            ttl = int(cfg_t.get("trust_ttl") or config.CRED_WINDOW)
        except (TypeError, ValueError):
            ttl = config.CRED_WINDOW
        return ttl if ttl > 0 else config.CRED_WINDOW

    def touch_window(self, fp: str, target: str) -> bool:
        """滚动续期：窗口仍存活时把过期时间刷新为 now+trust_ttl。已过期/不存在不复活
        （复活会破坏"闲置超时长需重批"语义）。返回是否续期成功。"""
        key = (fp.lower(), target)
        with self._lock:
            rec = self._window.get(key)
            if rec is None:
                return False
            user, pw, expiry = rec
            now = time.time()
            if now > expiry:
                return False
            self._window[key] = (user, pw, now + self.trust_ttl(target))
            return True

    def window(self, fp: str, target: str):
        """批准窗口命中返回 (user, pass)，否则 None。"""
        key = (fp.lower(), target)
        with self._lock:
            rec = self._window.get(key)
            if rec is None:
                return None
            user, pw, expiry = rec
            if time.time() > expiry:
                self._window.pop(key, None)
                self.audit.log("cred_window_expired", agent_fp=fp[:16], target=target)
                return None
            return user, pw

    def is_fetching(self, fp: str, target: str) -> bool:
        """异步取密是否进行中（方案1）：proxy_call 据此决定等待而非直接 409。"""
        with self._lock:
            return (fp.lower(), target) in self._fetching

    def wait_for_window(self, fp: str, target: str, timeout: float | None = None) -> bool:
        """阻塞等待后台取密完成；无进行中取密时直接查窗口。返回窗口是否可用。"""
        key = (fp.lower(), target)
        with self._lock:
            ev = self._fetching.get(key)
        if ev is not None:
            ev.wait(config.FETCH_WAIT if timeout is None else timeout)
        return self.window(fp, target) is not None

    def prewarm(self) -> None:
        """启动预热（2026-12-20）：后台把取密全路径（status/unlock/sync/list）跑一遍，
        使容器重启后首次批准/调用即 warm。失败静默（审计记录），绝不阻塞服务启动。"""
        if not config.PREWARM:
            return
        threading.Thread(target=self._prewarm_body, daemon=True, name="bw-prewarm").start()

    def _prewarm_body(self) -> None:
        t0 = time.time()
        try:
            targets = self.policy.targets()
            item_ref = None
            for name in sorted(targets):  # 任一 target 的条目都能预热会话（node 冷启动税是全局的）
                item_ref = (targets[name] or {}).get("bw_item") or name
                break
            if item_ref is None:
                return  # 无注册目标，无可预热
            from .bw_adapter import get_adapter
            get_adapter().get_credential(item_ref)
            self.audit.log("prewarm_ok", elapsed_ms=int((time.time() - t0) * 1000))
        except Exception as e:  # noqa: BLE001 —— 预热失败不得影响主服务
            self.audit.log("prewarm_fail", detail=str(e)[:200])

    def _start_async_fetch(self, fp_l: str, target: str, item_ref: str) -> None:
        """方案1（2026-12-20）：取密转后台线程，批准页 HTTP 响应不再等待 BW 冷路径。"""
        key = (fp_l, target)
        ev = threading.Event()
        with self._lock:
            self._fetching[key] = ev
        threading.Thread(target=self._bg_fetch, args=(key, fp_l, target, item_ref, ev),
                         daemon=True, name=f"bw-fetch-{target}").start()

    def _bg_fetch(self, key, fp_l: str, target: str, item_ref: str, ev: threading.Event) -> None:
        t0 = time.time()
        try:
            from .bw_adapter import get_adapter
            user, pw = get_adapter().get_credential(item_ref)
            with self._lock:
                self._window[key] = (user, pw, time.time() + self.trust_ttl(target))
            self.audit.log("cred_fetch_async_ok", agent_fp=fp_l[:16], target=target,
                           elapsed_ms=int((time.time() - t0) * 1000))
        except BwError as e:
            # 取密失败：窗口不开 → agent 侧 409 WindowMissing → 重新走批准流程
            self.audit.log("bw_fetch_fail", agent_fp=fp_l[:16], target=target,
                           detail=str(e)[:200], mode="async")
        finally:
            with self._lock:
                self._fetching.pop(key, None)
            ev.set()

    # --- 手机批准页侧 ---
    def get_for_page(self, cid: str):
        with self._lock:
            p = self._pending.get(cid)
            if p is not None:
                self._sweep()
                return p
            rec = self._terminal.get(cid)
            return rec[0] if rec else None

    def deny(self, cid: str, by: str = "page") -> None:
        with self._lock:
            p = self._get(cid)
            if p is None:
                raise ApprovalError("无此待批记录")
            if p.status != "pending":
                raise ApprovalError(f"记录状态为 {p.status}，不可拒绝")
            p.status = "denied"
            self._record_terminal(cid, p)
        self.audit.log("approval_denied", agent_fp=p.agent_fp[:16], agent=p.agent_name,
                       target=p.target, cid=cid, by=by)

    def stats(self) -> dict:
        """诊断计数（批 A-5）：只含结构信息，无 per-agent 秘密。"""
        now = time.time()
        with self._lock:
            live_windows = sum(1 for rec in self._window.values() if now <= rec[2])
            return {
                "pending": sum(1 for p in self._pending.values() if p.status == "pending"),
                "terminal_retained": len(self._terminal),
                "windows_open": live_windows,
                "fetching_in_progress": len(self._fetching),
            }

    def verify_and_open_window(self, cid: str, credential, grant_opts=None) -> dict:
        """验签成功 → 取密 → 开内存窗口。返回审计用元数据。

        grant_opts（M1，2026-12-24）：批准页/管理侧传入的授权选择
        {ttl_seconds?, capability?, purpose?}——所有者的选择权威；缺省回落
        agent 声明 → 保守缺省（readonly × GRANT_DEFAULT_TTL）。验签通过即落
        Grant 持久化存储（绝对过期，上限 GRANT_MAX_TTL 服务端钳制）。"""
        # ad-hoc 钉扎（验签前，不持全局锁——finalize 可能触发 adapter 元数据拉取）：
        # 确保 item_ref/upstream/最终别名就绪并注册 ephemeral 绑定；此后 legacy 路径原样复用
        probe = self._get(cid)
        if probe is not None and probe.mode == "adhoc" and probe.status == "pending":
            self._finalize_adhoc(probe)
        with self._lock:
            p = self._get(cid)
            if p is None:
                raise ApprovalError("无此待批记录（可能已过期）")
            if p.status != "pending":
                raise ApprovalError(f"记录状态为 {p.status}")
            p.attempts += 1
            if p.attempts > config.MAX_ASSERT_ATTEMPTS:
                p.status = "failed"
                self._record_terminal(cid, p)
                self.audit.log("approval_failed_attempts", agent_fp=p.agent_fp[:16],
                               target=p.target, cid=cid)
                raise ApprovalError("验签失败次数超限，记录作废")
        from .webauthn_svc import WebAuthnError
        try:
            res = self._webauthn.verify_assertion(p.challenge, credential)
        except WebAuthnError as e:
            self.audit.log("assertion_verify_fail", agent_fp=p.agent_fp[:16], agent=p.agent_name,
                           target=p.target, cid=cid, attempts=p.attempts, detail=str(e)[:200])
            raise ApprovalError(str(e))
        # 验签通过 → 取密（方案1 异步：批准页即时响应；同步模式保留旧语义）
        cfg = self.policy.target(p.target) or {}
        item_ref = cfg.get("bw_item") or p.target
        if config.FETCH_ASYNC:
            with self._lock:
                p.status = "approved"
                self._record_terminal(cid, p)
            self._start_async_fetch(p.agent_fp.lower(), p.target, item_ref)
        else:
            try:
                from .bw_adapter import get_adapter
                user, pw = get_adapter().get_credential(item_ref)
            except BwError as e:
                self.audit.log("bw_fetch_fail", agent_fp=p.agent_fp[:16], target=p.target,
                               cid=cid, detail=str(e)[:200])
                raise ApprovalError(f"取密失败: {e}")
            with self._lock:
                self._window[(p.agent_fp.lower(), p.target)] = (user, pw, time.time() + self.trust_ttl(p.target))
                p.status = "approved"
                self._record_terminal(cid, p)
        self.audit.log("approval_verified", agent_fp=p.agent_fp[:16], agent=p.agent_name,
                       target=p.target, cid=cid, cred_id=res["cred_id"][:16],
                       sign_count=res["sign_count"], user_verified=res["user_verified"],
                       window_seconds=self.trust_ttl(p.target), fetch_async=int(config.FETCH_ASYNC))
        if p.mode == "adhoc":
            self.audit.log("adhoc_grant_created", agent_fp=p.agent_fp[:16], agent=p.agent_name,
                           alias=p.target, upstream=p.upstream, item_ref=p.item_ref[:100], cid=cid)
        grant = self._create_grant(p, grant_opts)
        if grant is not None:
            res["grant"] = {"id": grant["id"][:16], "capability": grant["capability"],
                            "purpose": grant["purpose"],
                            "ttl_seconds": int(grant["expires_at"] - grant["created_at"])}
        res["window_seconds"] = self.trust_ttl(p.target)  # 前端展示真实窗口（勿硬编码）
        return res

    def _create_grant(self, p: PendingApproval, grant_opts) -> dict | None:
        """批准落地 → Grant 持久化（GRANT_ENABLED=0 时跳过，回落纯窗口语义）。

        三元组权威序：所有者选择（grant_opts）> agent 声明（p）> 保守缺省
        （readonly × GRANT_DEFAULT_TTL）。身份键 = agent_id（v1 注册表下即 fp）。"""
        if not config.GRANT_ENABLED:
            return None
        rec = self.policy.agent(p.agent_fp)
        agent_id = str((rec or {}).get("agent_id") or p.agent_fp.lower())
        opts = grant_opts if isinstance(grant_opts, dict) else {}
        cap, pur = _normalize_intent(opts.get("capability") or p.capability,
                                     opts.get("purpose") or p.purpose)
        if not cap:
            # 2026-12-25 所有者决策：能力档在批准页的选择多余，缺省即可读写（write）。
            # 方法闸代码保留（API 显式声明 readonly 等仍被尊重/fail-closed），实践中不再有 readonly 缺省。
            cap = "write"
        try:
            ttl = int(opts.get("ttl_seconds") or 0)
        except (TypeError, ValueError):
            ttl = 0
        if ttl <= 0:
            ttl = config.GRANT_DEFAULT_TTL
        grant = self.grants.upsert(agent_id, p.target, cap, pur, ttl, source_cid=p.cid)
        self.audit.log("grant_persisted", agent_fp=p.agent_fp[:16], agent=p.agent_name,
                       agent_id=agent_id, target=p.target, grant_id=grant["id"][:16],
                       capability=grant["capability"], purpose=grant["purpose"],
                       ttl_seconds=int(grant["expires_at"] - grant["created_at"]),
                       source_cid=p.cid)
        return grant

    # --- Grant 通道（M1：持久授权替代「窗口过期即重批」） ---
    def grant_lookup(self, fp: str, target: str, capability: str = "readonly"):
        """活跃 grant 命中返回 dict，否则 None。未注册/已吊销 fp 天然落空（fail-closed）。"""
        if not config.GRANT_ENABLED:
            return None
        rec = self.policy.agent(fp)
        if rec is None:
            return None
        return self.grants.active(str(rec["agent_id"]), target, capability)

    def open_window_via_grant(self, fp: str, target: str, timeout: float | None = None) -> bool:
        """grant 有效但内存窗口未开 → 透明重取密（BW 仍是唯一持密方，授权≠缓存）。
        返回窗口是否可用。调用方（handlers）先做能力维方法闸，此处只认 grant 存在性。"""
        g = self.grant_lookup(fp, target, "readonly")
        if g is None:
            return False
        self.grants.touch(g["id"])
        cfg = self.policy.target(target) or {}
        item_ref = cfg.get("bw_item") or target
        self._start_async_fetch(fp.lower(), target, item_ref)
        return self.wait_for_window(fp, target, timeout)

    # --- ad-hoc 钉扎（2026-12-21） ---
    def _adapter(self):
        from .bw_adapter import get_adapter
        return get_adapter()

    def _finalize_adhoc(self, p: PendingApproval) -> None:
        """ad-hoc 批准钉扎：解析最终别名 → 注册 ephemeral 绑定。

        item_ref/upstream 已在 request_adhoc 请求时钉扎（2026-12-21 所有者纠正流程：
        检索在 agent 侧完成、对话中由用户确认，批准页只承担确认）——此处仅做
        别名防撞解析与注册。幂等按 cid 记录。"""
        if p.cid in self._finalized:
            return
        if p.mode != "adhoc":
            return
        if not p.item_ref or not p.upstream:
            raise ApprovalError("ad-hoc 绑定缺少条目/upstream（内部不一致，拒绝批准）")
        final = self._resolve_alias(p)
        p.target = final
        p.alias = final
        auth_cfg = {"type": p.auth_type}
        if p.auth_type == "session_login" and p.content_type:
            auth_cfg["content_type"] = p.content_type
        for k in ("login_path", "login_body", "session", "inject"):
            if p.auth_extra.get(k):
                auth_cfg[k] = p.auth_extra[k]
        cfg = {"upstream": p.upstream, "auth": auth_cfg,
               "bw_item": p.item_ref, "_adhoc": True}
        self.policy.register_adhoc(p.agent_fp.lower(), final, cfg)
        self._finalized.add(p.cid)

    def _alias_taken(self, alias: str, p: PendingApproval) -> bool:
        """别名占用判定：持久注册表已有 → 占；ad-hoc 已被他人/他条目占 → 占。
        同 agent 重批同条目（bw_item 相同）视为可覆盖。"""
        if self.policy.has_file_target(alias):
            return True
        rec = self.policy.adhoc_binding(alias)
        if rec is None:
            return False
        return not (rec["fp"] == p.agent_fp.lower()
                    and (rec["cfg"].get("bw_item") or "") == p.item_ref)

    def _resolve_alias(self, p: PendingApproval) -> str:
        base = sanitize_alias(p.alias or p.item_name) or f"adhoc-{p.cid[:8]}"
        cand = base
        n = 0
        while self._alias_taken(cand, p) and n < 5:
            n += 1
            cand = f"{base[:56]}-{p.cid[:4]}{n}"
        if self._alias_taken(cand, p):
            cand = f"adhoc-{p.cid[:12]}"
        return cand

    def close_window(self, fp: str, target: str) -> bool:
        """管理侧吊销 ad-hoc 绑定用：清除 (fp,target) 内存窗口。返回是否确有窗口。"""
        key = ((fp or "").lower(), target)
        with self._lock:
            return self._window.pop(key, None) is not None

    def close_windows_for(self, fp: str) -> int:
        """kill switch/吊销联动：清除该 fp 的全部内存窗口（吊销即断）。"""
        fp = (fp or "").lower()
        with self._lock:
            keys = [k for k in self._window if k[0] == fp]
            for k in keys:
                self._window.pop(k, None)
        return len(keys)

    def close_all_windows(self) -> int:
        """kill switch：清除全部内存窗口（应急断网语义——含非 grant 通道窗口）。"""
        with self._lock:
            n = len(self._window)
            self._window.clear()
        return n

    # --- 内部 ---
    def _get(self, cid: str):
        self._sweep()
        p = self._pending.get(cid)
        if p is not None:
            return p
        rec = self._terminal.get(cid)
        return rec[0] if rec else None

    def _record_terminal(self, cid: str, p: PendingApproval) -> None:
        """终态迁移（调用方持锁）：从 _pending 移入 _terminal，保留期由调用方 _sweep 清理。"""
        self._pending.pop(cid, None)
        self._terminal[cid] = (p, time.time())

    def _sweep(self):
        """过期 pending → expired 并入终态保留；超保留期终态记录清理（调用方持锁）。"""
        now = time.time()
        for cid, p in list(self._pending.items()):
            if p.status == "pending" and now > p.expires:
                p.status = "expired"
                self.audit.log("approval_expired", agent_fp=p.agent_fp[:16], target=p.target, cid=cid)
                self._record_terminal(cid, p)
            elif p.status in ("denied", "failed"):
                self._pending.pop(cid, None)  # 安全网：终态记录一律走 _terminal
        for cid, (_p, ts) in list(self._terminal.items()):
            if now - ts > config.TERMINAL_RETENTION:
                self._terminal.pop(cid, None)
