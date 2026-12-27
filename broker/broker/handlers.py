"""业务核心：身份→策略→批准→取密→注入窗口。agent_server 与测试共用。"""
import asyncio
import time
import uuid

from . import __version__, config
from . import search as search_mod
from .approval import ApprovalError, ApprovalManager
from .audit import Audit
from .bw_adapter import BwError, get_adapter
from .enroll import EnrollmentError, EnrollmentManager
from .errors import ErrorCode
from .policy import Policy, PolicyError

BOOT_ID = uuid.uuid4().hex[:12]   # 本次进程启动标识（diagnostics 用；重启即变）
BOOT_TS = time.time()


class WindowMissing(Exception):
    """批准后内存窗口未开/已过期 → 409（提示先走批准流程）。"""


class RateLimited(Exception):
    pass


class Core:
    def __init__(self):
        self.policy = Policy()
        self.audit = Audit()
        from .webauthn_svc import WebAuthnService
        self.webauthn = WebAuthnService()
        self.approval = ApprovalManager(self.policy, self.audit, self.webauthn)
        self.enroll = EnrollmentManager(self.policy, self.audit, self.webauthn)
        self.adapter = get_adapter()

    # --- 身份 ---
    def whoami(self, fp: str) -> dict:
        rec = self.policy.require_agent(fp)
        return {
            "name": rec.get("name", "?"),
            "agent_id": rec.get("agent_id", ""),
            "fingerprint": fp,
            "allowed_targets": rec.get("allowed_targets", []),
            "known_targets": sorted(self.policy.targets().keys()),
            "adhoc_targets": self.policy.adhoc_aliases(fp),  # 本 agent 的 ad-hoc 内存绑定（重启即失）
        }

    # --- 批准流程 ---
    def request_approval(self, fp: str, target: str, reason: str,
                         capability: str = "", purpose: str = "") -> dict:
        p = self.approval.request(fp, target, reason,  # PolicyError 由此抛出（默认拒绝）
                                  capability=capability, purpose=purpose)
        out = {
            **p.to_public(),
            "approval_url": f"https://{config.PUBLIC_HOST}:{config.BROWSER_PORT}/approve/{p.cid}",
        }
        if p.reused:  # 幂等语义（批 A-2）：同 (fp,target) 已有 pending → 同一 cid
            out["idempotent_reused"] = True
        return out

    def request_adhoc_approval(self, fp: str, item_ref: str = "",
                                 upstream: str = "", alias: str = "", auth: str = "basic",
                                 content_type: str = "", auth_extra=None,
                                 reason: str = "", capability: str = "",
                                 purpose: str = "") -> dict:
        """ad-hoc 批准请求（2026-12-21 所有者流程修正）：item_ref 必填——agent 先经
        vault/search 检索、在对话中向所有者确认候选后再发起。所有者的 WebAuthn 批准即门禁。"""
        p = self.approval.request_adhoc(fp, item_ref=item_ref,
                                          upstream=upstream, alias=alias, auth_type=auth,
                                          content_type=content_type, auth_extra=auth_extra,
                                          reason=reason, capability=capability, purpose=purpose)
        out = {
            **p.to_public(),
            "approval_url": f"https://{config.PUBLIC_HOST}:{config.BROWSER_PORT}/approve/{p.cid}",
        }
        if p.reused:
            out["idempotent_reused"] = True
        return out

    def vault_search(self, fp: str, q: str, limit: int = 10) -> dict:
        """vault 模糊检索（ad-hoc 配套）：仅元数据（名称/域名/username），密码永不出 adapter。

        开放面（所有者确认）：所有已注册 agent；全局开关 VAULT_SEARCH；限速共用 agent 配额。"""
        self.policy.require_agent(fp)  # 未注册 → 403（身份锚点）
        if not config.VAULT_SEARCH:
            raise PolicyError(503, "vault 检索已被管理员关闭（VAULT_SEARCH=0）",
                              ErrorCode.SEARCH_DISABLED)
        if not self.policy.rate_ok(fp):
            self.audit.log("rate_limited", agent_fp=fp[:16], target="vault_search")
            raise RateLimited("限速：超过每分钟配额")
        q = (q or "").strip()[:200]
        items = self.adapter.list_items()  # BwError → agent_server 分类 503（PASS_COLD/ADAPTER_ERROR）
        results = search_mod.candidates_for_page(q, items, limit)
        self.audit.log("vault_search", agent_fp=fp[:16],
                       agent=self.policy.agent_name(fp), q=q[:80], count=len(results))
        return {"query": q, "count": len(results), "results": results,
                "note": "" if q else "空查询不枚举全库——请提供至少 1 个关键词"}

    def approval_status(self, fp: str, cid: str) -> dict:
        try:
            p = self.approval.status(fp, cid)
            return p.to_public()
        except ApprovalError:
            # 记录不存在/不属于该 agent：不区分细节，防探测
            return {"cid": cid, "status": "not_found"}

    async def wait_approval(self, fp: str, cid: str, timeout: float) -> dict:
        """长轮询（批 A-4）：等到终态（approved/denied/expired/failed/not_found）或超时。
        取代 agent 手写盲轮询循环；0.5s 粒度对人工批准 UX 足够。"""
        self.policy.require_agent(fp)  # 未注册 → 403（不浪费等待）
        timeout = max(0.0, min(timeout, float(config.APPROVAL_TTL) + 600.0))
        t0 = time.monotonic()
        last: dict = {}
        while True:
            st = self.approval_status(fp, cid)
            status = st.get("status")
            if status != "pending":
                return {**st, "waited_ms": int((time.monotonic() - t0) * 1000), "timed_out": False}
            last = st
            if time.monotonic() - t0 >= timeout:
                return {**last, "waited_ms": int((time.monotonic() - t0) * 1000), "timed_out": True}
            await asyncio.sleep(0.5)

    def diagnostics(self, fp: str | None) -> dict:
        """自描述健康端点（批 A-5）：结构信息，无 per-agent 秘密；未注册证书 403（路由层强制）。"""
        rec = self.policy.require_agent(fp or "")
        adapter_state: dict = {"mode": config.BW_ADAPTER}
        try:
            adapter_state.update(self.adapter.status())
        except BwError as e:
            adapter_state["error"] = str(e)[:120]
        guard = getattr(self, "admin_guard", None)  # register_admin_routes 接线（批 A-8）
        return {
            "version": __version__,
            "boot_id": BOOT_ID,
            "uptime_s": int(time.time() - BOOT_TS),
            "adapter": adapter_state,
            "approvals": self.approval.stats(),
            "store_ready": guard.store_ready if guard else None,
            "limits": {"approval_ttl": config.APPROVAL_TTL,
                       "terminal_retention": config.TERMINAL_RETENTION,
                       "cred_window": config.CRED_WINDOW,
                       "rate_per_min": int((rec or {}).get("rate_per_min", config.RATE_PER_MIN_DEFAULT))},
        }

    def audit_query(self, fp: str, limit: int = 100) -> dict:
        """审计查询（批 A-6）：自限定——只返回调用者自己 agent_fp 前缀的记录。只读。"""
        import json
        self.policy.require_agent(fp)  # 未注册 → 403
        limit = max(1, min(int(limit), 1000))
        prefix = fp[:16]
        entries: list = []
        try:
            with open(self.audit._path, "r", encoding="utf-8") as f:  # noqa: SLF001——同包兄弟模块，只读
                data = f.read()
        except OSError:
            data = ""
        if data:
            for line in data.splitlines()[-20000:]:
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if str(rec.get("agent_fp", "")) == prefix:
                    entries.append(rec)
        entries = entries[-limit:]
        return {"self_fp": prefix, "count": len(entries), "entries": entries}

    def verify_assertion_and_open(self, cid: str, credential, grant_opts=None) -> dict:
        return self.approval.verify_and_open_window(cid, credential, grant_opts=grant_opts)

    def deny(self, cid: str, by: str = "page") -> None:
        self.approval.deny(cid, by=by)

    # --- proxy 注入（方案 B：明文只在 broker 内存 → 上游请求头） ---
    async def proxy_call(self, fp: str, target: str, method: str, path: str,
                         query: str, headers: list, body: bytes):
        from .proxy import forward, UpstreamError

        rec = self.policy.require_agent(fp)          # 未注册 → PolicyError 403
        if not self.policy.rate_ok(fp):
            self.audit.log("rate_limited", agent_fp=fp[:16], target=target)
            raise RateLimited("限速：超过每分钟配额")
        cfg = self.policy.target(target)
        if cfg is None:
            raise PolicyError(404, f"目标未注册: {target}", ErrorCode.TARGET_NOT_FOUND)
        # ad-hoc 绑定即授权（2026-12-21 所有者决定：批准即门禁）：本 agent 自己的
        # ephemeral 绑定视同 allowed；他人绑定/持久 target 仍走原白名单语义
        if target not in rec.get("allowed_targets", []) and not self.policy.adhoc_owned(fp, target):
            self.audit.log("proxy_denied_policy", agent_fp=fp[:16], agent=rec.get("name"), target=target)
            raise PolicyError(403, f"agent 无权访问目标: {target}", ErrorCode.TARGET_FORBIDDEN)

        window = self.approval.window(fp.lower(), target)
        waited = False
        if window is None and self.approval.is_fetching(fp.lower(), target):
            # 方案1：后台取密进行中 → 等待完成（至多 FETCH_WAIT 秒），而非立即 409
            waited = True
            await asyncio.to_thread(self.approval.wait_for_window, fp.lower(), target)
            window = self.approval.window(fp.lower(), target)
        # 能力维方法闸（M1）：只要有活跃 grant 就无条件执行——不论内存窗口是否已开。
        # 批准页契约是能力授权；活窗口不得成为绕过通道（2026-12-24 生产实锤：
        # 闸曾只在 window=None 分支生效，批准后的活窗口让 readonly 档 POST 直通）。
        # GET/HEAD/OPTIONS→readonly 档，其余方法→write 档；不覆盖 → 403 CAPABILITY_EXCEEDED。
        g_any = None
        if config.GRANT_ENABLED:
            from .grants import covers
            g_any = self.approval.grant_lookup(fp, target, "readonly")
            if g_any is not None:
                required = ("readonly" if (method or "GET").upper()
                            in ("GET", "HEAD", "OPTIONS") else "write")
                if not covers(g_any["capability"], required):
                    self.audit.log("grant_capability_exceeded", agent_fp=fp[:16],
                                   agent=rec.get("name"), target=target,
                                   grant_capability=g_any["capability"], required=required)
                    raise PolicyError(
                        403, f"活跃授权能力（{g_any['capability']}）不含本次操作"
                              f"（HTTP {method} 需 {required} 档）：重新发起批准并声明更高意图",
                        ErrorCode.CAPABILITY_EXCEEDED)
        if window is None and config.GRANT_ENABLED and g_any is not None:
            # Grant 通道（M1）：持久授权存活 → 透明重取密，TTL 内免重批。
            self.audit.log("grant_auto_fetch", agent_fp=fp[:16], agent=rec.get("name"),
                           target=target, grant_id=g_any["id"][:16],
                           capability=g_any["capability"])
            await asyncio.to_thread(self.approval.open_window_via_grant, fp.lower(), target)
            window = self.approval.window(fp.lower(), target)
        if window is None:
            self.audit.log("proxy_window_missing", agent_fp=fp[:16], agent=rec.get("name"), target=target)
            suffix = "（后台取密未在限时内完成，请稍后重试）" if waited else ""
            raise WindowMissing(f"批准窗口未开或已过期（该目标 trust_ttl={self.approval.trust_ttl(target)}s）：先完成批准流程{suffix}")
        user, password = window
        self.approval.touch_window(fp.lower(), target)  # 方案2：滚动续期——查询间隔<trust_ttl 即免重批

        try:
            status, resp_headers, resp_body = await forward(cfg, method, path, query,
                                                            headers, body, user, password,
                                                            target=target, audit=self.audit)
        except UpstreamError as e:
            self.audit.log("proxy_upstream_error", agent_fp=fp[:16], agent=rec.get("name"),
                           target=target, detail=str(e)[:200])
            raise
        self.audit.log("proxy_call", agent_fp=fp[:16], agent=rec.get("name"),
                       target=target, upstream_status=status)
        return status, resp_headers, resp_body

    async def secret_delivery(self, fp: str, target: str) -> dict:
        """本地取密通道（2026-12-23 所有者决定：浏览器登录能力，密码零 LLM 上下文）。

        授权语义与 proxy_call 完全一致——批准即门禁：窗口只在所有者 WebAuthn 验签
        通过后开启，按 (fp, target) 键控、trust_ttl 滚动续期。交付=「使用权」的最强
        形态：明文经 mTLS → 客户端进程内存 → stdin 管道 → 浏览器表单，全程不进
        LLM 上下文（客户端契约：仅 bw_fill.sh 等本地管道消费；绝不由 agent 直接
        运行入对话）。审计只记元数据，绝不记密值。"""
        rec = self.policy.require_agent(fp)          # 未注册 → PolicyError 403
        if not config.VAULT_SECRET_DELIVERY:
            raise PolicyError(503, "本地取密通道已被管理员关闭（VAULT_SECRET_DELIVERY=0）",
                              ErrorCode.SECRET_DELIVERY_DISABLED)
        if not self.policy.rate_ok(fp):
            self.audit.log("rate_limited", agent_fp=fp[:16], target=target, via="secret")
            raise RateLimited("限速：超过每分钟配额")
        window = self.approval.window(fp.lower(), target)
        waited = False
        if window is None and self.approval.is_fetching(fp.lower(), target):
            # 同 proxy_call：后台取密进行中 → 等待完成而非立即 409
            t0 = time.monotonic()
            waited = True
            await asyncio.to_thread(self.approval.wait_for_window, fp.lower(), target)
            window = self.approval.window(fp.lower(), target)
        if window is None and config.GRANT_ENABLED:
            # Grant 通道（M1）：活跃授权存在即放行（能力维方法闸只适用于 /proxy——
            # 取密通道由 grant 存在性×TTL×吊销门控，明文交付语义与能力枚举正交）
            g_any = self.approval.grant_lookup(fp, target, "readonly")
            if g_any is not None:
                self.audit.log("grant_auto_fetch", agent_fp=fp[:16], agent=rec.get("name"),
                               target=target, grant_id=g_any["id"][:16],
                               capability=g_any["capability"], via="secret")
                await asyncio.to_thread(self.approval.open_window_via_grant, fp.lower(), target)
                window = self.approval.window(fp.lower(), target)
        if window is None:
            self.audit.log("secret_window_missing", agent_fp=fp[:16], agent=rec.get("name"),
                            target=target)
            suffix = "（后台取密未在限时内完成，请稍后重试）" if waited else ""
            raise WindowMissing(
                f"批准窗口未开或已过期（该目标 trust_ttl={self.approval.trust_ttl(target)}s）："
                f"先完成批准流程{suffix}")
        user, password = window
        self.approval.touch_window(fp.lower(), target)  # 滚动续期：与 proxy 共享窗口语义
        # 目的地钉扎随密交付（2026-12-23 补强）：客户端注入器据此强制 origin 校验，
        # fail-closed——无钉扎信息即拒绝注入。origin 是元数据非秘密（批准页同样展示）。
        cfg_t = self.policy.target(target) or {}
        pinned = search_mod.origin_of(str(cfg_t.get("upstream") or ""))
        audit_kwargs = {"agent_fp": fp[:16], "agent": rec.get("name"), "target": target,
                        "origin": pinned}
        if waited:
            audit_kwargs["waited_ms"] = int((time.monotonic() - t0) * 1000)
        self.audit.log("secret_delivered", **audit_kwargs)  # 密值永不入审计
        return {"target": target, "username": user, "password": password,
                "pinned_origin": pinned,
                "window_seconds": self.approval.trust_ttl(target),
                "note": "明文仅供本地管道消费（bw_fill.sh/bw_secret.sh 管道源）；"
                        "注入器强制 --url origin==pinned_origin，绝不回显入对话"}
