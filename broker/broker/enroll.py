"""Agent 自主入驻（self-enroll，2026-12-25）：agent 主动发起的身份登记。


流程：agent 本地生成密钥对+高熵配对码 → POST /enroll（CSR+码）→
broker **分配唯一 agent_id**（ag-+8hex，所有者原则 2026-12-26：标识符由权威方
分配，不由 agent 自报）并挂起 pending（纯内存，TTL=ENROLL_TTL）→ 所有者授权页
核对配对码、填写友好代号 → passkey 验签批准 → CA 签 CSR（CN=分配 id）、
agents.json v2 落档案 → agent 凭码轮询一次性领取证书+CA。

信任分层（所有者决策）：配对码解决 Q1（请求的 agent 是它——码只走 agent↔所有者
对话信道）；批准动作同时背书 Q2（ca.pem 随交付到达 agent 主机，成为其验证
broker 服务端证书的信任锚）。两层共用「所有者验码」这一次人肉动作。

安全不变量：
- 配对码明文永不入审计（只记 sha256 前缀）；比较用 hmac.compare_digest
- 未知 eid 与错码不区分（统一 ENROLLMENT_NOT_FOUND，防探测）
- agent_id 一律 broker 分配（ag-+8hex 唯一），自报名不入契约——冒名搭车
  在结构上不可能；revoked 复活防护因此无需入驻侧检查（新 id 必为新档案）
- CSR 自签名校验（is_signature_valid）；证书 CN=服务端分配的 agent_id，
  CSR subject 自报不采用
"""
import collections
import datetime
import hashlib
import hmac
import secrets
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import ca as ca_mod
from . import config
from .errors import ErrorCode


class EnrollmentError(Exception):
    def __init__(self, code: int, message: str, error_code: str | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.error_code = error_code or ""


class Enrollment:
    """一条待批/终态入驻记录。code 明文只存内存（授权页要展示给所有者比对）。"""

    __slots__ = ("eid", "agent_id", "code", "csr_pem", "pub_fp", "ip",
                 "created", "expires", "status", "challenge", "cert_pem", "fail_count",
                 "delivered", "owner_codename", "agent_codename")

    def __init__(self, eid: str, agent_id: str, code: str, csr_pem: bytes,
                 pub_fp: str, ip: str, ttl: int):
        self.eid = eid
        self.agent_id = agent_id
        self.code = code
        self.csr_pem = csr_pem
        self.pub_fp = pub_fp
        self.ip = ip
        self.created = time.time()
        self.expires = self.created + ttl
        self.status = "pending"          # pending | approved | denied | expired | failed
        self.challenge = secrets.token_bytes(32)   # WebAuthn 批准验签挑战
        self.cert_pem: bytes | None = None         # approve 后填充
        self.fail_count = 0
        self.delivered = False            # 证书一次性交付判据
        self.owner_codename = ""          # 所有者填写的用户代号（展示/审计元数据，非加密身份）
        self.agent_codename = ""          # 所有者填写的 agent 代号（友好别名，非加密身份）

    @property
    def expired(self) -> bool:
        return time.time() >= self.expires

    def public_view(self) -> dict:
        return {"eid": self.eid, "agent_id": self.agent_id, "status": self.status,
                "expires_in": max(0, int(self.expires - time.time())),
                "pub_fp": self.pub_fp, "ip": self.ip}


class EnrollmentManager:
    """pending/终态全内存（与 ApprovalManager 同设计语义：重启即失，agent 重提交）。"""

    def __init__(self, policy, audit, webauthn_svc):
        self.policy = policy
        self.audit = audit
        self._webauthn = webauthn_svc
        self._lock = threading.Lock()
        self._pending: dict[str, Enrollment] = {}
        self._terminal: dict[str, tuple[Enrollment, float]] = {}  # eid -> (rec, 进入终态时刻)
        self._rate_submit: dict[str, collections.deque] = {}
        self._rate_status: dict[str, collections.deque] = {}

    # --- 限速（per-IP 滑动窗口；提交与轮询分槽） ---
    def _rate_ok(self, d: dict, ip: str, limit: int) -> bool:
        if limit <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            dq = d.setdefault(ip, collections.deque())
            while dq and now - dq[0] > 60.0:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True

    def submit(self, csr_pem: bytes, code: str, ip: str) -> Enrollment:
        """agent 提交登记。校验顺序：开关→码→CSR→限速→分配 id→查重→容量。

        agent_id 不由客户端提供——服务端分配唯一 ag-* id（所有者原则 2026-12-26：
        标识符由权威方分配且唯一，不由 agent 自报）。"""
        if config.ENROLL_DISABLED:
            raise EnrollmentError(503, "agent 自主入驻已被管理员关闭（ENROLL_DISABLED=1）",
                                 ErrorCode.ENROLL_DISABLED)
        code = (code or "").strip()
        if not (config.ENROLL_MIN_CODE_LEN <= len(code) <= 64):
            raise EnrollmentError(400, f"配对码长度须为 {config.ENROLL_MIN_CODE_LEN}–64 字符",
                                 ErrorCode.BAD_REQUEST)
        csr_pem = csr_pem or b""
        try:
            csr = x509.load_pem_x509_csr(csr_pem)
            if not csr.is_signature_valid:   # cryptography ≥42：属性而非方法
                raise EnrollmentError(400, "CSR 自签名校验失败", ErrorCode.BAD_REQUEST)
        except EnrollmentError:
            raise
        except Exception:
            raise EnrollmentError(400, "CSR 解析失败（须为 PEM 格式 CertificateSigningRequest）",
                                 ErrorCode.BAD_REQUEST)
        if not self._rate_ok(self._rate_submit, ip, config.ENROLL_RATE_PER_MIN):
            self.audit.log("enroll_rejected", reason="rate_limited", ip=ip)
            raise EnrollmentError(429, "提交过于频繁，请稍后再试", ErrorCode.RATE_LIMITED)

        eid = secrets.token_urlsafe(16)
        pub_fp = self._pub_fp(csr)
        aid = self._assign_id()
        rec = Enrollment(eid, aid, code, csr_pem, pub_fp, ip or "unknown", config.ENROLL_TTL)
        self._sweep()   # 锁外调用（_sweep 自持锁，勿嵌套——threading.Lock 不可重入）
        with self._lock:
            while any(r.agent_id == aid for r in self._pending.values()):
                aid = "ag-" + secrets.token_hex(4)
                rec.agent_id = aid
            dup = next((p for p in self._pending.values() if p.pub_fp == pub_fp), None)
            if dup is not None:
                raise EnrollmentError(409, "该公钥已有待批入驻请求（等所有者批准/拒绝后再试）",
                                     ErrorCode.ENROLL_DUPLICATE)
            if len(self._pending) >= config.ENROLL_MAX_PENDING:
                raise EnrollmentError(429, f"待批入驻已达上限（{config.ENROLL_MAX_PENDING}），请稍后再试",
                                     ErrorCode.RATE_LIMITED)
            self._pending[eid] = rec
        self.audit.log("enroll_submit", agent_fp="", agent=aid, ip=ip or "unknown",
                       code_sha256=hashlib.sha256(code.encode()).hexdigest()[:16],
                       pub_fp=pub_fp, eid=eid)
        return rec

    def get_for_page(self, eid: str):
        """授权页/状态查询入口：存在即返回（含终态，页面渲染终态卡片）。"""
        self._sweep()
        with self._lock:
            rec = self._pending.get(eid)
            if rec is not None:
                return rec
            t = self._terminal.get(eid)
            return t[0] if t else None

    def check_code(self, eid: str, code: str, ip: str):
        """agent 轮询：eid+码核验。错码/未知 eid 统一 ENROLLMENT_NOT_FOUND（防探测）。"""
        rec = self.get_for_page(eid)
        if rec is None or not hmac.compare_digest(rec.code, (code or "").strip()):
            if rec is not None:
                self.audit.log("enroll_code_mismatch", agent=rec.agent_id, ip=ip or "unknown",
                               eid=eid)
            return None
        return rec

    def status_view(self, eid: str, code: str, ip: str) -> dict:
        """agent 轮询语义：pending→倒计时；approved→一次性交付证书+CA；denied/delivered→终态。"""
        if not self._rate_ok(self._rate_status, ip, config.ENROLL_STATUS_RATE_PER_MIN):
            raise EnrollmentError(429, "轮询过于频繁（建议间隔 3–5 秒）", ErrorCode.RATE_LIMITED)
        rec = self.check_code(eid, code, ip)
        if rec is None:
            raise EnrollmentError(404, "入驻请求不存在、配对码不符或已过期",
                                 ErrorCode.ENROLLMENT_NOT_FOUND)
        if rec.status == "pending":
            return {"status": "pending", "expires_in": max(0, int(rec.expires - time.time()))}
        if rec.status == "denied":
            return {"status": "denied"}
        if rec.status == "approved":
            return self._deliver(rec)
        return {"status": rec.status}

    def _deliver(self, rec: Enrollment) -> dict:
        """一次性交付：cert_pem + ca_pem（Q2 信任锚随交付到达 agent 主机）。"""
        with self._lock:
            if rec.status != "approved" or rec.cert_pem is None:
                raise EnrollmentError(404, "入驻请求不存在或已过期", ErrorCode.ENROLLMENT_NOT_FOUND)
            if rec.delivered:
                return {"status": "delivered"}
            rec.delivered = True
        ca_pem = b""
        if config.AGENT_CA_PEM.exists():
            ca_pem = config.AGENT_CA_PEM.read_bytes()
        self.audit.log("enroll_delivered", agent=rec.agent_id, eid=rec.eid, ip=rec.ip)
        # 所有者填写的代号随交付回传——落实「把用户代号与 agent 代号告知 agent」
        return {"status": "approved", "agent_id": rec.agent_id,
                "owner_codename": rec.owner_codename,
                "agent_codename": rec.agent_codename,
                "cert_pem": rec.cert_pem.decode(), "ca_pem": ca_pem.decode()}

    def approve(self, eid: str, credential, codenames: dict | None = None) -> Enrollment:
        """所有者 passkey 批准：WebAuthn 验签 → 签证书 → agents.json v2 落档案。

        codenames（所有者授权页填写的友好代号，2026-12-26）：{owner_codename, agent_codename}。
        仅展示/审计元数据，不参与加密身份；空值=不记录（向后兼容）。"""
        rec = self._require_pending(eid)
        try:
            self._webauthn.verify_assertion(rec.challenge, credential)
        except Exception as e:
            with self._lock:
                rec.fail_count += 1
                if rec.fail_count >= 5:
                    rec.status = "failed"
                    self._to_terminal(rec)
            self.audit.log("enroll_verify_failed", agent=rec.agent_id, eid=eid,
                           detail=f"{type(e).__name__}: {e}"[:200])
            raise EnrollmentError(403, f"passkey 验签失败（{rec.fail_count}/5）：{str(e)[:160]}",
                                 ErrorCode.APPROVAL_NOT_FOUND)
        # 所有者填写的友好代号（验签通过后才采信——批准动作即背书；仅展示/审计元数据，非加密身份）
        cn = codenames or {}
        rec.owner_codename = _norm_codename(cn.get("owner_codename"))
        rec.agent_codename = _norm_codename(cn.get("agent_codename"))
        # revoked 复活防护无需入驻侧检查：agent_id 由 broker 分配且全局唯一，
        # 批准必落新档案（不复用既有键）——旧档案吊销状态不受新入驻影响。
        cert_pem = ca_mod.sign_csr_pem(rec.csr_pem, rec.agent_id,
                                        days=config.ENROLL_CERT_DAYS)
        cert = x509.load_pem_x509_certificate(cert_pem)
        fp = ca_mod.cert_fingerprint_hex(cert)
        self._register_agent(rec.agent_id, fp, codename=rec.agent_codename)
        if rec.owner_codename:
            self._save_owner_codename(rec.owner_codename)
        rec.cert_pem = cert_pem
        with self._lock:
            rec.status = "approved"
            self._to_terminal(rec)
        self.audit.log("enroll_approved", agent=rec.agent_id, eid=eid, fp=fp, by="page",
                       owner_codename=rec.owner_codename, agent_codename=rec.agent_codename)
        return rec

    def deny(self, eid: str, by: str = "page") -> Enrollment:
        rec = self._require_pending(eid)
        with self._lock:
            rec.status = "denied"
            self._to_terminal(rec)
        self.audit.log("enroll_denied", agent=rec.agent_id, eid=eid, by=by)
        return rec

    def pending_list(self) -> list[dict]:
        """管理页/排障用：全部 pending（含配对码明文——仅管理员会话可见）。"""
        self._sweep()
        with self._lock:
            return [r.public_view() | {"code": r.code}
                    for r in sorted(self._pending.values(), key=lambda r: r.created)]

    # --- 内部 ---
    def _require_pending(self, eid: str) -> Enrollment:
        rec = self.get_for_page(eid)
        if rec is None or rec.status != "pending":
            raise EnrollmentError(404, "无待批入驻请求或已结束", ErrorCode.ENROLLMENT_NOT_FOUND)
        return rec

    def _register_agent(self, agent_id: str, fp: str, codename: str = "") -> None:
        """agents.json v2：批准必落**新档案**（键=broker 分配的唯一 ag-* id）。

        2026-12-26 起无「同名追加指纹」分支——自报名入不了契约，冒名搭车在
        结构上不可能；密钥轮换=重新入驻获新 id，旧档案由所有者在管理页显式吊销。
        codename（所有者填写的友好代号）：非空时写入档案，仅展示/审计元数据。"""
        from .policy import agents_doc_to_v2
        doc = agents_doc_to_v2(config.load_json(config.AGENTS_FILE, {}))
        now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        entry = {"name": agent_id, "fps": [fp],
                 "allowed_targets": [],
                 "rate_per_min": config.RATE_PER_MIN_DEFAULT,
                 "enrolled_via": "self-enroll", "enrolled_at": now}
        if codename:
            entry["codename"] = codename
        doc["agents"][agent_id] = entry
        self.policy.set_agents(doc)

    def _assign_id(self) -> str:
        """broker 分配唯一 agent id：ag-+8 位小写 hex（32 bit 随机）。

        对注册表既有键去重（碰撞概率≈0，循环校验兜底）；pending 内碰撞由
        submit() 持锁复查。前缀固定便于审计 grep 与注册表治理辨认来源。"""
        try:
            from .policy import agents_doc_to_v2
            existing = set(agents_doc_to_v2(config.load_json(config.AGENTS_FILE, {}))["agents"])
        except Exception:
            existing = set()
        while True:
            aid = "ag-" + secrets.token_hex(4)
            if aid not in existing:
                return aid

    def _save_owner_codename(self, codename: str) -> None:
        """所有者填写的用户代号 → data/owner.json（单 owner 档案；多次以最新为准）。"""
        doc = config.load_json(config.OWNER_FILE, {})
        doc["codename"] = codename
        doc["updated"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        config.save_json_atomic(config.OWNER_FILE, doc)

    def _to_terminal(self, rec: Enrollment) -> None:
        self._pending.pop(rec.eid, None)
        self._terminal[rec.eid] = (rec, time.time())

    def _sweep(self) -> None:
        now = time.time()
        with self._lock:
            for eid in [e for e, r in self._pending.items() if r.expired]:
                r = self._pending.pop(eid)
                r.status = "expired"
                self._terminal[eid] = (r, now)
            for eid in [e for e, (_, t) in self._terminal.items()
                        if now - t > config.TERMINAL_RETENTION]:
                self._terminal.pop(eid, None)

    @staticmethod
    def _pub_fp(csr) -> str:
        der = csr.public_key().public_bytes(serialization.Encoding.DER,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        return hashlib.sha256(der).hexdigest()


def _norm_codename(value) -> str:
    """所有者填写代号的归一：strip + 截断到 CODENAME_MAX_LEN；空/None → ""。

    代号是人类易识别的称呼（展示/审计元数据），非加密身份——不做字符集限制，
    只限长度（服务端强制截短，同 purpose 短语语义）。"""
    s = str(value or "").strip()
    return s[:config.CODENAME_MAX_LEN] if s else ""