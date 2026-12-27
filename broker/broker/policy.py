"""策略引擎：默认拒绝。agent 注册表（证书指纹→允许目标）× 目标注册表 × 限速。

身份数据模型 v2（M1，2026-12-24）：agents.json 主键从证书指纹改为 agent_id，
证书指纹降级为可轮换属性（fps 列表）——per-agent 证书与证书轮换的前提。
v1（fp 平铺键控）继续可读（双格式归一，行为与 v1 完全一致：agent_id=fp），
写入路径（issue-agent/管理页）一律产出 v2。归一化在加载期完成，调用方
（agent(fp)/require_agent(fp)）签名不变、无感迁移。
"""
import base64
import collections
import re
import threading
import time
from pathlib import Path

from . import config
from .errors import ErrorCode


class PolicyError(Exception):
    def __init__(self, code: int, message: str, error_code: str | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.error_code = error_code or ""


def sanitize_agent_id(s: str) -> str:
    """agent 名/hint → 合法 agent_id：小写，[a-z0-9._-]，≤64。空/非法 → ""。"""
    s = (s or "").strip().lower()
    s = re.sub(r"[^a-z0-9._-]+", "-", s).strip("-.")
    return s[:64]


def agents_doc_to_v2(obj) -> dict:
    """任意格式的 agents.json → v2 文档 {version:2, agents:{agent_id:rec}}。

    v1（fp 平铺键控）：每个 fp 键归一为 agent_id=fp、fps=[fp] 的独立档案；
    v2：原样规范化（补缺省字段）。同名 v1 条目不自动合并（迁移工具可做）。"""
    if isinstance(obj, dict) and obj.get("version") == 2 and isinstance(obj.get("agents"), dict):
        agents = {}
        for aid, rec in obj["agents"].items():
            rec = dict(rec) if isinstance(rec, dict) else {}
            rec.setdefault("name", aid)
            fps = rec.get("fps")
            rec["fps"] = [str(f).lower() for f in fps] if isinstance(fps, list) and fps else []
            agents[str(aid)] = rec
        return {"version": 2, "agents": agents}
    # v1 平铺：{fp: {name, allowed_targets, rate_per_min}}
    agents = {}
    if isinstance(obj, dict):
        for fp, rec in obj.items():
            fp = str(fp).lower()
            rec = dict(rec) if isinstance(rec, dict) else {}
            aid = sanitize_agent_id(rec.get("name") or "") or fp
            # v1 身份锚即指纹本身：agent_id 用 fp（唯一、稳定），name 保留展示
            agents[fp] = {"name": rec.get("name") or aid, "fps": [fp],
                          "allowed_targets": rec.get("allowed_targets", []),
                          "rate_per_min": rec.get("rate_per_min",
                                                  config.RATE_PER_MIN_DEFAULT)}
    return {"version": 2, "agents": agents}


class Policy:
    """agents.json / targets.json 每次访问按 mtime 重载（热更新，无缓存陈旧问题）。"""

    def __init__(self):
        self._agents_mtime: float = -1.0
        self._targets_mtime: float = -1.0
        self._by_id: dict[str, dict] = {}      # agent_id -> 档案（v2 归一后，含 revoked）
        self._fp_index: dict[str, str] = {}    # fp(小写) -> agent_id（revoked 档案不入索引→默认拒绝）
        self._targets: dict = {}
        self._rate: dict[str, collections.deque] = {}
        self._lock = threading.Lock()
        # ad-hoc 内存绑定（2026-12-21 所有者决定：批准即门禁）：alias -> {"fp":…, "cfg":…}
        # 容器重启即失——比静默写盘安全；管理页可查看/吊销/晋升为持久 target。
        self._adhoc: dict[str, dict] = {}

    # --- 注册表加载 ---
    def _maybe_reload(self):
        am = self._mtime(config.AGENTS_FILE)
        if am != self._agents_mtime:
            self._agents_mtime = am
            doc = agents_doc_to_v2(config.load_json(config.AGENTS_FILE, {}))
            by_id: dict[str, dict] = {}
            fp_index: dict[str, str] = {}
            for aid in sorted(doc["agents"]):  # 排序→重复 fp 归属确定性（先者优先）
                rec = doc["agents"][aid]
                by_id[aid] = rec
                if rec.get("revoked"):
                    continue  # 吊销档案：不入索引 = 默认拒绝（事实 CRL 语义）
                for fp in rec.get("fps") or []:
                    fp_index.setdefault(fp, aid)
            self._by_id = by_id
            self._fp_index = fp_index
        tm = self._mtime(config.TARGETS_FILE)
        if tm != self._targets_mtime:
            self._targets_mtime = tm
            self._targets = config.load_json(config.TARGETS_FILE, {})

    @staticmethod
    def _mtime(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    # --- 查询 ---
    def agent(self, fingerprint_hex: str):
        """fp → 档案（含 agent_id 注入）；未注册/已吊销 → None（默认拒绝）。"""
        self._maybe_reload()
        aid = self._fp_index.get((fingerprint_hex or "").lower())
        if aid is None:
            return None
        rec = self._by_id.get(aid)
        if rec is None:
            return None
        out = dict(rec)
        out.setdefault("agent_id", aid)
        return out

    def agent_by_id(self, agent_id: str):
        """agent_id → 档案副本（管理页/治理用；revoked 档案也返回并带标记）。"""
        self._maybe_reload()
        rec = self._by_id.get(agent_id)
        return dict(rec, agent_id=agent_id) if rec is not None else None

    def list_agents(self) -> list[dict]:
        """全部已注册档案（管理页 KYA 身份列表前身）：含 revoked 标记与 fps。"""
        self._maybe_reload()
        return [dict(rec, agent_id=aid) for aid, rec in sorted(self._by_id.items())]

    def agent_name(self, fingerprint_hex: str) -> str:
        rec = self.agent(fingerprint_hex)
        return rec["name"] if rec else "(未注册)"

    def target(self, name: str):
        self._maybe_reload()
        t = self._targets.get(name)
        if t is not None:
            return t
        with self._lock:
            rec = self._adhoc.get(name)
        return rec["cfg"] if rec else None

    def has_file_target(self, name: str) -> bool:
        """只看持久注册表（targets.json），不含 ad-hoc 内存绑定——alias 防撞用。"""
        self._maybe_reload()
        return name in self._targets

    # --- ad-hoc 内存绑定（批准即门禁；重启即失，管理页可晋升为持久） ---
    def register_adhoc(self, fp: str, alias: str, cfg: dict) -> None:
        with self._lock:
            self._adhoc[alias] = {"fp": (fp or "").lower(), "cfg": cfg,
                                  "created": time.time()}

    def revoke_adhoc(self, alias: str) -> bool:
        with self._lock:
            return self._adhoc.pop(alias, None) is not None

    def adhoc_owned(self, fp: str, alias: str) -> bool:
        """该 agent 是否拥有此 ad-hoc 绑定（proxy_call 的 allowed_targets 旁路判据）。"""
        with self._lock:
            rec = self._adhoc.get(alias)
        return rec is not None and rec["fp"] == (fp or "").lower()

    def adhoc_binding(self, alias: str):
        """返回 {"fp":…, "cfg":…, "created":…} 或 None。"""
        with self._lock:
            rec = self._adhoc.get(alias)
            return {"fp": rec["fp"], "cfg": rec["cfg"], "created": rec["created"]} if rec else None

    def adhoc_aliases(self, fp: str | None = None) -> list[str]:
        with self._lock:
            items = list(self._adhoc.items())
        if fp:
            fpl = fp.lower()
            items = [(a, r) for a, r in items if r["fp"] == fpl]
        return sorted(a for a, _ in items)

    def list_adhoc(self) -> list[dict]:
        """管理页用：全部 ad-hoc 绑定（含 fp 全量——仅管理员会话可见）。"""
        with self._lock:
            return [{"alias": a, "fp": r["fp"], "cfg": r["cfg"], "created": r["created"]}
                    for a, r in sorted(self._adhoc.items())]

    def targets(self):
        self._maybe_reload()
        return dict(self._targets)

    def require_agent(self, fingerprint_hex: str) -> dict:
        rec = self.agent(fingerprint_hex)
        if rec is None:
            raise PolicyError(403, "agent 证书未注册（默认拒绝）", ErrorCode.AGENT_UNREGISTERED)
        return rec

    def require_target_allowed(self, fingerprint_hex: str, target: str) -> dict:
        rec = self.require_agent(fingerprint_hex)
        cfg = self.target(target)
        if cfg is None:
            raise PolicyError(404, f"目标未注册: {target}", ErrorCode.TARGET_NOT_FOUND)
        allowed = rec.get("allowed_targets", [])
        if target not in allowed:
            raise PolicyError(403, f"agent 无权访问目标: {target}", ErrorCode.TARGET_FORBIDDEN)
        return cfg

    def rate_ok(self, fingerprint_hex: str) -> bool:
        rec = self.agent(fingerprint_hex or "")
        limit = int(rec.get("rate_per_min", config.RATE_PER_MIN_DEFAULT)) if rec else 0
        if limit <= 0:
            return False  # 未注册 agent 不限速也无意义：直接拒（调用方先 require_agent）
        now = time.monotonic()
        with self._lock:
            dq = self._rate.setdefault(fingerprint_hex.lower(), collections.deque())
            while dq and now - dq[0] > 60.0:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True

    # --- 写入（onboarding/bootstrap 用） ---
    def set_agents(self, obj: dict) -> None:
        config.save_json_atomic(config.AGENTS_FILE, obj)
        self._agents_mtime = -1.0

    def set_targets(self, obj: dict) -> None:
        config.save_json_atomic(config.TARGETS_FILE, obj)
        self._targets_mtime = -1.0


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)
