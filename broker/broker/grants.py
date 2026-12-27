"""Grant 持久化授权存储（M1，2026-12-24）。

安全模型（详见 docs/security-model.md）：
- grant = {agent_id, target, capability, purpose, ttl} 五元组，SQLite 持久化
  ——容器重启不丢（修复内存态 trust 窗口「重启即失」硬伤）
- 绝对过期（expires_at 落盘），默认不滚动续期；use_count/last_used_at 仅审计
- 能力维硬比对矩阵 _COVERS：readonly ⊇ write ⊇ admin 链式覆盖，export 独立
  （批量导出永不被动覆盖——最小权限，导出须显式批准）
- 用途维（purpose）规范化后精确存储；M1 为契约/审计字段（使用期不解释裸
  /proxy 调用的用途），P1 策略层实装时段/配额时参与硬比对
- 撤销：superseded（新批准顶替）/ manual / kill_switch，revoked 即时生效
  （active() 查询过滤 revoked=0 AND expires_at>now——fail-closed）

凭证明文永不入此存储——这里只有授权元数据。
"""
import secrets
import sqlite3
import time
import unicodedata

from . import config

# 能力维枚举（wire 格式用 ASCII 稳定键；中文标签供 UI）
CAPABILITIES = ("readonly", "write", "admin", "export")
CAPABILITY_LABELS = {
    "readonly": "只读查看",
    "write": "日常写入",
    "admin": "管理类操作",
    "export": "批量导出",
}

# 能力覆盖矩阵（硬比对权威源）：_COVERS[请求档] = 能满足该请求的授权档集合。
# covers(grant_cap, requested) ⇔ grant_cap ∈ _COVERS[requested]。
# readonly 请求最宽（任何活跃 grant 都含只读权）；export 请求最严
# （只有 export grant 能满足——批量导出永不被动覆盖，须显式批准）。
_COVERS = {
    "readonly": frozenset(CAPABILITIES),
    "write": frozenset({"write", "admin"}),
    "admin": frozenset({"admin"}),
    "export": frozenset({"export"}),
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS grants (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL,
    target      TEXT NOT NULL,
    capability  TEXT NOT NULL,
    purpose     TEXT NOT NULL DEFAULT '',
    ttl_seconds INTEGER NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    last_used_at REAL,
    use_count   INTEGER NOT NULL DEFAULT 0,
    revoked     INTEGER NOT NULL DEFAULT 0,
    revoked_at  REAL,
    revoke_reason TEXT,
    source_cid  TEXT
);
CREATE INDEX IF NOT EXISTS idx_grants_lookup
    ON grants(agent_id, target, revoked, expires_at);
"""

PURPOSE_MAX_LEN = 200


def normalize_capability(s) -> str:
    """能力维规范化：小写 ASCII 枚举。非法/未知 → ValueError（调用方转 400）。"""
    c = str(s or "").strip().lower()
    if c not in _COVERS:
        raise ValueError(f"未知 capability: {s!r}（支持 {'/'.join(CAPABILITIES)}）")
    return c


def normalize_purpose(s) -> str:
    """用途维规范化：NFKC + casefold + 空白折叠（精确比对前的唯一权威规范化）。"""
    s = unicodedata.normalize("NFKC", str(s or ""))
    s = " ".join(s.split())
    return s.casefold()[:PURPOSE_MAX_LEN]


def covers(grant_capability: str, requested: str) -> bool:
    """grant 能力是否覆盖请求能力（硬比对唯一入口）：grant_cap ∈ _COVERS[requested]。"""
    try:
        return grant_capability in _COVERS[requested]
    except KeyError:
        return False


class GrantStore:
    """每操作一连接（低频、免跨线程共享）；WAL 提升读写并发稳健性。"""

    def __init__(self, db_path=None):
        self._path = db_path if db_path is not None else config.GRANTS_DB

    def _conn(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._path), timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(_SCHEMA)
        return conn

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict:
        return {k: row[k] for k in row.keys()}

    def upsert(self, agent_id: str, target: str, capability: str, purpose,
               ttl_seconds, source_cid: str = "") -> dict:
        """创建/顶替 grant：同 (agent_id,target) 的既有活跃 grant 立即 revoked
        （superseded）——一次批准只有一份有效授权，语义可预测。ttl 服务端钳制
        (0, GRANT_MAX_TTL]（用户可设短不可设超上限）。返回新 grant dict。"""
        if not agent_id or not target:
            raise ValueError("agent_id/target 必填")
        cap = normalize_capability(capability)
        ttl = int(ttl_seconds)
        if ttl <= 0:
            ttl = config.GRANT_DEFAULT_TTL
        ttl = min(ttl, config.GRANT_MAX_TTL)
        now = time.time()
        gid = secrets.token_hex(12)
        with self._conn() as conn, conn:
            conn.execute(
                "UPDATE grants SET revoked=1, revoked_at=?, revoke_reason='superseded' "
                "WHERE agent_id=? AND target=? AND revoked=0",
                (now, agent_id, target))
            conn.execute(
                "INSERT INTO grants (id, agent_id, target, capability, purpose, ttl_seconds,"
                " created_at, expires_at, use_count, revoked, source_cid)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (gid, agent_id, target, cap, normalize_purpose(purpose), ttl,
                 now, now + ttl, 0, 0, source_cid))
            row = conn.execute("SELECT * FROM grants WHERE id=?", (gid,)).fetchone()
        return self._row_to_dict(row)

    def active(self, agent_id: str, target: str, requested_capability: str = "readonly"):
        """命中返回 grant dict（能力覆盖 + 未撤销 + 未过期），否则 None。fail-closed。"""
        if not agent_id or not target:
            return None
        req = normalize_capability(requested_capability)
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM grants WHERE agent_id=? AND target=? AND revoked=0 "
                "AND expires_at>? ORDER BY expires_at DESC",
                (agent_id, target, time.time())).fetchall()
        for r in rows:
            d = self._row_to_dict(r)
            if covers(d["capability"], req):
                return d
        return None

    def touch(self, grant_id: str) -> None:
        """使用计数/最近使用（仅审计语义，不影响过期——绝对过期不滚动）。"""
        with self._conn() as conn, conn:
            conn.execute("UPDATE grants SET use_count=use_count+1, last_used_at=? "
                         "WHERE id=?", (time.time(), grant_id))

    def revoke(self, grant_id: str, reason: str = "manual") -> bool:
        with self._conn() as conn, conn:
            cur = conn.execute(
                "UPDATE grants SET revoked=1, revoked_at=?, revoke_reason=? "
                "WHERE id=? AND revoked=0", (time.time(), reason, grant_id))
            return cur.rowcount > 0

    def revoke_target(self, agent_id: str, target: str, reason: str = "manual") -> int:
        with self._conn() as conn, conn:
            cur = conn.execute(
                "UPDATE grants SET revoked=1, revoked_at=?, revoke_reason=? "
                "WHERE agent_id=? AND target=? AND revoked=0",
                (time.time(), reason, agent_id, target))
            return cur.rowcount

    def revoke_all(self, agent_id: str | None = None, reason: str = "kill_switch") -> int:
        """kill switch：agent_id 为 None → 全库吊销。返回吊销条数。"""
        with self._conn() as conn, conn:
            if agent_id is None:
                cur = conn.execute(
                    "UPDATE grants SET revoked=1, revoked_at=?, revoke_reason=? "
                    "WHERE revoked=0", (time.time(), reason))
            else:
                cur = conn.execute(
                    "UPDATE grants SET revoked=1, revoked_at=?, revoke_reason=? "
                    "WHERE agent_id=? AND revoked=0", (time.time(), reason, agent_id))
            return cur.rowcount

    def list_grants(self, agent_id: str | None = None, include_revoked: bool = False,
                    limit: int = 200) -> list[dict]:
        q = "SELECT * FROM grants"
        cond, args = [], []
        if agent_id is not None:
            cond.append("agent_id=?")
            args.append(agent_id)
        if not include_revoked:
            cond.append("revoked=0")
        if cond:
            q += " WHERE " + " AND ".join(cond)
        q += " ORDER BY created_at DESC LIMIT ?"
        args.append(int(limit))
        with self._conn() as conn:
            return [self._row_to_dict(r) for r in conn.execute(q, args).fetchall()]

    def purge_expired(self, keep: int = 500) -> int:
        """清理过期且已撤销的历史行（保留最近 keep 条活跃/近期记录）。管理维护用。"""
        with self._conn() as conn, conn:
            cur = conn.execute(
                "DELETE FROM grants WHERE id NOT IN ("
                "  SELECT id FROM grants ORDER BY created_at DESC LIMIT ?)", (keep,))
            return cur.rowcount