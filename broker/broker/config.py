"""配置与路径。全部可由环境变量覆盖；数据目录 = 持久卷挂载点。"""
import os
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


# --- 数据根（容器内为 /data，持久卷） ---
DATA = Path(_env("BROKER_DATA", str(Path.home() / ".bitwarden-agent-broker")))

# --- 端口 ---
AGENT_PORT = int(_env("AGENT_PORT", "19443"))        # agent mTLS API（asyncio+h11 自终结 TLS）
BROWSER_PORT = int(_env("BROWSER_PORT", "9443"))     # 浏览器：批准页/WebAuthn 注册/健康检查

# --- WebAuthn ---
PUBLIC_HOST = _env("PUBLIC_HOST", "localhost")
# RP_ID 必须与页面 origin 同域或是其可注册域后缀；不在公共后缀列表（PSL）的域
# 会被浏览器拒绝 rp.id（实测 2026-12-19）→ 用完整主机名，恒等于 origin 主机部分
RP_ID = _env("RP_ID", PUBLIC_HOST)
ORIGIN = f"https://{PUBLIC_HOST}:{BROWSER_PORT}"      # 开发期与生产期恒同（DNS 切换不改 origin）

# --- Bitwarden 适配 ---
BW_ADAPTER = _env("BW_ADAPTER", "mock")               # mock | cli
# BW_MASTER_USER 已删除（2026-12-21 所有者决定）：登录只走 personal API key，不再保留主密码登录回落
BW_PASS_ENTRY = _env("BW_PASS_ENTRY", "bw/master")    # 容器内 pass 条目（主密码来源；仅 unlock 用，API key 替代不了）
# 个人 API 凭证（personal API key，Settings→Security→Keys 生成）：两者齐备则登录走 --apikey（无 2FA 提示）
BW_PASS_CLIENT_ID = _env("BW_PASS_CLIENT_ID", "bw/client_id")
BW_PASS_CLIENT_SECRET = _env("BW_PASS_CLIENT_SECRET", "bw/client_secret")
BW_SESSION_CACHE_TTL = int(_env("BW_SESSION_CACHE_TTL", "600"))  # unlock 成功后跳过 status/sync 的窗口（秒）
BW_SYNC_INTERVAL = int(_env("BW_SYNC_INTERVAL", "900"))           # 两次 bw sync 最小间隔（秒）
# --- 取密提速（2026-12-20）---
FETCH_ASYNC = _env("BW_FETCH_ASYNC", "1") == "1"   # 批准后异步取密：批准页即时响应，后台线程取密入窗
PREWARM = _env("BW_PREWARM", "1") == "1"           # 启动时后台预热（status/unlock/sync/list 全路径跑一遍）
FETCH_WAIT = int(_env("BW_FETCH_WAIT", "45"))       # proxy_call 等待后台取密完成的最大秒数

# --- 管理页（2026-12-21）---
ADMIN_PASS_ENTRY = _env("ADMIN_PASS_ENTRY", "admin/page")   # 管理员密码 pass 条目（GPG 加密）
ADMIN_SESSION_TTL = int(_env("ADMIN_SESSION_TTL", "43200"))  # 会话 cookie 有效期（秒，默认 12h）
ADMIN_MAX_FAILS = int(_env("ADMIN_MAX_FAILS", "5"))           # 连续失败达此数 → 锁定
ADMIN_LOCKOUT_SECONDS = int(_env("ADMIN_LOCKOUT_SECONDS", "900"))  # 锁定时长（秒）
ADMIN_COOKIE_SECURE = _env("ADMIN_COOKIE_SECURE", "1") == "1"      # cookie Secure 标志（生产 https 恒开；测试 http 关）

# --- GPG 口令（方案三，2026-12-21：口令只存所有者脑中，每次容器重启经管理页手输一次）---
GPG_CANARY = DATA / "admin" / "store_canary.gpg"   # 随机字节以新公钥加密：登录/解锁探测锚点，不依赖任何 store 条目存续
GPG_BACKUP_DIR = DATA / "admin" / "backups"          # 轮换备份（bw-home tar + canary prev，各保留最近 5 份）
PASSPHRASE_MIN_LEN = int(_env("PASSPHRASE_MIN_LEN", "10"))
GPG_AGENT_TTL = int(_env("GPG_AGENT_TTL", "31536000"))  # gpg-agent 缓存 TTL ≈1 年（覆盖容器生命周期=「每次重启输一次」语义）

# --- 策略参数 ---
APPROVAL_TTL = int(_env("APPROVAL_TTL", "300"))       # 待批挑战有效期（秒）
TERMINAL_RETENTION = int(_env("TERMINAL_RETENTION", "900"))  # 终态记录保留期（批 A-3：approved/denied/expired/failed 可查询窗口）
CRED_WINDOW = int(_env("CRED_WINDOW", "300"))         # 批准后取回的凭证内存缓存窗口（秒）
MAX_ASSERT_ATTEMPTS = int(_env("MAX_ASSERT_ATTEMPTS", "5"))  # 单挑战验签失败上限
RATE_PER_MIN_DEFAULT = int(_env("RATE_PER_MIN_DEFAULT", "30"))
MAX_BODY = int(_env("MAX_BODY", str(10 * 1024 * 1024)))     # 请求/响应体上限 10MB
UPSTREAM_TIMEOUT = float(_env("UPSTREAM_TIMEOUT", "30"))

# --- Agent 自主入驻（self-enroll）---
ENROLL_DISABLED = _env("ENROLL_DISABLED", "0") == "1"        # 全局开关：置 1 → POST /enroll 回 503（缺省启用）
ENROLL_TTL = int(_env("ENROLL_TTL", "1800"))                 # 待批入驻有效期（秒；与批准页 TTL 同量级）
ENROLL_RATE_PER_MIN = int(_env("ENROLL_RATE_PER_MIN", "10"))  # per-IP 提交限速
ENROLL_STATUS_RATE_PER_MIN = int(_env("ENROLL_STATUS_RATE_PER_MIN", "60"))  # per-IP 轮询限速
ENROLL_MAX_PENDING = int(_env("ENROLL_MAX_PENDING", "8"))      # 全局并发 pending 上限（防代号 flood）
ENROLL_CERT_DAYS = int(_env("ENROLL_CERT_DAYS", "3650"))       # 入驻证书有效期（与 issue-agent 缺省一致）
ENROLL_MIN_CODE_LEN = int(_env("ENROLL_MIN_CODE_LEN", "8"))    # 配对码最短长度（高熵要求；agent 侧生成）
# --- 入驻授权页所有者填写代号（2026-12-26：人类易识别的称呼，展示/审计元数据，非加密身份）---
OWNER_FILE = DATA / "owner.json"                                     # 用户代号档案（所有者填写）
CODENAME_MAX_LEN = int(_env("CODENAME_MAX_LEN", "64"))                # 代号长度上限（服务端强制截短）

# --- Grant 持久化授权（M1，2026-12-24：TTL×能力×用途三元组，服务端硬校验）---
GRANT_ENABLED = _env("GRANT_ENABLED", "1") == "1"          # 全局开关：0 → grant 不创建/不生效（回落纯窗口语义）
GRANT_MAX_TTL = int(_env("GRANT_MAX_TTL", "2592000"))      # 服务端硬上限 30 天（2026-12-24 所有者决策：宽松，上限 30 天）
GRANT_DEFAULT_TTL = int(_env("GRANT_DEFAULT_TTL", "3600")) # 批准页未选择时的缺省 grant TTL（1 小时，保守缺省）

# --- ad-hoc 授权 + vault 模糊检索（2026-12-21 所有者决定：批准即门禁，取消预注册硬门槛）---
VAULT_SEARCH = _env("VAULT_SEARCH", "1") == "1"       # 全局开关：0 → /vault/search 回 SEARCH_DISABLED
# --- 本地取密通道（2026-12-23 所有者决定：浏览器登录能力，密码零 LLM 上下文）---
VAULT_SECRET_DELIVERY = _env("VAULT_SECRET_DELIVERY", "1") == "1"  # 全局开关：0 → /api/v1/secret 回 SECRET_DELIVERY_DISABLED
BW_ITEMS_CACHE_TTL = int(_env("BW_ITEMS_CACHE_TTL", "60"))  # cli 模式 list_items 元数据索引缓存秒数
OLLAMA_EMBED_URL = _env("OLLAMA_EMBED_URL", "")       # 空=语义排序关闭（Phase 2，静默降级到 Phase 1）
OLLAMA_EMBED_MODEL = _env("OLLAMA_EMBED_MODEL", "bge-m3")
EMBED_TIMEOUT = float(_env("EMBED_TIMEOUT", "5"))      # embedding 网络超时秒（任何异常都降级，不影响关键词检索）

# --- 派生路径 ---
CA_DIR = DATA / "ca"
CERTS_DIR = DATA / "certs"
REGISTRY_DIR = DATA / "registry"
WEBAUTHN_FILE = DATA / "webauthn" / "credentials.json"
AUDIT_DIR = DATA / "audit"
BW_HOME = DATA / "bw-home"                 # cli 模式：GNUPGHOME、.password-store、bw CLI 数据
MOCK_VAULT = DATA / "mock-vault.json"
AGENTS_FILE = REGISTRY_DIR / "agents.json"
GRANTS_DB = REGISTRY_DIR / "grants.db"   # Grant 持久化存储（M1）
TARGETS_FILE = REGISTRY_DIR / "targets.json"
SEARCH_ALIASES_FILE = REGISTRY_DIR / "search_aliases.json"   # 中英别名表（亚马逊=amazon…），mtime 热加载，所有者可增补
AGENT_CA_PEM = CA_DIR / "rootCA.pem"       # 客户端证书验证用（=根公钥）
AGENT_CA_KEY = CA_DIR / "rootCA.key"
SERVER_FULL = CERTS_DIR / "server-full.pem"
SERVER_KEY = CERTS_DIR / "server.key"


def ensure_dirs() -> None:
    for d in (DATA, CA_DIR, CERTS_DIR, REGISTRY_DIR, WEBAUTHN_FILE.parent, AUDIT_DIR, BW_HOME, GPG_BACKUP_DIR):
        d.mkdir(parents=True, exist_ok=True)
    try:
        import stat
        for d in (DATA, REGISTRY_DIR, AUDIT_DIR, BW_HOME, GPG_BACKUP_DIR):
            os.chmod(d, 0o700)
    except Exception:
        pass


def load_json(path: Path, default):
    import json
    if not path.exists():
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json_atomic(path: Path, obj) -> None:
    import json, tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
