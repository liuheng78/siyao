"""机器可读错误码（批 A-1，2026-12-21）。

agent 不应对中文散文做模式匹配——所有错误响应除 `error`（人类文案，保留兼容）外，
恒带 `error_code`（固定枚举）与可选 `action`/`retry_after`。枚举即 API 契约，
写入 /api/v1/openapi.json；改名=破坏性变更，须走版本策略。
"""


class ErrorCode:
    # 请求级
    BAD_REQUEST = "BAD_REQUEST"                # 400 缺参数
    INVALID_JSON = "INVALID_JSON"               # 400 请求体非合法 JSON
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"    # 413
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"   # 405
    # 身份/策略
    CLIENT_CERT_REQUIRED = "CLIENT_CERT_REQUIRED"  # 403 mTLS 客户端证书缺失
    AGENT_UNREGISTERED = "AGENT_UNREGISTERED"      # 403 证书未注册（默认拒绝）
    TARGET_NOT_FOUND = "TARGET_NOT_FOUND"           # 404 目标未注册
    TARGET_FORBIDDEN = "TARGET_FORBIDDEN"           # 403 agent 无权访问该目标
    CAPABILITY_EXCEEDED = "CAPABILITY_EXCEEDED"     # 403 grant 能力维不含本次操作（如 readonly grant 发 POST）
    # 批准流程
    APPROVAL_NOT_FOUND = "APPROVAL_NOT_FOUND"       # 404 cid 不存在/不归属
    WINDOW_NOT_OPEN = "WINDOW_NOT_OPEN"             # 409 批准窗口未开或已过期
    RATE_LIMITED = "RATE_LIMITED"                   # 429
    # agent 自主入驻（self-enroll，2026-12-25）
    ENROLL_DISABLED = "ENROLL_DISABLED"             # 503 全局开关 ENROLL_DISABLED=1 时关闭入驻
    ENROLLMENT_NOT_FOUND = "ENROLLMENT_NOT_FOUND"   # 404 eid 不存在/码不符（不区分，防探测）
    ENROLL_DUPLICATE = "ENROLL_DUPLICATE"           # 409 同代号已有 pending 入驻
    # vault 检索（ad-hoc 授权，2026-12-21）
    SEARCH_DISABLED = "SEARCH_DISABLED"             # 503 VAULT_SEARCH=0 全局关闭时
    # 本地取密通道（浏览器登录能力，2026-12-23）
    SECRET_DELIVERY_DISABLED = "SECRET_DELIVERY_DISABLED"  # 503 VAULT_SECRET_DELIVERY=0 全局关闭时
    # 适配器/后端
    PASS_COLD = "PASS_COLD"                     # 503 GPG agent 缓存冷（E10）：headless 取密不可用
    ADAPTER_ERROR = "ADAPTER_ERROR"              # 503 bw/pass 其他故障
    UPSTREAM_ERROR = "UPSTREAM_ERROR"            # 502 上游目标错误
    INTERNAL = "INTERNAL"                         # 500 兜底（细节只进审计）


ALL_CODES = [getattr(ErrorCode, n) for n in dir(ErrorCode) if not n.startswith("_")]

# E10 冷态的自家消息模板子串（bw_adapter/gpg_pass 产生）——只匹配自家模板，不做通用模糊匹配
_COLD_MARKERS = ("pass 取主密码失败", "pass show 超时", "GPG home 未初始化", "口令不正确", "解密失败")


def classify_bw_error(msg: str) -> str:
    """BwError 消息 → PASS_COLD（凭证库冷态，agent 可自愈：管理页激活）或 ADAPTER_ERROR。"""
    m = msg or ""
    if any(k in m for k in _COLD_MARKERS):
        return ErrorCode.PASS_COLD
    return ErrorCode.ADAPTER_ERROR


def err_body(error_code: str, message: str, action: str | None = None,
             retry_after: int | None = None) -> dict:
    """统一错误响应结构。`error` 保留为人类文案（向后兼容既有客户端）。"""
    out = {"error": message, "error_code": error_code}
    if action:
        out["action"] = action
    if retry_after is not None:
        out["retry_after"] = retry_after
    return out


ACTIONS = {
    ErrorCode.AGENT_UNREGISTERED: "联系管理员注册本 agent 的客户端证书（bootstrap 流程）",
    ErrorCode.TARGET_NOT_FOUND: "核对 target/条目名；可用 /api/v1/whoami 查看已知目标，ad-hoc 模式先经 /api/v1/vault/search 检索确认条目再请求",
    ErrorCode.TARGET_FORBIDDEN: "本 agent 证书无权访问该 target；联系管理员调整 allowed_targets，或改用 ad-hoc 批准流程（vault/search 检索→对话确认→item_ref 请求）",
    ErrorCode.CAPABILITY_EXCEEDED: "本次操作超出已批准授权的能力范围（如只读授权下的写操作）；重新发起批准请求并声明正确意图",
    ErrorCode.WINDOW_NOT_OPEN: "先 POST /api/v1/approval/request 并完成人工批准（WebAuthn），再重试",
    ErrorCode.PASS_COLD: "凭证库冷态：请所有者在 broker 管理页输入 GPG 口令激活（登录≡解锁验证）",
    ErrorCode.ADAPTER_ERROR: "适配器故障：查看 /api/v1/diagnostics 或联系管理员",
    ErrorCode.APPROVAL_NOT_FOUND: "cid 不存在、不归属本 agent 或已超过保留期；重新发起 request",
    ErrorCode.RATE_LIMITED: "降低请求频率；等待 retry_after 秒",
    ErrorCode.ENROLL_DISABLED: "agent 自主入驻已被管理员关闭（ENROLL_DISABLED=1）；请使用 issue-agent CLI 灾备通道",
    ErrorCode.ENROLLMENT_NOT_FOUND: "eid 不存在、配对码不符或已超过保留期；agent 重新提交 POST /enroll 生成新 eid+码",
    ErrorCode.ENROLL_DUPLICATE: "该代号已有待批入驻请求——等所有者批准/拒绝后再试；若这不是你发起的，请勿重复提交并告知所有者",
    ErrorCode.SEARCH_DISABLED: "vault 模糊检索已被管理员关闭（VAULT_SEARCH=0）；请所有者直接在批准页选择条目，或使用已注册 target",
    ErrorCode.SECRET_DELIVERY_DISABLED: "本地取密通道已被管理员关闭（VAULT_SECRET_DELIVERY=0）；HTTP 注入类任务改用 /proxy/<target> 仍可用",
}