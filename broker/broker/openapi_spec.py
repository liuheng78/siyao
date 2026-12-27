"""Agent API 的 OpenAPI 3.1 文档（批 A-7，2026-12-21）。

agent_server 为原生 asyncio+h11（非 FastAPI），文档手写于此、经
GET /api/v1/openapi.json 暴露（未注册证书也可读——纯文档无秘密）。
契约变更纪律：error_code 枚举与端点语义的破坏性变更须同步本文件并升版本。
"""
from . import config
from .errors import ALL_CODES


def build_spec() -> dict:
    server = f"https://{config.PUBLIC_HOST}:{config.AGENT_PORT}"
    codes = sorted(ALL_CODES)
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "siyao agent API",
            "version": "0.1.0",
            "description": (
                "AI agent 凭证授权代理。身份=mTLS 客户端证书指纹（应用层注册表默认拒绝）。\n\n"
                "**批准状态机**：pending → approved | denied | expired | failed。\n"
                "- pending→approved：所有者在批准页完成 WebAuthn 生物识别验签\n"
                "- pending→denied：所有者在批准页点拒绝\n"
                "- pending→expired：超过 APPROVAL_TTL（默认 "
                f"{config.APPROVAL_TTL}s）无人处理\n"
                "- pending→failed：验签失败超 MAX_ASSERT_ATTEMPTS 次\n"
                "终态记录保留 TERMINAL_RETENTION（默认 "
                f"{config.TERMINAL_RETENTION}s）后清除；status/wait 在保留期内可查到真实终态。\n\n"
                "**TTL 语义**：APPROVAL_TTL=待批挑战有效期（从 request 时刻起算）。"
                "trust_ttl=批准后的凭证内存窗口：每次 proxy 命中窗口即滚动续期（touch_window），"
                "查询间隔 < trust_ttl 即免重批；闲置超过 trust_ttl → 窗口过期 → 需重新批准。\n\n"
                "**幂等**：同 (agent, target) 已有未过期 pending 时，重复 request 返回同一 cid "
                "并带 idempotent_reused=true；不重置 TTL。\n\n"
                "**等待批准**：优先用 GET /api/v1/approval/{{cid}}/wait 长轮询（服务端挂起），"
                "不要手写盲轮询循环。\n\n"
                "**错误契约**：所有非 2xx 响应恒为 "
                "{{error: 人类文案, error_code: 固定枚举, action?: 指引, retry_after?: 秒}}。"
                "客户端应分支 error_code，勿匹配 error 文案。枚举：" + ", ".join(codes)
            ),
        },
        "servers": [{"url": server}],
        "security": [{"clientCert": []}],
        "paths": {
            "/api/v1/openapi.json": {
                "get": {"summary": "本文档", "responses": {"200": {"description": "OpenAPI 3.1 JSON"}}},
            },
            "/api/v1/whoami": {
                "get": {"summary": "本证书身份：name/指纹/allowed_targets/known_targets",
                        "responses": {"200": {"description": "ok"}, "403": {"description": "AGENT_UNREGISTERED"}}},
            },
            "/api/v1/approval/request": {
                "post": {
                    "summary": "发起取密批准请求。两种形态：预注册模式 {target}；ad-hoc 模式 {item_ref}（必填；2026-12-21 所有者流程修正：检索在 agent 侧完成、对话中确认后发起）",
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object",
                        "properties": {
                            "target": {"type": "string", "description": "预注册模式：targets.json 中的目标名"},
                            "item_ref": {"type": "string", "description": "ad-hoc 模式（必填）：精确条目引用（UUID 或名称）；先经 /api/v1/vault/search 检索并由用户确认候选"},
                            "upstream": {"type": "string", "description": "ad-hoc 模式：钉扎的 origin（可省略，从条目 URI 自动推导）"},
                            "alias": {"type": "string", "description": "ad-hoc 模式：提议的绑定别名（省略则由条目名派生）"},
                            "auth": {"oneOf": [
                                {"type": "string", "enum": ["basic", "session_login"]},
                                {"type": "object", "additionalProperties": False,
                                 "properties": {
                                     "type": {"type": "string", "enum": ["basic", "session_login"]},
                                     "content_type": {"type": "string", "enum": ["json", "form"],
                                                     "description": "登录体编码；form=浏览器忠实表单登录（CSRF/隐藏域预取+cookie 会话），仅 session_login 有意义"}}},
                            ], "description": "ad-hoc 注入方式：字符串或 {type, content_type} 对象，默认 basic"},
                            "reason": {"type": "string", "maxLength": 500},
                        },
                    }}}},
                    "responses": {
                        "200": {"description": "{cid, status, target, agent, agent_fp, created, expires_in, approval_url[, mode:adhoc, alias, item_name, upstream][, idempotent_reused]}"},
                        "400": {"description": "BAD_REQUEST / INVALID_JSON"},
                        "403": {"description": "AGENT_UNREGISTERED / TARGET_FORBIDDEN"},
                        "404": {"description": "TARGET_NOT_FOUND（预注册模式）"},
                        "429": {"description": "RATE_LIMITED（retry_after）"},
                    },
                },
            },
            "/api/v1/vault/search": {
                "post": {
                    "summary": "vault 模糊检索（ad-hoc 配套；只返回元数据，密码永不出 broker）。空查询不枚举全库。",
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object",
                        "properties": {"q": {"type": "string", "maxLength": 200},
                                        "limit": {"type": "integer", "default": 10, "maximum": 50}},
                    }}}},
                    "responses": {
                        "200": {"description": "{query, count, results[{ref, name, hosts, username, has_password, score}], note?}"},
                        "403": {"description": "AGENT_UNREGISTERED"},
                        "503": {"description": "SEARCH_DISABLED（VAULT_SEARCH=0）/ PASS_COLD / ADAPTER_ERROR"},
                        "429": {"description": "RATE_LIMITED"},
                    },
                },
            },
            "/api/v1/secret": {
                "post": {
                    "summary": ("本地取密通道（2026-12-23，浏览器登录能力）。批准即门禁：仅当该 (agent, target) "
                                "的 WebAuthn 批准窗口存活时返回明文凭证；每次交付审计 secret_delivered（只记元数据）。"
                                "**客户端硬规则**：响应明文仅供本地管道消费（bw_fill.sh→浏览器表单注入），"
                                "绝不回显入 LLM 对话上下文。"),
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object",
                        "required": ["target"],
                        "properties": {"target": {"type": "string",
                                                   "description": "批准后的绑定别名（ad-hoc alias）或预注册目标名；whoami 可查"},},
                    }}}},
                    "responses": {
                        "200": {"description": "{target, username, password, pinned_origin, window_seconds, note}——含明文，仅管道消费；pinned_origin 为批准时钉扎的 origin，客户端注入器强制 --url origin 一致（fail-closed）"},
                        "400": {"description": "BAD_REQUEST（缺 target）/ INVALID_JSON"},
                        "403": {"description": "AGENT_UNREGISTERED"},
                        "409": {"description": "WINDOW_NOT_OPEN：先走批准流程"},
                        "503": {"description": "SECRET_DELIVERY_DISABLED（VAULT_SECRET_DELIVERY=0）/ PASS_COLD / ADAPTER_ERROR"},
                        "429": {"description": "RATE_LIMITED"},
                    },
                },
            },
            "/api/v1/approval/{cid}": {
                "get": {"summary": "查询批准状态", "parameters": [{"name": "cid", "in": "path", "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "{cid, status: pending|approved|denied|expired|failed|not_found}"}}},
            },
            "/api/v1/approval/{cid}/wait": {
                "get": {"summary": "长轮询直到终态或超时（取代盲轮询）",
                        "parameters": [{"name": "cid", "in": "path", "schema": {"type": "string"}},
                                        {"name": "timeout", "in": "query", "schema": {"type": "number", "default": config.APPROVAL_TTL}}],
                        "responses": {"200": {"description": "{cid, status, waited_ms, timed_out}"}}},
            },
            "/api/v1/diagnostics": {
                "get": {"summary": "自描述健康：boot_id/uptime/adapter 状态/批准与窗口计数/store_ready",
                        "responses": {"200": {"description": "结构信息，无秘密"}, "403": {"description": "AGENT_UNREGISTERED"}}},
            },
            "/api/v1/audit": {
                "get": {"summary": "审计查询（自限定：仅本 agent 记录；只读）",
                        "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "default": 100, "maximum": 1000}}],
                        "responses": {"200": {"description": "{self_fp, count, entries[]}"}}},
            },
            "/proxy/{target}/{path}": {
                "get": {"summary": "凭证注入代理（上游请求自动带 Basic 认证；明文永不出 broker）",
                        "parameters": [{"name": "target", "in": "path", "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "上游响应透传"},
                                        "409": {"description": "WINDOW_NOT_OPEN：先走批准流程"},
                                        "503": {"description": "PASS_COLD（GPG 冷态，需所有者激活）/ ADAPTER_ERROR"}}},
                "post": {"summary": "同 GET（任意上游方法透传）", "responses": {"200": {"description": "上游响应透传"}}},
            },
        },
        "components": {"schemas": {"Error": {
            "type": "object",
            "required": ["error", "error_code"],
            "properties": {
                "error": {"type": "string", "description": "人类可读文案（勿据此分支）"},
                "error_code": {"type": "string", "enum": codes},
                "action": {"type": "string", "description": "机器可执行的修复指引"},
                "retry_after": {"type": "integer", "description": "建议等待秒数（429 等）"},
            },
        }}}}