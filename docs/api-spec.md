# Broker API 契约（v0.1）

两个监听口，职责分离：

- **19443 agent mTLS API**（asyncio + h11 自终结 TLS，`CERT_REQUIRED`）：身份 = 客户端证书 SHA-256 指纹。未注册证书 → TLS 层放行、应用层一律 403（审计留痕）。
- **9443 浏览器口**（uvicorn HTTPS，无客户端证书）：批准页、WebAuthn 注册、健康检查、CA 下载。origin 恒为 `https://siyao.example.com:9443`（开发期指向本机，部署后指向部署主机，origin 字符串不变）。

## Agent mTLS API（:19443）

所有响应 `Content-Type: application/json`。**错误体恒为 `{error: 人类文案, error_code: 固定枚举, action?: 指引, retry_after?: 秒}`**（批 A：agent 按 `error_code` 分支，勿匹配中文文案）。权威在线文档：`GET /api/v1/openapi.json`（OpenAPI 3.1，未注册证书可读；源码 `broker/openapi_spec.py`）。

### GET /api/v1/whoami
200：
```json
{"name": "smoke", "fingerprint": "<sha256-hex>", "allowed_targets": ["demo"], "known_targets": ["demo"]}
```
未注册证书 → 403。

### POST /api/v1/approval/request
请求体 `{"target": "<目标名>", "reason": "<agent 自述理由，broker 标注为不可信>"}`。

200：
```json
{"cid": "...", "status": "pending", "target": "demo", "agent": "smoke",
 "agent_fp": "<fp前16位>", "created": "...", "expires_in": 299,
 "challenge_sha256": "...", "approval_url": "https://siyao.example.com:9443/approve/<cid>"}
```
**幂等（批 A）**：同 (agent, target) 已有未过期 pending → 返回同一 cid + `idempotent_reused:true`，TTL 不滚动。重试安全。
错误：未注册 agent → 403 `AGENT_UNREGISTERED`；目标未注册 → 404 `TARGET_NOT_FOUND`；agent 无权访问目标 → 403 `TARGET_FORBIDDEN`。

**ad-hoc 形态（2026-12-21，批准即门禁；流程同日所有者修正）**：请求体改用 `{"item_ref"(必填), "upstream"?, "alias"?, "auth": "basic|session_login" 或 {"type","content_type":"form"} 对象, "reason"?}`。条目检索在 agent 侧完成（POST /api/v1/vault/search → 对话中列候选给所有者选择确认），**批准页无检索**；item_ref 请求时即校验（不存在 → 404 `TARGET_NOT_FOUND`；条目无 URI 且未提供 upstream → 400）。不查 targets.json/allowed_targets——所有者 WebAuthn 批准即门禁，agent 证书仍须注册。200 响应追加 `mode:"adhoc"`、`alias`、`item_name`、`upstream`（session_login+form 时另有 `content_type`）。幂等键为 (fp, item_ref)。批准后绑定为内存 ephemeral target：目的地钉扎精确 origin，管理页可吊销/晋升持久。

**content_type=form（2026-12-22，calibre-web 实证）**：Flask 表单登录（CSRF 隐藏域+session cookie）用 `auth={"type":"session_login","content_type":"form"}`——broker 先 GET 登录页收割隐藏域与会话 cookie 再表单 POST（浏览器忠实），会话默认 setcookie 提取+cookie 注入；显式 session/inject 规格仍优先。basic+form → 400；auth 对象未知字段 → 400。

### POST /api/v1/vault/search（2026-12-21）
vault 模糊检索，请求体 `{"q": "<关键词>", "limit": 10}`。仅返回元数据（`results[{ref, name, hosts, username, has_password, score}]`）——密码与 secure note 内容永不出 broker。空查询回空结果（防整库枚举）。门禁：未注册 agent → 403；`VAULT_SEARCH=0` → 503 `SEARCH_DISABLED`；共用 agent 限速配额。排序：名称全等>前缀>子串>token 重叠>域名匹配，中英别名表（registry/search_aliases.json，热加载）+ 可选 bge-m3 语义重排（env `OLLAMA_EMBED_URL`，未配置=关闭）。

### GET /api/v1/approval/<cid>
200：同 request 响应字段（无 approval_url）；记录不存在或不属于该 agent → `{"cid": "...", "status": "not_found"}`（不区分细节，防探测）。终态记录（approved/denied/expired/failed）保留 `TERMINAL_RETENTION`（默认 900s，env 可配）——可区分「已批准」与「链接无效」。

### GET /api/v1/approval/<cid>/wait?timeout=N（批 A）
长轮询等待终态：0.5s 粒度挂起，timeout 上限 `APPROVAL_TTL+600`。200 追加 `waited_ms`、`timed_out`（true 时 status 仍为 pending）。取代客户端盲轮询。

### GET /api/v1/diagnostics（批 A）
只读诊断：`{version, boot_id, uptime_s, adapter:{mode,lastSync,status,…}, approvals:{pending,…}, store_ready, limits:{…}}`。排障第一入口；未注册证书也可读（不含秘密值）。

### GET /api/v1/audit?limit=N（批 A）
审计只读查询，**按调用方证书指纹自限定**（只返回本 agent 自己的记录，归因闭环），上限 1000。未注册证书 → 403。

### ANY /proxy/<target>[/<path>][?query]
前提：该 (agent, target) 的批准窗口已开（验签成功后 `CRED_WINDOW` 秒内）。broker 服务端注入认证头后转发上游；客户端自带的 Authorization/Cookie/hop-by-hop 头一律剥离。

- 窗口未开/过期 → 409
- 限速超配额 → 429
- 上游错误 → 502
- 策略拒绝（未注册/无权限）→ 403/404

上游响应状态码原样透传；响应中 connection/transfer-encoding/content-length/content-encoding 头剥离（body 已解码）。

## 浏览器口（:9443）

### /admin（管理页，批 A 起含激活状态指示器）

所有者专用：GPG 口令管理（set/update/**unlock=probe 语义暖机**，不签发会话不轮换）、BW 登录/API key、会话管理。`POST /admin/api/unlock` 错误口令计入共享锁定计数（与 login 同一 fails）。运维细节见 [operations.md](operations.md)。

### GET /health
`{"ok": true, "version": "...", "registered_credentials": N}`

### GET /ca.crt
下载根 CA PEM（agent 侧 mTLS 信任锚）。

### GET /approve/<cid>
HTML 批准页。权威字段（agent 名、指纹、目标、BW 条目、挑战哈希）broker 侧渲染；agent 自述理由单独区块标注"不可信文本"。页内 JS 调 `navigator.credentials.get()` 完成生物识别，POST 到 verify。

### POST /approve/<cid>/verify
请求体 `{"credential": <navigator.credentials.get() 产物 JSON>}`。
200 `{"ok": true, "window_seconds": <该目标真实 trust_ttl>}`；验签失败/记录无效 → 403。验签失败次数超 `MAX_ASSERT_ATTEMPTS` → 记录作废。

### POST /approve/<cid>/deny
200 `{"ok": true}`；记录不存在 → 404。

> ad-hoc 批准页**无页内检索**（2026-12-21 所有者流程修正）：检索由 agent 经 POST /api/v1/vault/search 完成，候选在对话中呈给所有者确认后才以精确 item_ref 发起批准请求；批准页只读展示条目/钉扎目的地/注入方式。

### POST /approve/<cid>/begin-registration ｜ /approve/<cid>/finish-registration
passkey 注册（2026-12-20 UX 整合后绑定待批挑战 cid，替代旧 reg_token 独立注册页）。begin 返回 `{ok, state, options}`（publicKey options 直供 `navigator.credentials.create`）；finish 请求体 `{"credential": ..., "state": "..."}`，设备标签由服务端从 User-Agent 派生（零用户输入）。200 `{"ok": true, "label": "...", "cred_id16": "..."}`。仅当 cid 处于 pending 时可用（404 否则）。

## 入驻契约（2026-12-26 身份模型：agent_id 由 broker 分配）

**标识符由权威方分配且全局唯一**：agent 不发送任何自报名（body 中即便携带 `agent_id` 字段也被服务端忽略）；注册表键、证书 CN（`agent-{id}`）、审计 agent 字段一律用分配的 `ag-`+8hex。mTLS 认证锚点仍是证书指纹——id 只是注册表分组标签，对既有证书零迁移。

### POST /enroll
请求体 `{"csr_pem": "<PEM CSR>", "code": "<配对码，agent 生成>"}`。200 `{"ok": true, "eid": "...", "agent_id": "ag-xxxxxxxx", "status": "pending", "enroll_url": "...", "expires_in": N, "note": "..."}`。
错误：同 pub_fp 已有 pending → 409 `ENROLL_DUPLICATE`；CSR 非法/自签校验失败 → 400；per-IP 限速与全局 pending 上限（`ENROLL_MAX_PENDING`）→ 429 `RATE_LIMITED`+retry_after。pending 纯内存（TTL=`ENROLL_TTL`，重启即失——agent 重提交即可）。

### GET /enroll/<eid>
公开授权页：展示 broker 分配的 agent_id、身份模型说明 chip（「标识符由 broker 分配（全局唯一）；请比对配对码」）、所有者填写的两代号（owner/agent codename，仅展示/审计元数据）。页内 JS 走 begin/finish-registration（镜像端点同 /approve/* 语义）+ `navigator.credentials.get()` 批准。

### POST /enroll/<eid>/verify
请求体 `{"credential": <assertion JSON>, "owner_codename"?: str, "agent_codename"?: str}`。成功 → 签证书（CN=`agent-{分配id}`）→ **必落新档案**（键=分配 id，无同名追加分支；revoked 旧档案不受影响、结构上不可能冒名搭车）。验签失败累计 5 次 → 记录作废。

### GET /enroll/<eid>/status?code=<配对码>
agent 轮询（一次性领取语义）：pending → `{status, expires_in}`；approved → `{status:"approved", agent_id, owner_codename, agent_codename, cert_pem, ca_pem}`（领取后标记 delivered，再查返回终态）；denied/delivered → 终态。错码/未知 eid 统一 404 `ENROLLMENT_NOT_FOUND`（防探测）。

### POST /enroll/<eid>/deny
所有者拒绝 → 200 终态；记录不存在 → 404。

## 审计（data/audit/audit.log，append-only JSONL）

事件：`approval_request`、`approval_request_idempotent_reuse`（批 A）、`approval_verified`、`approval_denied`、`approval_expired`、`assertion_verify_fail`、`bw_fetch_fail`、`proxy_call`、`proxy_denied_policy`、`proxy_window_missing`、`proxy_upstream_error`、`rate_limited`、`cred_window_expired`、`agent_unregistered_cert`、`tls_no_client_cert`、`policy_denied`、`internal_error`；2026-12-21 增：`adhoc_request`、`adhoc_request_idempotent_reuse`、`adhoc_grant_created`、`adhoc_revoked`、`adhoc_promoted`、`vault_search`；2026-12-26 增（入驻链路）：`enroll_submit`、`enroll_approved`、`enroll_denied`、`enroll_rejected`、`enroll_code_mismatch`、`enroll_delivered`、`enroll_verify_failed`。

不变量：任何事件都不含密码值（字段名含 password/pass/secret/authorization/credential/assertion 一律 `<redacted>`；assertion 只在内存，从不落盘）。

## 注册表（data/registry/，热更新按 mtime）

- `agents.json`（v2，2026-12-26 起）：`{"version": N, "agents": {"<agent_id>": {"name", "fps": [<sha256-hex>...], "allowed_targets": [...], "rate_per_min": N, "revoked"?: bool, "codename"?, "enrolled_at"?, "enrolled_via"?}}}`——键=broker 分配 id（入驻制 `ag-`+8hex，或所有者 issue-agent CLI 指定的权威名）；`fps` 为数组（一档案多密钥轮换）；认证按指纹查档案
- `targets.json`：`<目标名>: {"upstream": "https://...", "auth": {"type": "basic|bearer|header", ...}, "bw_item": "<BW条目UUID或名称>"}`

默认拒绝：两个注册表都为空时一切请求被拒。