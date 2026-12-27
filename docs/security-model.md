# 安全模型

## 核心问题

AI agent 需要上游服务凭证，但凭证一旦进入模型上下文就等于泄漏（提示注入、日志、遥测、会话历史都可能留存）。本项目的全部设计围绕一条硬边界：

> **明文凭证只存在于 broker 进程内存，生命周期止于批准窗口；不进 LLM 上下文、不落盘、不回传 agent。**

## 威胁与对策

- **agent 被提示注入劫持，试图窃取任意凭证**
  - 默认拒绝：证书未登记 / 目标未注册 / agent 未被允许该目标 → 403/404 + 审计
  - 每次取密都要人类在批准页生物识别批准；agent 自述理由仅作展示且标注"未经验证"
  - agent 拿到的永远不是凭证本身，而是经 broker 注入认证后的上游响应（`/proxy/<target>`）
- **凭证落盘泄漏**
  - 批准窗口凭证只存内存（`approval.py` 不变量）；审计日志结构性脱敏：字段名含 password/pass/secret/authorization/credential/assertion 一律 `<redacted>`
  - WebAuthn assertion 只在内存验证，从不落盘；签名计数持久化仅用于防重放
  - BW 主密码存容器内 pass（GPG，`GNUPGHOME=/data/bw-home/gnupg`），headless 依赖空 passphrase GPG 密钥——该密钥与 pass store 都在持久卷内，宿主机普通用户不可读（docker exec 需 root）
- **agent 客户端私钥被盗用（冒充身份）**
  - 概念澄清：证书指纹是公称摘要（标识非凭证），不可"盗用"；有盗用价值的是客户端私钥文件——拿到私钥者即获得该 agent 的 L1 身份
  - 现状暴露面（2026-12-23 实测）：私钥 600 仅挡其他 Unix 用户，**本机同用户进程可读**；随备份媒体扩散副本；证书有效期 10 年（`issue_client_cert` 默认 days=3650）且无协议层吊销
  - **事实上的吊销通道 = 应用层 `agents.json` 注册表**：移除 fp → 后续请求即时 403——它是本产品的 CRL，撤销延迟为零
  - 冒充损害边界：预注册 target 无人类门禁（allowed_targets 内直通）；ad-hoc target 仍受所有者 WebAuthn 批准保护——即被盗证书的 ad-hoc 通道也打不开新目标
  - 强化路线见商业化方案「KYA/身份加固」节（短有效期证书、per-agent 独立证书、私钥口令化/OS 钥匙串、硬件绑定）
- **重放 / 暴力验签**
  - WebAuthn 挑战绑定 (cid, origin, rp_id)；单挑战验签失败超 `MAX_ASSERT_ATTEMPTS=5` → 记录作废
  - assertion 签名计数单调递增校验（防凭证克隆重放）
  - 批准状态查询不区分"不存在"与"不属于你"（防探测）
- **中间人 / 伪造上游**
  - agent 口强制 mTLS（自终结 TLS + `CERT_REQUIRED`），信任锚 = 内网根 CA
  - 浏览器口自签证书 + CA 下载页；注意：**Chrome 对证书错误站点硬性禁用 WebAuthn**，批准页所在源必须被信任（根 CA 入受信任根存储后完全重启 Chrome）
- **限速 / 滥用**
  - 每 agent `rate_per_min`（注册表可覆盖），超限 429 + 审计 `rate_limited`
  - 请求/响应体上限 `MAX_BODY`（默认 10MB）；上游超时 `UPSTREAM_TIMEOUT=30s`
- **session_login 目标的会话安全**
  - broker 代登录持有会话 Cookie，401 自动重登；会话与密码一样不出 broker；agent 只见业务响应

## 信任边界图

```
不可信区                broker（信任根）              可信区
─────────────────────────────────────────────────────────────
agent 进程/LLM  ──mTLS──▶ 身份=证书指纹
  （永不接触明文）          policy 默认拒绝
                          approval 内存窗口 ◀── WebAuthn 生物识别 ── 人类浏览器
                          proxy 注入认证     ──────▶ 上游服务（凭证只到这一跳）
持久卷 /data：CA 私钥、WebAuthn 凭证公库、pass store（GPG）、审计 JSONL（脱敏后）
```

## 安全不变量（改代码时必须保持）

1. 任何审计事件不含密码值；敏感字段名一律 `<redacted>`
2. 明文凭证只存内存窗口，绝不写文件、绝不出现在 API 响应体
3. agent 响应中没有上游认证头/密码/会话 Cookie；客户端自带认证头一律剥离
4. 默认拒绝：两个注册表任一缺失即拒；未知证书应用层 403。**唯一例外（2026-12-21，所有者决定）**：ad-hoc 模式取消 target 预注册硬门禁，以所有者 WebAuthn 批准为门禁——但 agent 证书仍须注册（身份锚点），且请求时 item_ref 必填并即时校验（目的地钉扎不可跳过）
5. WebAuthn：challenge 一次性、origin/rp_id 强校验、签名计数单调
6. 批准页只渲染 broker 侧权威数据；agent 提供的文本一律标注不可信
7. **ad-hoc 目的地钉扎（origin pinning）**：每个 ad-hoc 绑定钉死一个精确 origin（scheme://host:port），upstream 在请求时从 BW 条目 URI 推导（或请求显式提供）；条目无 URI 且请求未带 upstream → 拒绝。条目选定/确认在对话中由 agent 完成（2026-12-21 所有者流程修正：检索不经批准页），批准页只做确认展示。proxy 只可能发往该 origin，agent 无法借 ad-hoc 通道指向任意主机
8. **vault 检索只出元数据**：search 模块接触不到密码字段（adapter 层已过滤）；空查询回空结果（防整库枚举）；全局开关 `VAULT_SEARCH` + agent 限速共用配额

## ad-hoc 授权的信任边界（2026-12-21）

结构性保证链（前五层为代码级不变量）：
1. URL 只能指向钉扎 origin + agent 提供的 path——upstream host 不可被 agent 改写
2. 明文凭证不出 broker（注入在 proxy 单点完成，follow_redirects=False ×3 处）
3. 内存窗口按 (fp, alias) 键控——他人绑定不互通（adhoc_owned 校验）
4. `_STRIP_REQ` 剥离客户端自带 host/authorization/cookie 头
5. WebAuthn 批准是绑定生效的唯一途径；未选定条目/无 upstream 即拒绝
6. **管不到的信任边界（诚实声明）**：DNS 劫持或上游服务本身被攻陷时，钉扎的 origin 会指向攻击者——这属于内网 DNS/上游完整性问题，broker 层面无法解决；批准页展示 upstream 供人肉眼核对是最后的防线

ad-hoc 绑定为内存 ephemeral（容器重启即失）；管理页可吊销（立即断）或晋升持久化（写 targets.json，之后按白名单体系管理：agent 仍须被加入 allowed_targets）。

## 已知边界（诚实声明）

- **批准后 agent 可在信任窗口内以注入身份任意调用该上游**——broker 不审计业务语义，只审计访问事件。窗口时长 = targets.json `trust_ttl`（示例值 300，滚动续期）
- **客户端私钥暴露面大于服务端**：agent 私钥存在各 agent 所在主机（如 `~/.agents/secrets/mtls/`），同用户进程可读、随备份扩散——mTLS 只证明"持有私钥者"身份，不绑定硬件/进程。当前本机仅一张 agent-smoke 证书被所有本地 agent 共用，L1 层无法区分 agent 个体（per-agent 证书是商业化 KYA 的前提）。2026-12-26 入驻制已落地「标识符由权威方分配」：注册表键/证书 CN/审计一律用 broker 分配的 `ag-`+8hex 唯一 id，自报名不入契约——但这是**命名空间治理**（杜绝冒名搭车/键冲突），不改变私钥共用导致的 L1 不可区分性
- 根 CA 私钥在持久卷明文存放（`ca/rootCA.key`）——宿主机 root 可读。这是单点：泄漏则可伪造 agent 证书，但伪造者仍需通过批准页生物识别才能取密
- 批准页无第二因素之外的访问控制：能打开页面的人即可批准（WebAuthn 即人的认证）；页面暴露面 = 内网 9443
- 非公共后缀列表（PSL）的域不能作 rp.id（浏览器拒绝）→ RP_ID 用完整主机名 `siyao.example.com`
- bw CLI 单次调用有固定开销（~4s），故有异步取密 + 预热 + 会话缓存三层提速；这些是性能设计，不构成安全边界变化

## 凭证与密钥清单（谁存哪里）

- BW 账号主密码：容器内 pass（GPG）条目 `bw/master`；BW 会话缓存内存（TTL `BW_SESSION_CACHE_TTL=600`）
- 根 CA：`/data/ca/rootCA.{key,pem}`；agent 客户端证书：签发后交 agent 方保存（如 `~/.agents/secrets/mtls/`，600）
- WebAuthn 凭证（公钥+计数）：`/data/webauthn/credentials.json`（600）——公库，无秘密
- 注册表：`/data/registry/*.json`——指纹与目标是敏感元数据，目录 700