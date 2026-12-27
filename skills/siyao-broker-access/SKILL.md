---
name: siyao-broker-access
description: "通过 siyao 获取 Bitwarden 凭证——agent 永不接触明文密码的授权取密通道。触发：需要 BW/vault 里的账号密码、调用受保护的目标 API、broker 授权、凭证代理注入、取密、申请凭证批准。硬规则：密码绝不进 LLM 上下文，一律走 /proxy 注入路径。"
---

# Bitwarden Broker 凭证访问

siyao（自托管 Docker 容器）是 agent 与 Bitwarden 之间的唯一通道。**核心设计：明文密码永不离开 broker**——认证由 broker 服务端注入上游请求，agent 只见业务响应。本 skill 对任何本机 agent（OpenCode 主会话/subagent、Claude Code 等）通用；scripts 为纯 /bin/sh + curl，无框架依赖。

## 硬规则（违反即事故）

1. **密码绝不进 LLM 上下文**：不 cat/echo/打印任何凭证值；本 skill 所有路径都不需要接触密码
2. **不直接调 bw CLI / pass / gpg**：那是 broker 容器内部职责；agent 只访问 broker HTTP API
3. **一律走 `/proxy/<target>/` 注入路径**拿业务数据；不存在"先取密码再自己用"的路径，也不要试图创造
4. **reason 写真实事由**：批准页向所有者展示并标注"请求方自述，未经验证"，所有者据此决策
5. **默认拒绝是特性**：未注册证书/未授权 target 一律 403——不绕过、不重试轰炸，找所有者注册

## 客户端环境矩阵（决定你的输出形态）

- **OpenCode Desktop（装了 vault-approval-card 插件）**：卡片块渲染成交互卡片（按钮开系统浏览器走 WebAuthn）+ 链接行
- **手机 / TUI / 其他任何客户端**：卡片块降级为普通代码块——**这是预期行为，不是故障，不要试图修复**；所有者靠链接行在浏览器批准（经 Tailscale/内网访问 siyao.example.com，2026-12-21 生产实证全链路可用）
- 因此：**链接行是全端通用契约，永远照发；卡片块只是增强层**

## 新 agent 接入（onboarding，需所有者操作）

1. 所有者在 broker 侧签发你的客户端证书（`ca.issue_client_cert(<agent_name>)`），pem/key 放到本机约定路径（默认 `~/.agents/secrets/mtls/agent-<name>.pem|.key`）或用环境变量指路（见下）
2. 所有者把你的证书指纹加进 broker `agents.json`（含 allowed_targets）
3. 验证：`$S/bw_whoami.sh` 返回你的 name/fingerprint/allowed_targets 即接通

环境覆盖（脚本读环境变量，默认值见 `scripts/_common.sh` 头注释）：`BW_BROKER_HOST`、`BW_BROKER_PORT`、`BW_MTLS_CERT`、`BW_MTLS_KEY`、`BW_CA`、`BW_CONTENT_TYPE`（bw_proxy/vproxy 有 body 时默认 `application/json`，置空回落 curl 缺省 form-urlencoded）。

## 快速上手

```bash
S=~/.agents/skills/siyao-broker-access/scripts

# 1. 我是谁、能访问哪些 target
$S/bw_whoami.sh
# → {"name":"…","fingerprint":"…","allowed_targets":[…],"known_targets":[…]}

# 2. 发起批准请求（幂等：同 target 已有 pending → 复用同一 cid，TTL 不滚动）
$S/bw_request.sh <target> "<真实事由>"
# → JSON 含 cid、approval_url、expires_in（待批 TTL 300s）

# 3. 把批准链接交给所有者（输出约定见下节），然后长轮询等终态
$S/bw_wait.sh <cid> 300
# → {status: approved|denied|expired|failed|not_found, timed_out, waited_ms}
# 单次查询备用：$S/bw_status.sh <cid>

# 4. approved 后经 broker 注入调用（密码零接触）
$S/bw_proxy.sh <target> GET /api/some/path
echo '{"k":1}' | $S/bw_proxy.sh <target> POST /api/some/path
```

## ad-hoc 授权与 vault 检索（2026-12-21，批准即门禁）

预注册模式（上节）要求 target 已在 targets.json 且在你证书的 allowed_targets 里。**ad-hoc 模式取消这层硬门禁**：所有者的 WebAuthn 批准就是门禁——适合一次性/未预注册的上游（如 calibre-web）。

**流程（2026-12-21 所有者定义：检索与候选确认在对话中完成，不在批准页）**
1. agent 按任务指令主动检索：`$S/bw_search.sh "关键词"`（仅元数据）
2. 在对话中列出候选条目，请所有者选择确认（不替所有者猜测、不跳过确认）
3. 确认后才发起批准请求：`$S/bw_adhoc.sh --ref "<精确条目引用>" [--auth session_login] "<真实事由>"`
4. 所有者在批准页 WebAuthn 批准（页面只读展示：条目/钉扎目的地/注入方式）

item_ref 必填且请求时即校验：不存在 → 404；条目无 URI 且未提供 `--upstream` → 400（目的地钉扎不可跳过）。批准后绑定为**内存 ephemeral target**（容器重启即失；管理页可吊销/晋升持久）。之后 `bw_wait`/`bw_proxy` 用法与预注册完全一致（proxy 用返回的 alias 作 target）。

```bash
# vault 模糊检索（仅元数据：名称/域名/username；密码永不出 broker）
$S/bw_search.sh "calibre"        # 空查询回空结果——检索必须带关键词
# → {query, count, results[{ref,name,hosts,username,has_password,score}], note?}
```

检索排序：名称全等>前缀>子串>token>域名；中英别名表服务端热加载（registry/search_aliases.json）。全局开关 `VAULT_SEARCH=0` 时 503 `SEARCH_DISABLED`。凭证库冷态时检索/请求返回 PASS_COLD(503)——所有者在管理页输口令激活。

## 审批请求输出约定（双通道，缺一不可）

发起批准请求后，**在同一条回复里同时输出两样**：

1. **可复制链接行**（必备，全端通用）。排版硬规则：**裸 URL 独占一行，前后不贴任何标点**——全角括号紧贴 URL 尾部会被移动端链接识别吞入（产生 `%EF%BC%88` 后缀，2026-12-21 实坑）；注释放 URL 之外另起行。格式：

   ```
   批准页（浏览器打开，WebAuthn 生物识别批准）：
   https://siyao.example.com:9443/approve/<cid>

   cid: <cid> · target: <target> · 有效期 300s
   ```

2. **```vault-approval 卡片块**（Desktop 增强层）：语言标签 `vault-approval` 的围栏代码块，内容为 bw_request.sh 返回 JSON 原样。无插件客户端显示为普通代码块，属预期降级。

规则：卡片渲染异常**不是**重试理由（幂等保证同 target 复用 cid）；链接行永远照发。

## 错误契约（按 error_code 分支，勿匹配中文文案）

所有非 2xx 响应恒为 `{error: 人类文案, error_code: 固定枚举, action?: 指引, retry_after?: 秒}`。完整端点/枚举权威源：`GET /api/v1/openapi.json`（无需注册证书即可读）。常见码处置：

- `AGENT_UNREGISTERED`(403)：证书未注册——走 onboarding，不要重试
- `TARGET_NOT_FOUND`(404) / `TARGET_FORBIDDEN`(403)：核对 target 拼写/权限；whoami 看 known_targets 与 allowed_targets
- `WINDOW_NOT_OPEN`(409)：批准窗口未开/已过期——回到批准流程
- `RATE_LIMITED`(429)：按 retry_after 降频
- `PASS_COLD`(503)：**凭证库冷态（E10，容器重启/错误口令探测后）——不是 agent 的错，无法自行修复**；告知所有者在 broker 管理页输一次 GPG 口令激活（管理页有激活状态指示器），然后重试
- `ADAPTER_ERROR`(503)：bw/pass 后端故障——查 diagnostics 或找所有者
- `UPSTREAM_ERROR`(502)：上游目标错误（仅结构信息，无凭证值）
- `APPROVAL_NOT_FOUND`(404)：cid 不存在/不归属/超保留期——重新 request
- `SEARCH_DISABLED`(503)：vault 检索被管理员关闭——找所有者开 `VAULT_SEARCH`，或改用 `--ref` 精确模式
- 请求级码（`BAD_REQUEST`/`INVALID_JSON`/`METHOD_NOT_ALLOWED` 等）与 `INTERNAL`：见 openapi.json

## 时序与幂等语义

- **幂等 request**：同 (agent, target) 已有 pending → 返回同一 cid + `idempotent_reused:true`，TTL 不滚动。重复调用安全，但别制造噪音
- 批准后首次 proxy 调用可能 **409**（后台异步取密，FETCH_WAIT=45s）：等 3-5 秒重试即愈
- 凭证窗口 trust_ttl（按目标配置，示例 300s）**滚动续期**：调用间隔 < ttl 免重批；超时重新走批准
- 终态保留 `TERMINAL_RETENTION`（默认 900s）：status/wait 能区分「已批准」与「not_found/链接无效」
- denied 是终态：改事由重发前先与所有者沟通

## 诊断与审计（只读）

- `GET /api/v1/diagnostics`：boot_id/uptime/adapter 状态/批准计数/store_ready/limits——排障第一入口
- `GET /api/v1/audit?limit=N`：**自限定**，只返回本 agent 证书自己的记录（归因闭环）

## target 清单（示例）

- session_login 型：broker 持会话反代的 Web 管理后台（按 targets.json 契约配置）
- `demo`：basic 注入测试目标（postman-echo）

新 target：所有者在 broker `targets.json` 添加（含 BW 条目名），并把 target 加进你的 `agents.json` allowed_targets。

## 运维（仅所有者/维护者）

- 源码：`~/Documents/Default Project/bitwarden-auth/`（Gitea `lh/bitwarden-auth`）；测试基线 `cd broker && .venv/bin/python -m pytest tests/ -q`（91 passed）
- 部署：`python3 tools/sync_deploy.py [--wait]`（本地→远端部署主机同步+构建；sudo 密码经 pass+stdin，命令行不落明文）；生产数据卷 = compose 持久卷映射
- 卡片插件源码：`bitwarden-auth/plugin/vault-approval-card/`（contract 1.22 实验性；Desktop 升级后不渲染 → 从 opencode.jsonc 删 plugins 项即回退贴链接，不影响其他功能）
- 踩坑详录：`references/pitfalls.md`（bw CLI headless、远端 SSH 等）