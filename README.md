# 司钥 (siyao)

**The key your AI never holds.** —— AI 代理凭证代理网关（credential broker for AI agents）

AI agent（Claude、OpenCode、自研脚本等）需要调用受密码保护的服务时，司钥让**密码永不进入 agent 的对话上下文与代码**：agent 向司钥发起取用申请 → 所有者在浏览器里以 passkey（WebAuthn）批准 → 司钥在网关内把凭证注入请求并转发 → agent 只见到业务响应，全程见不到密码本体。

名字出处：清代官职「司钥章京」（掌宫门钥匙）。拼音 siyao，与「私钥」同音——司钥者，掌私钥而非持私钥。

- 代码许可证：AGPL-3.0（见 [LICENSE](LICENSE)）
- 当前密码库后端：**Bitwarden**（bw CLI + GPG pass store）；其他密码管理器在路线图
- 不支持 TOTP/2FA 动态码取用（如实说明，勿用在此场景）

## 解决什么问题

把密码交给 AI agent 的常见做法都有暴露面：

- 写进提示词/代码/环境变量 → 明文进入 LLM 上下文、会话日志、缓存，且可能随上下文发送给模型提供商
- 让 agent 自己读密码管理器 → 主密码或会话令牌落到 agent 主机磁盘
- 给 agent 单独的弱账号 → 权限治理碎片化，审计断层

司钥的做法：**密码只存在于三处——你的密码库、司钥网关的内存（信任窗口内）、目标服务**。agent 得到的是「注入后的业务响应」，不是凭证。密码库主密码、条目密码都不经过 LLM。

## 核心原则

- **密码不进 LLM 上下文**：注入只在网关 `/proxy` 路径内完成，agent 侧没有任何取密环节能拿到明文
- **默认拒绝**：agent 身份 = 客户端证书 SHA-256 指纹；未注册身份一律拒绝，无匿名通道
- **人类批准是门禁**：每次取用走浏览器批准页 + WebAuthn（平台生物识别/passkey），批准记录可审计
- **能力最小化**：持久授权（grant）按「TTL × 能力 × 用途」三元组建模，能力矩阵 readonly ⊇ write ⊇ admin，服务端硬校验；export 类能力必须显式单独批准
- **审计自限定**：agent 只能查询自己证书的审计记录（`/api/v1/audit`），归因闭环
- **身份由权威方分配**：agent_id 由网关随机分配且全局唯一（`ag-`+8hex），客户端自报名字只是不可信标签，不入信任契约

完整威胁模型与边界见 [docs/security-model.md](docs/security-model.md)。

## 功能范围（v0.1.0）

**已支持：**

- agent mTLS API（:19443）：证书指纹白名单（`agents.json`）、per-agent 限速、默认拒绝
- 批准流：浏览器批准页、WebAuthn 平台认证器、待批挑战 TTL（缺省 300s）、幂等 request（同目标已有待批时复用，不制造噪音）
- 持久授权 grant：SQLite 存储，TTL 上限服务端硬顶（缺省 30 天），能力矩阵校验
- 密码库模糊检索：三层关键词匹配 + 可选本地 embedding 语义层（Ollama，可关闭）；**只触元数据（名称/域名/username），绝不触密码**
- agent 自主入驻（self-enroll）：agent 本地生成密钥对 + 高熵配对码 → 所有者在授权页核对「码一致」后批准 → 网关分配 agent_id 并签发证书
- 浏览器取密通道（`/api/v1/secret`）：人在浏览器侧操作取密，零 LLM 上下文
- 代理注入四种类型：`basic` / `bearer` / `header`（静态注入）、`session_login`（网关持会话反向代理，适配表单登录型上游；密码经 RSA-OAEP 加密传输，会话留在网关）
- 管理页：GPG 口令保护、连续失败锁定、诊断端点（`/api/v1/diagnostics`）
- 审计日志：访问事件全记录，agent 侧自限定查询

**明确不支持（当前边界）：**

- TOTP/2FA 动态码
- Bitwarden 以外的密码库后端（1Password / KeePassXC / macOS Keychain 等在路线图）
- 多租户/多所有者（当前为单所有者模型：一个网关服务一个密码库）
- 公网 SaaS 托管（部署形态是自托管）

## 架构总览

```
agent（mTLS 客户端证书）──HTTPS :19443──▶ 司钥网关
                                            │  policy / approval / grants /
                                            │  search / enroll / webauthn
所有者浏览器（passkey）──HTTPS :9443────▶ 批准页 / 管理页 / health / ca.crt
                                            │
                                            ▼ 注入（basic/bearer/header/session_login）
                                      目标服务（upstream，经 /proxy/<target>）

持久卷 /data：根 CA、agent 证书、注册表（agents.json / targets.json / grants.db）、
             审计日志、GPG pass store（bw-home）
```

端口约定：**19443 = agent mTLS API（默认拒绝）**，**9443 = 浏览器口（批准页/WebAuthn/管理页）**。两个口都是 HTTPS；agent 口要求客户端证书，浏览器口用自签根 CA（首次访问经 `/ca.crt` 下载并信任）。

源码组件（`broker/broker/`）：`main.py`（入口/onboarding CLI）、`config.py`（全部环境变量）、`agent_server.py`（mTLS API）、`browser_app.py`（批准页/管理页）、`policy.py`（准入策略）、`approval.py`（批准流）、`grants.py`（持久授权）、`proxy.py`（注入与 session_login 反代）、`search.py`（模糊检索）、`enroll.py`（自主入驻）、`webauthn_svc.py`、`bw_adapter.py`（Bitwarden 适配：mock|cli）、`gpg_pass.py`、`ca.py`、`audit.py`、`errors.py`、`handlers.py`、`openapi_spec.py`。

## 快速开始（本地试运行）

不需要真实 Bitwarden 账号——缺省 `BW_ADAPTER=mock` 自带模拟密码库：

```sh
cd broker
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
BROKER_DATA=/tmp/siyao-data .venv/bin/python -m broker.main serve
```

首次启动自动生成根 CA 与服务端证书（数据目录缺省 `~/.bitwarden-agent-broker`，容器内为 `/data`）。浏览器打开 `https://localhost:9443`，按页面引导完成 WebAuthn 设备设置（平台生物识别/passkey），此后批准取用都要求该认证器在场。

生产接入 Bitwarden：设 `BW_ADAPTER=cli`，并按 [docs/deployment.md](docs/deployment.md) 播种 pass store 与 personal API key（登录只走 personal API key，无主密码登录回落）。

## 安装部署

**要求**：Python 3.11+；容器化部署用 [broker/Dockerfile](broker/Dockerfile)（debian trixie-slim 基座，内置 pass/GPG、nodejs + @bitwarden/cli）。Dockerfile 内含国内镜像加速源（清华/npmmirror），海外部署可删除对应 `sed`/`npm config` 行。

**部署形态**：单容器 + 持久卷 `/data`。参考 [deploy/docker-compose.yml](deploy/docker-compose.yml)（单容器 compose 示例，持久卷宿主路径自行映射）。**卷保留即一切延续**（CA、WebAuthn 凭证、注册表、审计），容器可随意重建。

**关键环境变量**（全部可在 `broker/broker/config.py` 查到缺省值）：

- `BROKER_DATA`：数据根（容器内 `/data`）
- `PUBLIC_HOST` / `RP_ID`：对外主机名。WebAuthn 要求 RP_ID 是页面 origin 的同域或可注册域后缀；**非公共后缀列表（PSL）的域会被浏览器拒绝**，生产必须用你自己控制的真实域名
- `AGENT_PORT`（缺省 19443）/ `BROWSER_PORT`（缺省 9443）
- `BW_ADAPTER`：`mock`（试运行）| `cli`（真实 Bitwarden，需 pass store：`BW_PASS_ENTRY`、`BW_PASS_CLIENT_ID`、`BW_PASS_CLIENT_SECRET`）
- `APPROVAL_TTL`（待批挑战有效期）、`CRED_WINDOW`（批准后凭证内存窗口）、`TERMINAL_RETENTION`（终态记录保留期）
- `GRANT_ENABLED` / `GRANT_MAX_TTL` / `GRANT_DEFAULT_TTL`：持久授权开关与上限
- `VAULT_SEARCH`、`OLLAMA_EMBED_URL`（语义检索层，空=关闭，异常静默降级）
- `ENROLL_*`：自主入驻开关/TTL/限速
- `ADMIN_*`：管理页会话/锁定策略

**客户端信任**：批准页要求源可信，否则 Chrome 系禁用 WebAuthn。自签根 CA 入系统信任库后**完全重启浏览器**；各设备/浏览器的差异见 [docs/deployment.md](docs/deployment.md)「客户端信任配置」。

## 接入方式

三个接入面，按 agent 形态选用：

**1. agent mTLS API（:19443）——程序化 agent 主通道**

- 身份 = 客户端证书指纹。两条发证路径：
  - 所有者签发：`python -m broker.main issue-agent <name> --allow <targets> --out-dir ...`，指纹自动入 `agents.json`
  - agent 自主入驻：[tools/self_enroll.py](tools/self_enroll.py)（纯标准库 + openssl，agent 主机零依赖）——本地生成密钥对 + 高熵配对码，把配对码与入驻链接告知所有者，所有者在授权页以 passkey 批准后一次性领取证书
- 目标注册 `targets.json`（示例见 [examples/targets.json.example](examples/targets.json.example)）：

```json
{
  "my-service": {
    "upstream": "https://my-service.lan:8443",
    "auth": {"type": "basic"},
    "bw_item": "<Bitwarden 条目名称或 UUID>",
    "display_name": "我的服务（批准页展示此名）",
    "trust_ttl": 300
  }
}
```

`auth.type`：`basic` / `bearer` / `header`（静态注入）或 `session_login`（表单登录型上游，网关持会话反代）。

- agent 白名单 `agents.json`（示例见 [examples/agents.json.example](examples/agents.json.example)）：以证书 SHA-256 指纹为键 `{name, allowed_targets, rate_per_min}`

**2. 浏览器取密通道（:9443）**：人在浏览器侧直接取密（`/api/v1/secret`），适合无 mTLS 能力的场景，密码零 LLM 上下文。

**3. AI agent 技能接入**：[skills/siyao-broker-access/](skills/siyao-broker-access/SKILL.md) 是可直接安装给 agent 的技能（含调用脚本 `vproxy`/`bw_*`、错误码语义、硬规则：密码绝不进 LLM 上下文）。agent 侧薄包装 CLI：[client/vproxy](client/vproxy)。OpenCode Desktop 用户还可装 [plugin/vault-approval-card](plugin/vault-approval-card)——把批准请求渲染成交互卡片，一键打开系统浏览器完成 WebAuthn 批准。

## 使用方式

以 agent 侧 `vproxy`（或技能脚本）为例的典型取密时序：

```sh
vproxy whoami                      # 我是谁：证书指纹/分配的 agent_id/允许的目标
vproxy search "关键词"              # 密码库模糊检索（仅元数据；先检索、与人确认，再请求）
vproxy request <target> "理由"      # 发起取密申请 → 输出 cid 与批准页 URL
# —— 所有者在浏览器批准页以 passkey 批准（或拒绝）——
vproxy status <cid>                # 查询批准状态
vproxy call <target> GET /api/x    # 批准后经 /proxy/<target> 注入调用上游
```

- **幂等**：同 (agent, target) 已有待批申请时重复 request 返回同一 cid，TTL 不滚动
- **信任窗口滚动续期**：批准后开启凭证窗口（目标级 `trust_ttl`），调用间隔小于 TTL 免重批；超时重新走批准
- **409 语义**：批准后首次 proxy 调用可能 409（后台异步取密中），等几秒重试即愈
- **grant**：需要跨批准窗口的持久授权时，批准页可选择 grant（TTL × 能力 × 用途），服务端硬校验上限
- 错误码速查与诊断入口：见技能文档 [skills/siyao-broker-access/SKILL.md](skills/siyao-broker-access/SKILL.md) 与 `GET /api/v1/diagnostics`

## 文档地图

- [docs/architecture.md](docs/architecture.md) —— 架构与数据流
- [docs/security-model.md](docs/security-model.md) —— 安全模型、威胁面、边界
- [docs/api-spec.md](docs/api-spec.md) —— API 规格（agent mTLS 口 + 浏览器口）
- [docs/deployment.md](docs/deployment.md) —— 部署 runbook（含踩坑沉淀）
- [docs/operations.md](docs/operations.md) —— 运维（排障/轮换/备份）
- [skills/siyao-broker-access/SKILL.md](skills/siyao-broker-access/SKILL.md) —— AI agent 接入指南

## 路线图（v0.1.0 之后）

- 更多密码库后端适配（1Password、KeePassXC、macOS Keychain）
- TOTP 取用支持评估
- 英文文档
- 多所有者模型评估

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)（要求 DCO 签署）。行为准则见 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。

## 安全

漏洞披露流程见 [SECURITY.md](SECURITY.md)。请通过 GitHub Security Advisories 报告，勿开公开 issue。

## 许可与商标

代码以 AGPL-3.0 发布（[LICENSE](LICENSE)）。「司钥」「siyao」名称与品牌不在代码许可证授予范围内，见 [TRADEMARKS.md](TRADEMARKS.md)。