# 架构与模块详解

## 双端口拓扑

broker 进程同时监听两个端口，职责严格分离：

- **:19443 agent mTLS API** — `agent_server.py`：asyncio + h11 自终结 TLS（非 uvicorn），`CERT_REQUIRED`。身份 = 客户端证书 SHA-256 指纹。MVP：每连接处理一个请求即关闭（`Connection: close`）；请求体缓冲上限 `MAX_BODY`（默认 10MB）。未注册证书在 TLS 层放行但应用层一律 403，并记审计 `agent_unregistered_cert`。
- **:9443 浏览器口** — `browser_app.py`：uvicorn HTTPS（FastAPI）。批准页、WebAuthn 注册、`/health`、`/ca.crt`。无客户端证书（靠 WebAuthn 生物识别做人的认证）。

origin 恒为 `https://siyao.example.com:<端口>`——开发期指向本机、生产指向部署主机，origin 字符串不变，WebAuthn challenge/凭证跨环境一致。

## broker 包模块

- **`config.py`** — 全部配置集中地，环境变量可覆盖。数据根 `BROKER_DATA`（容器内 `/data`）。关键参数：
  - `APPROVAL_TTL=300` 待批挑战有效期；`CRED_WINDOW=300` 批准后凭证内存窗口；targets.json 可按目标覆盖 `trust_ttl`（滚动信任窗口）
  - `MAX_ASSERT_ATTEMPTS=5` 单挑战验签失败上限（防暴力）；`RATE_PER_MIN_DEFAULT=30` agent 限速
  - `BW_ADAPTER=mock|cli`、`BW_FETCH_ASYNC=1`（批准后异步取密）、`BW_PREWARM=1`（启动预热）、`FETCH_WAIT=45`
- **`ca.py`** — 内网 CA 与证书签发（cryptography）。首次启动自动生成根 CA；`init-ca` 可播种既有 CA（跨设备信任复用）。agent 客户端证书由 `issue-agent` 签发并自动登记指纹。
- **`policy.py`** — 策略引擎，默认拒绝。`agents.json`（证书指纹 → name/allowed_targets/rate_per_min）× `targets.json`（目标名 → upstream/auth/bw_item/display_name/trust_ttl）。注册表按 mtime 热更新，改文件即生效无需重启。
- **`approval.py`** — `ApprovalManager`：待批挑战（cid）、人工批准/拒绝、批准后凭证内存窗口。挑战绑定 (agent 指纹, target, 时间)；验签成功才开窗口；`window_seconds` 回传该目标真实 trust_ttl。含启动预热与异步取密调度。
- **`webauthn_svc.py`** — WebAuthn 服务（py_webauthn 3.x）：注册（一用户多凭证，每设备一条）、assertion 验签。挑战绑定、origin/rp_id 校验、UV 标志、签名计数由库执行；本模块负责存储（`data/webauthn/credentials.json`）与签名计数持久化（防重放）。注册绑定待批 cid（2026-12-20 起，替代旧 reg_token 机制）。
- **`bw_adapter.py`** — Bitwarden 取密适配器。接口统一：`mock`（测试/开发，读 `mock-vault.json`）与 `cli`（生产，官方 bw CLI + 容器内 pass 存主密码）。`get_adapter()` 进程级单例 + 取密串行锁；会话缓存 TTL、sync 节流；取密用 `bw list items --search` 单次调用。明文只进内存，绝不写日志。
- **`proxy.py`** — HTTP 反向代理 + 服务端认证注入（核心安全边界）。`auth.type`：
  - `basic` / `bearer` / `header`：静态注入（从 BW 条目取 username/password）
  - `session_login`：broker 持会话反代——首个请求时 broker 用 BW 凭证代登录上游（如 RSA-OAEP 加密密码后 POST 登录接口），保存 Set-Cookie 会话，后续请求注入 Cookie；上游 401 自动重登。密码与会话凭证都永不出 broker。
  - 客户端自带的 Authorization/Cookie/hop-by-hop 头一律剥离；响应头剥离 transfer/content 类（body 已解码）。
- **`handlers.py`** — `Core`：业务编排（身份→策略→限速→批准窗口→注入转发）。agent_server 与测试共用同一 Core，保证测试即真实逻辑。
- **`audit.py`** — append-only JSONL 审计。不变量：字段名含 password/pass/secret/authorization/credential/assertion 一律 `<redacted>`；assertion 只在内存，从不落盘。
- **`browser_app.py`** — 批准页（FastAPI）。2026-12-20 UX 整合后为**单页 hub**：请求信息卡（请求方/目标 display_name/事由标注"未经验证"/服务端驱动倒计时）→ 首次设置折叠区（步骤1 根证书分平台指引 + `/ca.crt` 下载、步骤2 内联 passkey 注册）→ 行动区（批准/拒绝）。WebAuthn 异常映射为用户友好引导。技术参数（challenge_sha256、完整指纹等）一律不上页面。暗色模式跟随系统。页面数据经 `<script type="application/json" id="page-data">` 注入，JS 调 `navigator.credentials` API。
- **`main.py`** — 入口：`serve`（生产）、`init-ca`（播种 CA）、`issue-agent`（签发 agent 证书 + 登记）。

## client/vproxy

agent 侧薄包装 shell 脚本：`whoami` / `request <target> [reason]` / `status <cid>` / `call <target> ...`。只是 curl + mTLS 证书的编排，**密码永不经过它**（注入在 broker 内完成）。

## 数据流（一次完整取密）

1. agent 持客户端证书连 :19443，`POST /api/v1/approval/request {target, reason}`
2. policy 默认拒绝检查（证书已登记？目标已注册？agent 允许该目标？）→ approval 生成待批挑战（cid，TTL=APPROVAL_TTL）
3. agent 把批准 URL 交人类（或人类主动打开）；浏览器 GET :9443 `/approve/<cid>` → 单页 hub
4. 人类完成首次设置（根证书信任 + passkey 注册，若尚未注册），点批准 → 页面 JS `navigator.credentials.get()` → `POST /approve/<cid>/verify`
5. broker 验签（挑战绑定、origin/rp_id、UV、签名计数单调）→ 开凭证内存窗口（trust_ttl 滚动）；`BW_FETCH_ASYNC=1` 时取密在后台线程进行，proxy 首调经 `asyncio.to_thread` 等待至多 `FETCH_WAIT` 秒
6. agent `ANY /proxy/<target>/<path>` → 窗口检查 + 滚动续期 → policy 复查 → proxy.forward 服务端注入认证 → 上游；响应透传（剥离敏感头）
7. 全程审计：request/verified/denied/proxy_call/... 无密码值

## 注册表

- `data/registry/agents.json`：`<证书指纹sha256-hex>: {"name", "allowed_targets": [...], "rate_per_min"}`
- `data/registry/targets.json`：`<目标名>: {"upstream", "auth": {"type": "basic|bearer|header|session_login", ...}, "bw_item", "display_name"?, "trust_ttl"?}`
  - `display_name`：批准页上的人类可读服务名（缺省回退目标名）
  - `trust_ttl`：该目标批准后信任窗口（秒），滚动续期；缺省用全局 `CRED_WINDOW`

示例见 `examples/`。两表都空 = 一切拒绝。

## 部署形态

- 生产：Docker 单容器（compose 示例 `deploy/docker-compose.yml`），持久卷映射到 `/data`。卷保留即 BW 账号/主密码/WebAuthn 凭证延续——容器可随意重建。
- 开发：本机直接跑（`BW_ADAPTER=mock`），或容器 + `BROKER_DATA` 指向临时目录。
- DNS：`siyao.example.com → 部署主机`（生产）/ `→ 本机`（开发），由你的 DNS 或本机 /etc/hosts 决定；切换不影响 origin 字符串。