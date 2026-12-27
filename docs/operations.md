# 运维手册

## 登记一个新 agent

1. 签发客户端证书并登记指纹（容器内执行，卷内落盘）：
   ```sh
   docker exec siyao python3.11 -m broker.main issue-agent <name> --allow <target1,target2> --out-dir /data/agent-certs
   ```
   自动写 `/data/registry/agents.json`（指纹 → name/allowed_targets/rate_per_min）。
2. 把 `agent-<name>.pem/.key` 安全交给 agent 方（600 权限；scp 后验证存在与大小——scp 静默失败有前科）。
3. agent 方信任 CA：`/data/ca/rootCA.pem`（经 `https://siyao.example.com:9443/ca.crt` 下载亦可）。
4. 验证：agent 侧 `curl --cacert rootCA.pem --cert ... --key ... https://siyao.example.com:19443/api/v1/whoami` 应返回登记信息。

注册表按 mtime 热更新：手工编辑 `/data/registry/agents.json`（如调 rate_per_min、加 allowed_targets）即刻生效，无需重启。

## 登记一个新目标（targets.json）

编辑 `/data/registry/targets.json`（热更新）：

```json
{
  "my-service": {
    "upstream": "https://my-service.lan:8443",
    "auth": {"type": "basic"},
    "bw_item": "<Bitwarden 条目名称或 UUID>",
    "display_name": "我的服务（人类可读名，批准页展示）",
    "trust_ttl": 300
  }
}
```

- `auth.type`：`basic`（BW 条目 username/password → Basic 头）/ `bearer` / `header` / `session_login`（broker 代登录持会话；需另配登录契约，见 proxy.py 文档串）
- `display_name` 缺省回退目标内部名——生产目标务必配人类可读名，批准页只显示它
- `trust_ttl`：批准后信任窗口秒数，proxy 命中滚动续期；查询间隔 > trust_ttl 需重批
- BW 条目须真实存在于所有者 Bitwarden 账号（cli 适配器 `bw list items --search <bw_item>` 能命中）

## 审计日志

`/data/audit/audit.log`，append-only JSONL。事件类型：

- 批准流：`approval_request`、`approval_request_idempotent_reuse`（批 A：幂等复用留痕）、`approval_verified`、`approval_denied`、`approval_expired`、`assertion_verify_fail`
- 取密：`bw_fetch_fail`、`cred_window_expired`
- 代理：`proxy_call`（含 upstream_status）、`proxy_denied_policy`、`proxy_window_missing`、`proxy_upstream_error`、`rate_limited`
- 身份：`agent_unregistered_cert`、`tls_no_client_cert`、`policy_denied`、`internal_error`

不变量：任何事件无密码值（敏感字段名一律 `<redacted>`）。日常巡检：`grep -c approval_verified audit.log`、关注 `assertion_verify_fail` 聚集（可能暴力尝试）。

## 故障排查

- **批准页打不开 / WebAuthn 不可用**：Chrome 系对证书错误源硬性禁用 WebAuthn → 装根 CA 入受信任根存储并**完全重启浏览器**。华为浏览器装 CA 后平台指纹可用。
- **proxy 409（窗口未开）**：批准窗口过期或未批准；session_login 型目标示例 trust_ttl=300，查询间隔超 5 分钟需重批。看 409 消息里的 trust_ttl 提示。
- **proxy 429**：超 rate_per_min → 调 agents.json。
- **取密慢（首次批准）**：冷路径含 bw login/unlock/sync/list，可达 20-40s；有预热+异步取密后用户体感应为"批准即回"。`BW_PREWARM=1` 默认开；容器重启后首个请求承担预热成本。
- **bw fetch 失败**：查审计 `bw_fetch_fail`；容器内手工复现 `docker exec -e HOME=/data/bw-home -e GNUPGHOME=/data/bw-home/gnupg siyao bw list items --search <item>`。常见：BW 会话过期（会话缓存 TTL 600s，会自动重登）、pass GPG agent 死（重启容器）。
- **PASS_COLD(503)（批 A 错误码）**：容器重建/错误口令探测后 GPG agent 冷态，headless 取密不可用——**不是故障是预期语义**；所有者在管理页（:9443/admin）输一次 GPG 口令激活（或登录，登录≡解锁）即自愈；`GET /api/v1/diagnostics` 的 `store_ready` 是地面真相口径
- **SSH 暂时拒绝**：sleep 2-3 重试（目标主机偶发限流）。
- **git push 报 Repository not found / 401**：macOS 钥匙串过期凭证拦截 → `git -c credential.helper= push https://<user>:<token>@host/...` 绕过；受限 scope token 不能建仓，需管理员 token。

## 轮换清单

- **BW 主密码轮换**：Bitwarden 改密 → 容器内 `pass insert -f bw/master` 新值 → `docker exec ... bw login --raw` 重登 → 重启容器（清会话缓存）。WebAuthn 凭证不受影响。
- **agent 证书轮换**：`issue-agent` 重新签发同名 → 新指纹入 agents.json → 旧指纹条目删除（热更新即生效）。
- **根 CA 轮换**：代价大（所有设备/agent 重新信任 + WebAuthn RP 不变但页面证书变）——非必要不做；做则全量走一遍客户端信任配置。经验（已实际执行过一次）：WebAuthn 凭证/RP 不受影响；agent 证书需全部重签（self-enroll / issue-agent --revoke-old）；旧根存档不删，可回滚。
- **WebAuthn 凭证丢失**：重新走批准页内联注册即可（一用户多凭证并存）。

## 备份

- 持久卷整体：`/data` 的宿主映射目录（CA 私钥、pass store、WebAuthn 公库、审计、注册表）——加密后异机备份；含根 CA 私钥，按最高敏感级对待
- 代码与文档：Git 仓库（本项目）
- 备份验证：恢复演练 = 卷拷回 + compose up + /health + whoami + 端到端自测（tools/etest/e2e_local_verify.py）