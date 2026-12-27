# 踩坑与经验（bitwarden-broker / bw CLI）

## bw CLI（headless 容器内）

- **每次调用 ~4s 固定税**（node 冷启动）：避免串行多次调用；`bw list items --search <ref>` 一次拿完整条目（含 username/password），优于 `get username` + `get password` 两次
- **hidden prompt 不读非 TTY stdin**：循环重弹至失败——headless 必须用 `--passwordenv BW_PW`，不能用 stdin 管道喂密码
- **`bw unlock --passwordenv BW_PW --raw`** 输出 session key；后续命令带 `BW_SESSION=<key>` 环境变量免密
- **`bw get template item` 是新建条目脚手架**（无 login 键），不能用于读凭证（2026-12-20 实测）
- CLI 自建磁盘缓存 `<HOME>/.config/Bitwarden CLI/data.json`：含 accessToken/refreshToken/masterPasswordUnlockKey——**长期凭证材料，勿纳入外发备份/同步范围**（D2，tmpfs 方案待定）
- 2FA 账号 headless `bw login` 会被验证码挡死：首登须人工完成一次，key 材料落盘后日常走 unlock 自愈

## broker 行为

- adapter 单例 + BW_SESSION_CACHE_TTL(600s) + sync 节流(900s)：会话缓存跨批准生效；云端作废会话时 get_credential 自愈重试一次
- 批准后取密是异步的（FETCH_ASYNC=1）：批准页即时响应，后台线程取密入窗；窗口未开时 proxy 返回 409 带等待提示
- 凭证窗口 CRED_WINDOW/trust_ttl 滚动续期：活跃使用期间免重批；进程重启窗口全清
- 审计只记元数据（challenge_sha256、sign_count、状态），密码值零记录；audit.py 按 key 名 redaction（password/pass/secret/authorization/credential/assertion）
- 批准页 reason 是 agent 自述不可信文本，页面已标注；deny 为终态
- WebAuthn：Chrome 对证书错误源硬性禁用——必须受信任根 CA + 完全重启浏览器才能弹 passkey

## 网络/部署

- 远端 SSH：优先密钥；需密码时经 stdin 喂入（勿 sshpass -p 上命令行，会进程清单）；sudo 走 `printf '%s\n' "$PASS" | ssh … 'sudo -S /bin/sh -s'`；偶发 Permission denied → sleep 2-3 重试
- 目标主机可能无 rsync/buildx：tar over ssh、legacy builder；docker 必要时全路径
- 容器内无 jq/rsync，有 node/python3.11——容器内脚本用 node 写 JSON 处理
- mTLS 测试：`curl --cert … --key … --cacert ~/.agents/secrets/mtls/ca.pem https://siyao.example.com:19443/…`（siyao.example.com 需 hosts 解析或 --resolve）
