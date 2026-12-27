# Docker 部署 Runbook

生产形态：Docker 单容器 `siyao`，镜像 `siyao:0.1.0`。持久卷映射到容器内 `/data`（宿主路径自选，本文示例用 `/opt/siyao/data`）——**卷保留即一切延续**（BW 账号/主密码、WebAuthn 凭证、CA、审计、注册表），容器可随意重建。

## 环境事实（踩坑沉淀，勿违）

- 若 Docker 守护进程无 buildx（legacy builder）：临时删掉 Dockerfile 的 `FROM --platform=$BUILDPLATFORM` 行再构建（tools/sync_deploy.py 会自动处理）
- 若目标主机无 rsync → 源码同步用 tar：本地 `tar czf - ... | ssh 'tar xzf -'`，或先传包再 sudo 解包
- SSH 连续连接偶发拒绝（限流/防护）→ sleep 2-3 重试（脚本循环内加退避）
- `sudo -S` 的密码提示走 stderr → `sudo -S /bin/sh -s 2>/dev/null`，勿用 grep 过滤（会吞输出）
- SSH 非交互 PATH 可能不含 docker 安装目录 → 必要时用全路径
- bw CLI 单次调用固定开销 ~4s → 异步取密/预热/会话缓存（compose 无需配置，代码默认开）

## 首次部署（从零）

1. **建目录**：`/opt/siyao/build`（构建上下文）、`/opt/siyao/data`（持久卷，700）、`/opt/siyao`（compose）
2. **同步源码**：`broker/`、`requirements.txt`、`Dockerfile` → build 目录；`deploy/docker-compose.yml` → `/opt/siyao/compose.yaml`
3. **构建镜像**（须 root，docker socket 权限）：
   ```sh
   sudo DOCKER_BUILDKIT=0 docker build -t siyao:0.1.0 /opt/siyao/build
   # 或用 tools/sync_deploy.py 一键同步+构建（目标主机经 SIYAO_DEPLOY_HOST 等环境变量配置）
   ```
4. **起容器**：`cd /opt/siyao && sudo docker compose -f compose.yaml up -d`；验证 `docker ps` + `curl -sk https://siyao.example.com:9443/health`
5. **DNS**：在你的 DNS（或本机 /etc/hosts）加 `siyao.example.com → 部署主机内网 IP`（备份原配置再改；回滚=恢复备份）
6. **播种 BW 主密码**（所有者手工，密码不经任何 agent/日志）：容器内生成空 passphrase GPG 密钥 → `pass init` → `pass insert bw/master`（交互输入不回显）→ 手工首登 `bw login`（2FA 账号交互输验证码）→ `bw unlock` 验证 → 锁回
7. **签发 agent 证书**：容器内 `python3.11 -m broker.main issue-agent <name> --allow <targets> --out-dir /data/agent-certs`，把 pem/key 拷给 agent 方（600），指纹自动入 `agents.json`
8. **端到端验收**：对本地实例运行 `tools/etest/e2e_local_verify.py`（种 passkey → 构造 assertion → verify → proxy 实调上游）

## 日常更新部署

一键路径：

```sh
# 本地一键：同步源码（staging→重排布局）+ compose + 触发远端构建；sudo 密码经 pass+stdin，命令行不落明文
python3 tools/sync_deploy.py          # 或 --wait 轮询构建完成
# 重建容器：
ssh deploy@example.com 'sudo docker compose -f /opt/siyao/compose.yaml up -d --force-recreate'
# 验证：/health、mTLS whoami、批准页渲染、/api/v1/openapi.json
```

**布局教训**：构建上下文 `build/broker/` 必须是包本体扁平文件（admin.py/main.py/…），sync_deploy.py 已自动重排；手工 tar 路径（legacy，见下）易踩嵌套目录坑。

Legacy 手工路径（备用）：

```sh
tar czf - broker requirements.txt Dockerfile | ssh deploy@example.com 'tar xzf - -C /opt/siyao/build/' && sudo DOCKER_BUILDKIT=0 docker build -t siyao:0.1.0 /opt/siyao/build
ssh deploy@example.com 'sudo docker rm -f siyao && cd /opt/siyao && sudo docker compose -f compose.yaml up -d'
```

force-recreate 不影响 `/data` 卷 → WebAuthn 凭证、BW 会话、审计连续；**但 GPG agent 冷态（E10）——headless 取密需所有者在管理页 unlock 一次或登录自愈**。

## 客户端信任配置（浏览器/设备）

批准页要求源可信，否则 Chrome 系禁用 WebAuthn（"WebAuthn is not supported on sites with TLS certificate errors"）：

- **桌面 Chrome/Edge**：根 CA（`/ca.crt` 下载）入"受信任的根证书颁发机构"→ **完全重启浏览器**（不是关标签页）
- **移动端系统浏览器**：设置里安装 CA 证书（用户凭据源）；平台生物识别（指纹）直接可用
- **PC Windows Hello / Bitwarden 浏览器扩展 passkey**：零配置即平台认证器；Bitwarden 扩展注册的 passkey 可跨设备同步复用（手机注册的凭证 PC 直接 get 命中）
- **多提供者弹选择器**属正常行为，手选平台认证器即可

## 回滚

- 镜像回滚：保留上一版 tag（构建时 `docker tag siyao:0.1.0 siyao:prev`），compose 改 image 重启
- DNS 回滚：恢复原 DNS 配置
- 数据回滚：持久卷有审计与注册表历史；WebAuthn 凭证文件改动前手动备份 `credentials.json`

## 环境变量速查（compose）

- `BROKER_DATA=/data`、`BW_ADAPTER=cli`（登录只走 personal API key——管理页录入 bw/client_id + bw/client_secret；主密码条目仅供 `bw unlock` 解密仓库）
- `PUBLIC_HOST=siyao.example.com`、`RP_ID=siyao.example.com`（必须同源；非公共后缀列表（PSL）的域会被浏览器拒绝）
- `BROWSER_PORT=9443`、`AGENT_PORT=19443`
- `APPROVAL_TTL=300`（待批挑战有效期）
- `TERMINAL_RETENTION=900`（批 A：终态记录保留期，approved/denied/expired/failed 可查询窗口）
- `ADMIN_SESSION_TTL=43200`、`ADMIN_MAX_FAILS=5`、`ADMIN_LOCKOUT_SECONDS=900`（管理页会话/锁定）
- 代码默认开：`BW_FETCH_ASYNC=1`、`BW_PREWARM=1`、`CRED_WINDOW=300`；targets.json 按目标 `trust_ttl`（示例值 300，滚动续期）