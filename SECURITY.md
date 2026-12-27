# 安全政策

## 报告漏洞

**请通过 GitHub Security Advisories（私有漏洞报告）提交**，不要开公开 issue。

仓库页 → Security 标签 → Report a vulnerability。

报告请尽量包含：

- 影响版本/commit
- 复现步骤（最小化）
- 影响评估：是否涉及凭证暴露面（密码明文出网关、进日志、进审计、进 LLM 上下文均属最高级）
- 建议修复方向（可选）

## 响应目标

- 确认收到：72 小时内
- 初步分诊与严重度评级：7 天内
- 修复发布：视严重度；凭证暴露面问题优先加急

修复会以 advisory 形式公布，报告者获署名（除非你要求匿名）。

## 支持版本

- v0.1.x：仅最新 minor 收到安全修复

## 安全模型摘要

完整的威胁模型、信任边界与设计决策见 [docs/security-model.md](docs/security-model.md)。设计基线：

- 密码明文只存在于：密码库（Bitwarden）、网关内存（信任窗口内）、目标服务。agent 侧、LLM 上下文、审计日志、错误消息中均不得出现凭证值
- agent 身份 = mTLS 客户端证书 SHA-256 指纹；默认拒绝；agent_id 由服务端分配
- 人类批准（WebAuthn）是每次取用的门禁；grant 持久授权按 TTL×能力×用途三元组服务端硬校验
- 审计记录访问事件元数据，自限定查询（agent 只能看自己的）

## 部署者责任

自托管部署的安全边界由部署者掌控：持久卷 `/data` 含根 CA 私钥与 GPG pass store，按最高敏感级备份与访问控制；`PUBLIC_HOST`/`RP_ID` 必须使用你控制的真实域名（WebAuthn 安全性依赖于此）；上游目标的 `trust_ttl` 按最小必要设置。