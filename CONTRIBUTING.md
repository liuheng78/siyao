# 贡献指南

## 签署格式（DCO）

本项目实行 Developer Certificate of Origin（开发者原创声明）。每个 commit 必须带签署行：

```
Signed-off-by: 真实姓名 <邮箱>
```

用 `git commit -s` 自动生成。提交即代表你确认 [DCO 1.1](https://developercertificate.org/) 全文声明：你有贡献的代码/文档的权利，或雇主已授权，或它已被直接创建在你的账户下等。

不接受无签署的贡献；维护者会要求补签或剔除。

## 开发环境

```sh
cd broker
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q        # 全量测试（缺省 mock 适配器，无需真实密码库）
```

- Python 3.11+；测试用 pytest（见 `broker/pytest.ini`）
- 测试必须全绿再提 PR；新功能配测试，安全修复配回归测试（参见 `broker/tests/` 内按漏洞编号命名的用例）

## 代码风格

- 与周边代码保持一致：中文注释解释「为什么」，公开接口 docstring 说明语义与错误码
- 配置一律经环境变量（`broker/broker/config.py`），不在代码里写死主机/端口/路径
- 错误消息只含结构信息（状态码/键名/类型），**绝不含凭证值**——这是硬规则，review 时会重点检查

## 安全边界（贡献前必读）

本项目是凭证代理：任何改动若影响以下语义，需要在 PR 描述中显式说明并附测试：

- 密码/凭证不出网关（注入只在 `/proxy` 路径内；agent 侧无明文通道）
- 默认拒绝（未注册身份、未批准目标一律拒绝）
- 审计只含事件元数据，不含凭证值
- grant 能力矩阵与服务端硬校验

涉及 `policy.py`、`approval.py`、`proxy.py`、`grants.py`、`bw_adapter.py` 的改动请谨慎，预期需要更长的 review 周期。

## PR 流程

1. Fork → 分支 → 提交（DCO 签署，commit message 说清动机与语义）
2. 本地测试全绿
3. 提 PR：描述动机、改动语义、测试方式；涉及安全边界的按上文显式说明
4. 维护者 squash-merge 或 rebase-merge 保持主线线性

## 许可

贡献以 AGPL-3.0 进入本项目（DCO 已含此意）。</