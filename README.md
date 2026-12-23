<!-- mcp-name: io.github.tanbopiao/yuotan -->

# 钥探（yuotan）

本地优先的凭据扫描与防泄漏工具：正则模式库识别密钥类敏感凭据，支持 off / detect / redact / block 四档处置与自定义模式，纯标准库单文件实现。

## 核心价值

- **零依赖单文件**：纯 Python 标准库，CLI 与 MCP 同仓，不碰网络即可跑。
- **内置 25+ 模式库**：覆盖 AWS、GitHub、GitLab、Slack、Stripe、OpenAI、Google、Twilio、PyPI、Telegram 等主流平台密钥形态，均以各厂商文档公布的前缀为识别依据。
- **四档处置模式**：off 观察 / detect 仅记录 / redact 打码输出 / block 拒绝放行——闸门管「该不该调」，模式管「内容能不能出去」。
- **可扩展自定义模式**：`custom add --name X --re '<regex>'` 随时补新形态，遵循上游「独有可文档化前缀才入库」原则，误报难免、出域前人工复核。

## 上手三步

```bash
pip install yuotan
yuotan scan secrets.txt          # 检测并列出命中（默认 detect 档）
yuotan mode redact               # 切到打档
yuotan redact secrets.txt        # 命中位置全部打码输出
yuotan block payload.txt         # 有命中即拒绝，exit 1
```

MCP 入口：`yuotan --mcp`（stdio，五工具 yao_ 前缀：scan / redact / block / patterns / custom）。

## Agent 一键接入

```bash
pip install yuotan
```

- 自装手册：[docs/agent-setup.md](docs/agent-setup.md)
- 技能卡：[SKILL.md](SKILL.md)

## 模式纪律

- 模式清单对齐上游 `solongate/agent-security`（Apache-2.0）命名与形态，仅作公开文档事实的复刻，无源码血缘。
- 只报「形似」，不报「属实」：命中仅为疑似凭据，须人工复核后才处置。
- 密钥永不出本工具：扫描对象是本地文件/文本本身，不上传任何内容。

## 许可证与致谢

Apache-2.0。思路与模式命名参考 solongate/agent-security（Apache-2.0，本地优先 AI coding agent 安全网关），密钥形态均为各厂商文档公布的公开格式。
