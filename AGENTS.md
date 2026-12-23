# AGENTS.md — 给智能体的仓库说明

**yuotan**：钥探 yuotan 的模式库以各厂商文档公布的前缀为识别依据，误报难免、出域前人工复核。

## 仓库结构

- `yuotan.py（单文件主体：模式库＋四档处置＋CLI）`
- `test_yuotan.py（红蓝自攻）`
- `pyproject.toml`

## 常用命令

```bash
pip install yuotan
yuotan scan secrets.txt          # 检测并列出命中（默认 detect 档）
yuotan mode redact               # 切到打码档
yuotan redact secrets.txt        # 命中位置全部打码输出
yuotan block secrets.txt         # 命中即拒绝放行
yuotan custom add --name X --re '<regex>'   # 自定义模式
```

## 自检

```bash
python test_yuotan.py
```

## 约定

- 修改代码后先跑自检再提交；自检命令见上。
- 只注入缺失项，已有内容只增不改不删。
- 公开仓不含凭据、内部标识与数据目录；push 前核对 `git status`。

## 归属与上游

模式复刻 solongate/agent-security 公开文档形态（DLP 候选 A）。

## 给智能体的提示

- 本仓定位与用法以 README 为准；接入步骤见 `docs/agent-setup.md`；声称与对账见 `docs/EVIDENCE.md`。
