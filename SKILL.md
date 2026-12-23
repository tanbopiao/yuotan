---
name: yuotan
description: 本地优先的凭据扫描与防泄漏工具：25+ 平台密钥模式库、off/detect/redact/block 四档处置、自定义模式扩展，纯标准库单文件。需要在出域前扫描文本或文件中的密钥凭据时使用。
---

# yuotan

钥探 yuotan 的模式库以各厂商文档公布的前缀为识别依据，误报难免、出域前人工复核。

## 何时使用

- 需要在提交、发送或出域前扫描文本/文件中是否泄漏密钥类凭据
- 需要对命中内容打码（redact）或拒绝放行（block）
- 需要离线、零依赖的 DLP 自查

## 最小用法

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
