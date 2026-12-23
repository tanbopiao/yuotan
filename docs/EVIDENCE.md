# EVIDENCE · 声称即对账

## 声称即对账表

| 产品声称 | 证据类型 | 如何复现 | 预期结果 |
| --- | --- | --- | --- |
| 内置 25+ 模式库，覆盖 AWS、GitHub、GitLab、Slack、Stripe、OpenAI、Google、Twilio、PyPI、Telegram 等主流平台密钥形态 | 功能实测 | 构造含测试前缀的样本文件后 yuotan scan | 各平台命中被正确识别 |
| 四档处置模式 off/detect/redact/block | 功能实测 | yuotan mode redact 后 yuotan redact secrets.txt | 命中位置全部打码输出 |
| 可扩展自定义模式（custom add） | 功能实测 | yuotan custom add --name X --re '<regex>' 后重扫 | 自定义模式参与扫描 |
| 零依赖、不碰网络 | 环境实测 | 断网环境运行扫描 | 正常工作，无网络请求 |

> 性能与规模数字以本机重跑为准；本表不承诺跨机一致的具体数值。

## 一键复现

```bash
pip install yuotan
python test_yuotan.py
```

## 回链

维护者站点与成果总册：[huodouai.com](https://huodouai.com)