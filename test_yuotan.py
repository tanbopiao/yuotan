#!/usr/bin/env python3
"""钥探红蓝自攻：全部用例使用合成样本（AWS 官方文档示例形态等），不含真实凭据。

37 项全绿判定：每条内置模式至少一条命中样本 + 红线样本必须 miss；
档位状态机、打码确定性、JSON 输出、自定义模式增删查、CLI exit 码。
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("yuotan", Path(__file__).parent / "yuotan.py")
yuotan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(yuotan)

FAIL = 0
PASS = 0


def check(label, cond):
    global FAIL, PASS
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print(f"FAIL: {label}")


RX = yuotan.active_regexes({"enabled": sorted(yuotan.BUILTIN_NAMES), "custom": []})

# 默认状态文件隔离：清理手工调试污染
default_state = Path.home() / ".yuotan" / "state.json"
if default_state.exists():
    default_state.unlink()

SAMPLES = {
    "AWS access key": "AKIAIOSFODNN7EXAMPLE",
    "Private key block": "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
    "Anthropic key": "sk-ant-api03-syn0123456789abcdefghijklmnopqrstuvwxyzABCDEF",
    "GitHub token": "ghp_" + "A" * 36,
    "GitHub fine-grained PAT": "github_pat_" + "Xy1_" + "B" * 18,
    "GitLab token": "glpat-" + "C" * 22,
    "Slack token": "xoxb-" + "D" * 30,
    "Slack webhook": "https://hooks.slack.com/services/T01ABC/B02XYZ/deadbeefdeadbeefdeadbeefdeadbeef",
    "Stripe live key": "sk_live_" + "E" * 24,
    "SendGrid key": "SG." + "F" * 22 + "." + "G" * 43,
    "Twilio key": "SK" + "0123456789abcdef" * 2,
    "Twilio account SID": "AC" + "fedcba9876543210" * 2,
    "npm token": "npm_" + "H" * 36,
    "JWT": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
    "Bearer token": "Bearer " + "I" * 40,
    "Google API key": "AIza" + "J" * 35,
    "Alibaba access key": "LTAI" + "K" * 16,
    "Tencent secret id": "AKID" + "L" * 18,
    "Hugging Face token": "hf_" + "M" * 34,
    "Groq key": "gsk_" + "N" * 24,
    "OpenAI key": "sk-proj-" + "O" * 30,
    "PyPI token": "pypi-" + "P" * 52,
    "Telegram bot token": "123456789:AA" + "Q" * 33,
    "MongoDB SRV URI": "mongodb+srv://user:pass@cluster0.example.net/db",
    "Sentry DSN": "https://" + "0123456789abcdef" * 2 + "@o12345.ingest.sentry.io/67890",
    "PostHog key": "phc_" + "S" * 24,
    "Shopify token": "shpat_" + "T" * 24,
    "HashiCorp Vault token": "hvs." + "U" * 24,
    "New Relic key": "NR" + "V" * 16,
    "Grafana token": "glc_" + "W" * 12,
    "Razorpay key": "rzp_" + "X" * 18,
    "Figma token": "figd_" + "Y" * 40,
    "Discord bot token": "M" + "Z" * 23 + ".abc123." + "G" * 27,
    "Discord webhook": "https://discord.com/api/webhooks/1234567890/AbCdEf",
}

MISSES = [
    "这是一段干净的本机说明文字，不含任何密钥形态。",
    "AKIA + 16 位才是 AWS 形态，此处 AKIA123 只有后缀不完整",
    "sk_live_short 只有 10 位，不构成 Stripe 形态",
    "my github token is expired and rotated last week",
    "-----BEGIN CERTIFICATE-----\nnot a private key\n-----END CERTIFICATE-----",
]

# ---- 单元：命中与漏报 ----
for name, sample in SAMPLES.items():
    rx = next((r for n, r in yuotan.BUILTIN_PATTERNS if n == name), None)
    if rx is None:
        check(f"pattern registered: {name}", False)
        continue
    check(f"hit: {name}", rx.search(sample) is not None)
for s in MISSES:
    hits = yuotan.scan(s, RX)
    check(f"miss: {s[:24]}…", len(hits) == 0)

# ---- 单元：扫描结果结构 ----
text = "key=AKIAIOSFODNN7EXAMPLE end"
hits = yuotan.scan(text, RX)
check("scan finds aws", len(hits) == 1 and hits[0]["pattern"] == "AWS access key")
check("scan line number", hits[0]["line"] == 1)

# ---- 单元：打码确定性 ----
masked = yuotan.redact(text, hits)
check("redact masks", masked == "key=**** end")
check("redact idempotent", yuotan.redact(masked, yuotan.scan(masked, RX)) == masked)

# ---- 单元：档位状态机 ----
with tempfile.TemporaryDirectory() as d:
    sp = Path(d) / "state.json"
    st = yuotan.load_state(sp)
    check("default mode detect", st["mode"] == "detect")
    yuotan.save_state(sp, st)
    check("state file persisted", sp.exists())
    st2 = yuotan.load_state(sp)
    check("state reload", st2["mode"] == "detect")
    check("toggle off", subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "mode", "block", "--state", str(sp)], capture_output=True).returncode == 0)
    st3 = yuotan.load_state(sp)
    check("block persisted", st3["mode"] == "block")

# ---- 单元：CLI exit 码与 JSON ----
with tempfile.TemporaryDirectory() as d:
    f = Path(d) / "creds.txt"
    f.write_text("AKIAIOSFODNN7EXAMPLE\nclean line\n")
    p = subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "scan", str(f)], capture_output=True, text=True)
    check("cli scan exit 0", p.returncode == 0)
    check("cli scan output", "AWS access key" in p.stdout)
    p2 = subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "block", str(f), "--state", Path(d) / "s.json"], capture_output=True, text=True)
    check("cli block refuse", p2.returncode == 1 and "REFUSED" in p2.stderr)
    p3 = subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "scan", str(f), "--json"], capture_output=True, text=True)
    payload = json.loads(p3.stdout)
    check("cli json findings", len(payload["findings"]) == 1)
    # 状态影响：block 档 scan 也拒绝
    sp4 = Path(d) / "s2.json"
    yuotan.save_state(sp4, {"mode": "block", "enabled": sorted(yuotan.BUILTIN_NAMES), "custom": []})
    p4 = subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "scan", str(f), "--state", str(sp4)], capture_output=True, text=True)
    check("scan block档 exit 1", p4.returncode == 1)
    # 干净文件 block 不拒绝
    f2 = Path(d) / "clean.txt"
    f2.write_text("all clean here\n")
    p5 = subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "block", str(f2), "--state", str(sp4)], capture_output=True, text=True)
    check("cli block clean", p5.returncode == 0)
    # 打档输出
    p6 = subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "redact", str(f)], capture_output=True, text=True)
    check("cli redact masks", "AKIA" not in p6.stdout and "****" in p6.stdout)

# ---- 单元：自定义模式 ----
with tempfile.TemporaryDirectory() as d:
    sp = Path(d) / "state.json"
    st = yuotan.load_state(sp)
    yuotan.save_state(sp, st)
    rc = subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "custom", "add", "--name", "Acme key", "--re", "ACME-[A-Z0-9]{8}", "--state", str(sp)], capture_output=True, text=True)
    check("custom add", rc.returncode == 0)
    st = yuotan.load_state(sp)
    check("custom persisted", any(c["name"] == "Acme key" for c in st["custom"]))
    rx2 = yuotan.active_regexes(st)
    hits = yuotan.scan("token ACME-AB12CD34 here", rx2)
    check("custom hit", any(h["pattern"] == "Acme key" for h in hits))
    rc2 = subprocess.run([sys.executable, str(Path(__file__).parent / "yuotan.py"), "custom", "remove", "Acme key", "--state", str(sp)], capture_output=True, text=True)
    check("custom remove", rc2.returncode == 0)
    st = yuotan.load_state(sp)
    check("custom gone", not any(c["name"] == "Acme key" for c in st["custom"]))

# ---- 单元：MCP stdio ----
with tempfile.TemporaryDirectory() as d:
    env = dict(os.environ)
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "yao_scan", "arguments": {"text": "aws AKIAIOSFODNN7EXAMPLE end"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "yao_redact", "arguments": {"text": "aws AKIAIOSFODNN7EXAMPLE end"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "yao_block", "arguments": {"text": "aws AKIAIOSFODNN7EXAMPLE end"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "yao_patterns", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "yao_custom", "arguments": {"action": "list"}}},
    ]
    proc = subprocess.Popen([sys.executable, str(Path(__file__).parent / "yuotan.py"), "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(Path(__file__).parent))
    for r in reqs:
        proc.stdin.write(json.dumps(r) + "\n")
    proc.stdin.close()
    resp_map = {}
    for line in proc.stdout:
        line = line.strip()
        if line:
            resp_map[json.loads(line).get("id")] = json.loads(line)
    proc.wait(timeout=10)
    check("mcp init serverInfo", resp_map.get(1, {}).get("result", {}).get("serverInfo", {}).get("name") == "yuotan")
    check("mcp scan hit", len(json.loads(resp_map[2]["result"]["content"][0]["text"])["findings"]) == 1)
    check("mcp redact", "AKIA" not in resp_map[3]["result"]["content"][0]["text"] and "****" in resp_map[3]["result"]["content"][0]["text"])
    check("mcp block refused", resp_map[4]["result"]["content"][0]["text"].startswith("REFUSED"))
    check("mcp patterns mode", json.loads(resp_map[5]["result"]["content"][0]["text"])["mode"] == "detect")
    check("mcp custom list", isinstance(json.loads(resp_map[6]["result"]["content"][0]["text"]), list))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
