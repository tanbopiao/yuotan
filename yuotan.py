#!/usr/bin/env python3
"""yuotan（钥探）——本地优先的凭据扫描与防泄漏工具。

纯标准库单文件：CLI（scan/redact/block/mode/patterns/custom）与 MCP stdio 同仓。
模式形态对齐上游 solongate/agent-security（Apache-2.0）的公开文档命名，本实现无源码血缘。
命中仅为疑似凭据，须人工复核后才处置；扫描对象永不出本工具。
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

VERSION = "0.1.0"

# ---- 内置模式库（形态均为各厂商文档公布的公开格式，误报难免，出域前人工复核）----
BUILTIN_PATTERNS = [
    ("Stripe live key", re.compile(r"sk_live_[A-Za-z0-9]{24}")),
    ("Stripe test key", re.compile(r"sk_test_[A-Za-z0-9]{24}")),
    ("Stripe restricted key", re.compile(r"rk_live_[A-Za-z0-9]{24}")),
    ("Hugging Face token", re.compile(r"hf_[A-Za-z0-9]{34}")),
    ("Groq key", re.compile(r"gsk_[A-Za-z0-9]{20,}")),
    ("OpenAI key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("Anthropic key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Alibaba access key", re.compile(r"LTAI[A-Za-z0-9_-]{12,}")),
    ("Tencent secret id", re.compile(r"AKID[0-9A-Z]{18}")),
    ("GitHub token", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("GitHub fine-grained PAT", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("GitLab token", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[A-Za-z0-9_-]+")),
    ("Discord bot token", re.compile(r"[MN][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}")),
    ("Discord webhook", re.compile(r"https://discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+")),
    ("SendGrid key", re.compile(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}")),
    ("Twilio key", re.compile(r"SK[0-9a-f]{32}")),
    ("Twilio account SID", re.compile(r"AC[0-9a-f]{32}")),
    ("npm token", re.compile(r"npm_[A-Za-z0-9]{36}")),
    ("PyPI token", re.compile(r"pypi-[A-Za-z0-9_-]{50,}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("Google OAuth token", re.compile(r"gho_[A-Za-z0-9]{30,}")),
    ("Bearer token", re.compile(r"bearer\s+[A-Za-z0-9._-]{20,}", re.IGNORECASE)),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    ("Telegram bot token", re.compile(r"\d{8,10}:AA[E-Za-z0-9_-]{33}")),
    ("MongoDB SRV URI", re.compile(r"mongodb(\+srv)?://[^\s:/]+:[^\s@]+@[^\s/]+")),
    ("Sentry DSN", re.compile(r"https://[0-9a-f]{32}@o[0-9]+\.ingest\.sentry\.io/[0-9]+")),
    ("PostHog key", re.compile(r"phc_[A-Za-z0-9]{20,}")),
    ("Shopify token", re.compile(r"shpat_[A-Za-z0-9]{20,}")),
    ("HashiCorp Vault token", re.compile(r"hvs\.[A-Za-z0-9_-]{16,}")),
    ("New Relic key", re.compile(r"NR[A-Z0-9]{16}")),
    ("Grafana token", re.compile(r"glc_[A-Za-z0-9]{10,}")),
    ("Razorpay key", re.compile(r"rzp_[A-Za-z0-9]{16,}")),
    ("Figma token", re.compile(r"figd_[A-Za-z0-9]{40}")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
]

BUILTIN_NAMES = {name for name, _ in BUILTIN_PATTERNS}

DEFAULT_STATE = {
    "mode": "detect",
    "enabled": sorted(BUILTIN_NAMES),
    "custom": [],
}


def state_path(flag=None):
    if flag:
        return Path(flag).expanduser()
    home = os.path.expanduser("~")
    return Path(home) / ".yuotan" / "state.json"


def _norm(path):
    return path if isinstance(path, Path) else Path(path).expanduser()


def load_state(path):
    path = _norm(path)
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError:
            print("状态文件损坏，按默认状态重建", file=sys.stderr)
        else:
            merged = json.loads(json.dumps(DEFAULT_STATE))
            merged.update(data)
            merged.setdefault("custom", [])
            return merged
    return json.loads(json.dumps(DEFAULT_STATE))


def save_state(path, state):
    path = _norm(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2))


def active_regexes(state):
    """返回 [(名字, 正则)]，自定义模式优先于内置同名项，按优先级顺序执行。"""
    enabled = set(state.get("enabled", []))
    out = []
    for name, rx in BUILTIN_PATTERNS:
        if name in enabled:
            out.append((name, rx))
    for c in state.get("custom", []):
        out.append((c["name"], re.compile(c["re"])))
    return out


def scan(text, regexes):
    hits = []
    for name, rx in regexes:
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            hits.append({
                "pattern": name,
                "line": line,
                "match": m.group(0),
                "start": m.start(),
                "end": m.end(),
            })
    hits.sort(key=lambda h: (h["start"], h["end"]))
    return hits


def redact(text, hits):
    out = text
    for h in sorted(hits, key=lambda x: x["start"], reverse=True):
        out = out[: h["start"]] + "****" + out[h["end"] :]
    return out


def do_scan(args, state, regexes):
    sources = args.files or ["-"]
    total = 0
    for src in sources:
        if src != "-" and Path(src).is_dir():
            print(f"{src}: 是目录，跳过（scan 只接受文件或 -）", file=sys.stderr)
            continue
        text = sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8")
        hits = scan(text, regexes)
        total += len(hits)
        if args.json:
            print(json.dumps({"source": src, "mode": state["mode"], "findings": hits}, ensure_ascii=False, indent=2))
        else:
            if not hits:
                print(f"{src}: 干净")
            for h in hits:
                print(f"{src}:{h['line']}  [{h['pattern']}]  {h['match'][:24]}{'…' if len(h['match']) > 24 else ''}")
    return 1 if (total and state["mode"] == "block") else 0


def do_redact(args, state, regexes):
    sources = args.files or ["-"]
    for src in sources:
        text = sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8")
        hits = scan(text, regexes)
        if args.json:
            print(json.dumps({"source": src, "redacted": redact(text, hits)}, ensure_ascii=False))
        else:
            print(redact(text, hits))
    return 0


def do_block(args, state, regexes):
    # block 子命令不读档位：有命中即拒绝，与 detect/redact 模式解耦。
    sources = args.files or ["-"]
    total = 0
    for src in sources:
        if src != "-" and Path(src).is_dir():
            print(f"{src}: 是目录，跳过（scan 只接受文件或 -）", file=sys.stderr)
            continue
        text = sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8")
        hits = scan(text, regexes)
        total += len(hits)
        if args.json:
            print(json.dumps({"source": src, "mode": state["mode"], "findings": hits}, ensure_ascii=False, indent=2))
        else:
            if not hits:
                print(f"{src}: 干净")
            for h in hits:
                print(f"{src}:{h['line']}  [{h['pattern']}]  {h['match'][:24]}{'…' if len(h['match']) > 24 else ''}")
    if total:
        print("REFUSED：存在疑似凭据命中，block 拒绝放行", file=sys.stderr)
        return 1
    return 0


def do_mode(args, state):
    if args.value not in ("off", "detect", "redact", "block"):
        print("Usage: yuotan mode <off|detect|redact|block>", file=sys.stderr)
        return 2
    state["mode"] = args.value
    save_state(args.state, state)
    print(f"mode → {args.value}")
    return 0


def do_patterns(args, state):
    enabled = set(state.get("enabled", []))
    rows = [[("●" if n in enabled else "○"), n] for n, _ in BUILTIN_PATTERNS]
    if args.json:
        print(json.dumps({"mode": state["mode"], "enabled": sorted(enabled), "available": sorted(BUILTIN_NAMES)}, ensure_ascii=False, indent=2))
    else:
        print(f"mode: {state['mode']}")
        for mark, n in rows:
            print(f"  {mark} {n}")
        for c in state.get("custom", []):
            print(f"  ● custom: {c['name']}  {c['re']}")
    return 0


def do_custom(args, state):
    customs = state.setdefault("custom", [])
    if args.action == "list":
        for c in customs:
            print(f"{c['name']}  {c['re']}")
        return 0
    if args.action == "add":
        name = args.name or args.target
        if not name or not args.re:
            print("Usage: yuotan custom add <name> --re '<regex>'  （或 --name X --re '<regex>'）", file=sys.stderr)
            return 2
        customs[:] = [c for c in customs if c["name"] != name]
        customs.append({"name": name, "re": args.re})
        save_state(args.state, state)
        print(f"custom added: {name}")
        return 0
    if args.action == "remove":
        name = args.name or args.target
        if not name:
            print("Usage: yuotan custom remove <name>", file=sys.stderr)
            return 2
        customs[:] = [c for c in customs if c["name"] != name]
        save_state(args.state, state)
        print(f"custom removed: {name}")
        return 0
    return 2


def toggle_pattern(args, state):
    enabled = set(state.get("enabled", []))
    if args.pattern not in BUILTIN_NAMES:
        print(f"Unknown pattern: {args.pattern}. Run 'yuotan patterns' to list.", file=sys.stderr)
        return 1
    if args.action == "enable":
        enabled.add(args.pattern)
    else:
        enabled.discard(args.pattern)
    state["enabled"] = sorted(enabled)
    save_state(args.state, state)
    print(f"{args.pattern} → {'enabled' if args.action == 'enable' else 'disabled'}")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="yuotan", description="本地优先的凭据扫描与防泄漏工具")
    p.add_argument("--mcp", action="store_true", help="以 MCP stdio 服务运行")
    p.add_argument("--state", default=None, help="状态文件路径（默认 ~/.yuotan/state.json）")
    sub = p.add_subparsers(dest="cmd")

    q = sub.add_parser("scan", help="扫描文本/文件中的疑似凭据命中")
    q.add_argument("files", nargs="*")
    q.add_argument("--json", action="store_true")

    r = sub.add_parser("redact", help="打码输出（命中位置替换 ****）")
    r.add_argument("files", nargs="*")
    r.add_argument("--json", action="store_true")

    b = sub.add_parser("block", help="有命中即拒绝放行（exit 1）")
    b.add_argument("files", nargs="*")
    b.add_argument("--json", action="store_true")

    m = sub.add_parser("mode", help="设置处置档位")
    m.add_argument("value", choices=["off", "detect", "redact", "block"])

    pt = sub.add_parser("patterns", help="查看/开关内置模式")
    pt.add_argument("--json", action="store_true")
    pt.add_argument("--enable", dest="action", action="store_const", const="enable", default=None)
    pt.add_argument("--disable", dest="action", action="store_const", const="disable", default=None)
    pt.add_argument("pattern", nargs="?")

    cu = sub.add_parser("custom", help="管理自定义模式")
    cu.add_argument("action", choices=["add", "remove", "list"])
    cu.add_argument("target", nargs="?", default=None, help="模式名（remove 时必填；add 时等同于 --name）")
    cu.add_argument("--name", default=None)
    cu.add_argument("--re", default=None)
    return p


def run_mcp():
    import threading

    state = load_state(state_path())

    def handle(msg):
        method = msg.get("method")
        mid = msg.get("id")
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "yuotan", "version": VERSION},
                },
            }
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            defs = [
                {"name": "yao_scan", "description": "扫描文本中的疑似凭据命中（遵循当前模式）", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
                {"name": "yao_redact", "description": "对文本中的疑似凭据打码", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
                {"name": "yao_block", "description": "有命中即拒绝放行", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
                {"name": "yao_patterns", "description": "列出模式清单与当前档位", "inputSchema": {"type": "object", "properties": {}}},
                {"name": "yao_custom", "description": "管理自定义模式（add/remove/list）", "inputSchema": {"type": "object", "properties": {"action": {"type": "string"}, "name": {"type": "string"}, "re": {"type": "string"}}}},
            ]
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": defs}}
        if method == "tools/call":
            name = msg["params"]["name"]
            args = msg["params"].get("arguments", {})
            st = load_state(state_path())
            rx = active_regexes(st)
            if name == "yao_scan":
                hits = scan(args.get("text", ""), rx)
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps({"mode": st["mode"], "findings": hits}, ensure_ascii=False, indent=2)}]}}
            if name == "yao_redact":
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": redact(args.get("text", ""), scan(args.get("text", ""), rx))}]}}
            if name == "yao_block":
                hits = scan(args.get("text", ""), rx)
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": ("REFUSED" if hits else "CLEAN") + ("（block 拒绝放行）" if hits else "")}]}}
            if name == "yao_patterns":
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps({"mode": st["mode"], "enabled": st.get("enabled"), "custom": st.get("custom", [])}, ensure_ascii=False, indent=2)}]}}
            if name == "yao_custom":
                customs = st.setdefault("custom", [])
                if args.get("action") == "add":
                    customs[:] = [c for c in customs if c["name"] != args.get("name")]
                    customs.append({"name": args.get("name"), "re": args.get("re")})
                    save_state(state_path(), st)
                    return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"custom added: {args.get('name')}"}]}}
                if args.get("action") == "remove":
                    customs[:] = [c for c in customs if c["name"] != args.get("name")]
                    save_state(state_path(), st)
                    return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"custom removed: {args.get('name')}"}]}}
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(customs, ensure_ascii=False, indent=2)}]}}
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"unknown method {method}"}}

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("method") == "notifications/initialized":
            continue
        if msg.get("method") == "shutdown":
            break
        resp = handle(msg)
        if resp:
            print(json.dumps(resp), flush=True)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    state_flag = None
    rest = []
    i = 0
    while i < len(argv):
        if argv[i] == "--state" and i + 1 < len(argv):
            state_flag = argv[i + 1]
            i += 2
        else:
            rest.append(argv[i])
            i += 1
    parser = build_parser()
    args = parser.parse_args(rest)
    if state_flag:
        args.state = state_flag
    if args.mcp:
        run_mcp()
        return 0
    st_path = state_path(args.state)
    args.state = st_path  # 子命令统一经此路径读写状态
    state = load_state(st_path)
    regexes = active_regexes(state)
    cmd = args.cmd
    if cmd == "scan":
        return do_scan(args, state, regexes)
    if cmd == "redact":
        return do_redact(args, state, regexes)
    if cmd == "block":
        return do_block(args, state, regexes)
    if cmd == "mode":
        return do_mode(args, state)
    if cmd == "patterns":
        if args.pattern:
            return toggle_pattern(args, state)
        return do_patterns(args, state)
    if cmd == "custom":
        return do_custom(args, state)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
