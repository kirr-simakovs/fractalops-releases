#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Zero-Egress Local MCP Stdio Server (`fractalops_mcp_server.py` v1.3.0).
Stdlib-only JSON-RPC 2.0 server exposing strictly READ-ONLY / LOCAL diagnostics to ANY MCP-compatible
AI IDE / ADE (Claude Desktop, Claude Code, Cursor, Grok Builder, Windsurf, Cline, Kimi, Antigravity):
  1. `fops_diagnose`: Prescriptive Fractional AI CTO diagnosis (0..3 findings, zero filler).
  2. `fops_audit`: Symlink-aware security & Context Tax audit.
  3. `fops_scorecard`: Aggregate Before/After efficiency KPIs.
  4. `fops_delivery_audit`: Delivery, Zombie-PR, Band-Aid Hotspot & Half-Deploy (`INV-DONE-EQUALS-LIVE-SHA`) engine.
  5. `fops_egress_preview`: Local zero-egress `FOPS_EGRESS_AUDIT=1` secret/PII scrubber & byte manifest preview.
  6. `fops_feedback_digest`: Ranked local zero-PII Data-Driven Evolution hypothesis digest.
Zero network calls from MCP tools; `FOPS_OFFLINE_ONLY=1` enforced on egress preview.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

CORE_SCRIPTS = Path(__file__).resolve().parent.parent / "core" / "scripts"
if CORE_SCRIPTS.is_dir() and str(CORE_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(CORE_SCRIPTS))
SIBLING_SCRIPTS = Path(__file__).resolve().parent
if str(SIBLING_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SIBLING_SCRIPTS))

from fops_agent_env_audit import audit_agent_environment  # noqa: E402
from fops_cto_diagnose import diagnose  # noqa: E402
from fops_cross_repo_coupling import analyze_cross_repo_coupling  # noqa: E402
from fops_delivery_audit import build_delivery_report  # noqa: E402
from fops_done_gate import audit_products_portfolio, build_daily_stuck_digest, default_ledger_path  # noqa: E402
from fops_efficiency_metrics import build_scorecard  # noqa: E402
from fops_egress_council import load_git_staged_diff, run_council_cli  # noqa: E402
from fops_feedback_loop import build_evolution_digest  # noqa: E402
from fops_workspace_audit import audit_workspace  # noqa: E402

VERSION = "1.6.3"

TOOLS = [
    {
        "name": "fops_diagnose",
        "description": "Read-only, zero-egress Prescriptive Fractional AI CTO diagnosis returning 0-3 evidence-backed recommendations with rollback commands.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "auto_projects": {"type": "boolean", "default": False},
                "days": {"type": "integer", "default": 14},
            },
        },
    },
    {
        "name": "fops_audit",
        "description": "Read-only symlink-aware workspace security & Context Tax audit (includes ~/.claude/rules/*.md; preserves 100% of owner rules).",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "default": "."}},
        },
    },
    {
        "name": "fops_scorecard",
        "description": "Zero-egress aggregate Before/After efficiency scorecard (Context Tax, conventional-commit-aware rework signal, prompt-cache hit %).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "days": {"type": "integer", "default": 14},
            },
        },
    },
    {
        "name": "fops_delivery_audit",
        "description": "Zero-egress Delivery, Zombie-PR & Anti-Band-Aid engine: detects module band-aid hotspots, fix/hotfix rework ratio, stale/duplicate PR queues, and half-deploy SHA skew.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "days": {"type": "integer", "default": 30},
                "stale_days": {"type": "integer", "default": 3},
                "check_gh_prs": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "fops_egress_preview",
        "description": "Mandatory local FOPS_EGRESS_AUDIT=1 secret/PII scrubber preview for pre-merge /council diffs. Never sends bytes externally from MCP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "text": {"type": "string", "default": ""},
            },
        },
    },
    {
        "name": "fops_feedback_digest",
        "description": "Read-only local zero-PII Data-Driven Evolution hypothesis digest aggregated from A2A CustDev & delivery friction signals.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "fops_done_gate",
        "description": "Zero-egress Multi-Product Deploy Drift (per-product main SHA, docs-only diff filter, Fly image tag parser) & Task Delivery Ledger Done Gate.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "products_file": {"type": "string", "default": ""},
                "ledger_file": {"type": "string", "default": ""},
                "daily_stuck": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "fops_cross_repo_coupling",
        "description": "Zero-egress Cross-Repo Coupling, Shared DB Migration Parity & Pre-Merge Deploy Order Engine across ~/FractalOps/products.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "products_file": {"type": "string", "default": ""},
                "target_product": {"type": "string", "default": ""},
            },
        },
    },
    {
        "name": "fops_agent_env_audit",
        "description": "Zero-egress Read-Only Claude Code + Codex Agent Environment Auditor (contradictions, duplications, stale refs, context bloat, Claude<->Codex parity gaps). Returns ONLY paths & finding types; stages local per-file diff proposals.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "claude_dir": {"type": "string", "default": "~/.claude"},
                "codex_dir": {"type": "string", "default": "~/.codex"},
                "repos": {"type": "array", "items": {"type": "string"}, "default": []},
                "exclude_rules": {"type": "array", "items": {"type": "string"}, "default": []},
                "include_rules": {"type": "array", "items": {"type": "string"}, "default": []},
            },
        },
    },
]


def handle_request(req: dict) -> dict | None:
    mid = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "fractalops-evolution-local-mcp", "version": VERSION},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        target = Path(str(args.get("path", "."))).expanduser().resolve()
        if name == "fops_diagnose":
            res = diagnose(target, days=int(args.get("days", 14)), auto_projects=bool(args.get("auto_projects", False)))
        elif name == "fops_audit":
            res = audit_workspace(target)
        elif name == "fops_scorecard":
            res = build_scorecard(target, days=int(args.get("days", 14)))
        elif name == "fops_delivery_audit":
            res = build_delivery_report(
                target,
                days=int(args.get("days", 30)),
                stale_days=int(args.get("stale_days", 3)),
                check_gh_prs=bool(args.get("check_gh_prs", False)),
            )
        elif name == "fops_egress_preview":
            raw = str(args.get("text", "")) or load_git_staged_diff(target)
            res = run_council_cli(raw, allow_egress=False)
        elif name == "fops_feedback_digest":
            res = build_evolution_digest()
        elif name == "fops_done_gate":
            p_file = Path(str(args.get("products_file") or "")).expanduser() if args.get("products_file") else (Path.home() / "FractalOps" / "products.json")
            l_file = Path(str(args.get("ledger_file") or "")).expanduser() if args.get("ledger_file") else default_ledger_path()
            p_rep = None
            if p_file.is_file():
                p_rep = audit_products_portfolio(json.loads(p_file.read_text(encoding="utf-8")))
            if bool(args.get("daily_stuck", False)):
                res = build_daily_stuck_digest(l_file, portfolio_report=p_rep)
            else:
                res = p_rep or build_daily_stuck_digest(l_file, portfolio_report=None)
        elif name == "fops_cross_repo_coupling":
            p_file = Path(str(args.get("products_file") or "")).expanduser() if args.get("products_file") else (Path.home() / "FractalOps" / "products.json")
            if p_file.is_file():
                res = analyze_cross_repo_coupling(
                    json.loads(p_file.read_text(encoding="utf-8")),
                    target_product=str(args.get("target_product") or ""),
                )
            else:
                res = {"ok": True, "note": "No ~/FractalOps/products.json found."}
        elif name == "fops_agent_env_audit":
            c_dir = Path(str(args.get("claude_dir") or "~/.claude")).expanduser()
            x_dir = Path(str(args.get("codex_dir") or "~/.codex")).expanduser()
            raw_repos = args.get("repos") or []
            repo_specs = [
                {"id": Path(str(r)).expanduser().resolve().name, "repo_path": str(Path(str(r)).expanduser().resolve()), "branch": "main"}
                for r in raw_repos if Path(str(r)).expanduser().is_dir()
            ]
            excl = {str(x).strip() for x in (args.get("exclude_rules") or []) if str(x).strip()}
            incl = {str(x).strip() for x in (args.get("include_rules") or []) if str(x).strip()}
            res = audit_agent_environment(
                claude_dir=c_dir, codex_dir=x_dir, repos=repo_specs,
                save_proposals=True, exclude_rules=excl, include_rules=incl,
            )
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]},
        }
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def run_self_test() -> int:
    r_init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    r_list = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    synth_tok = "sk_" + "live_" + "51TestSecretValue9999999999"
    r_prev = handle_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "fops_egress_preview", "arguments": {"text": f"token={synth_tok}"}},
    })
    assert r_init and r_init["result"]["serverInfo"]["version"] == VERSION
    assert r_list and len(r_list["result"]["tools"]) == 9
    assert r_prev and synth_tok not in r_prev["result"]["content"][0]["text"]
    print(json.dumps({
        "self_test": "PASS",
        "version": VERSION,
        "tools": [t["name"] for t in r_list["result"]["tools"]],
        "mode": "STDLIB_JSONRPC_ZERO_EGRESS",
    }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Local Zero-Egress MCP Server (v{VERSION})")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(exc)[:160]}}) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
