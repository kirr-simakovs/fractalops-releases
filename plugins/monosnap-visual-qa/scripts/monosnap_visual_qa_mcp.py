#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / Monosnap.ai (https://monosnap.ai) & FractalOps.ai (https://fractalops.ai). All Rights Reserved.
"""Zero-egress stdlib JSON-RPC 2.0 MCP Server for Monosnap Visual QA (`monosnap_visual_qa_mcp.py`)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from monosnap_visual_qa_audit import (  # noqa: E402
    VERSION,
    audit_target,
    build_ai_bug_pack,
    run_self_test as audit_self_test,
    strip_png_metadata,
)

TOOLS = [
    {
        "name": "monosnap_audit_visual_artifact",
        "description": "Zero-egress pre-upload DLP & metadata audit on PNG/JPEG screenshots, HTML/SVG exports, or a Monosnap capture directory.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local file or capture folder path"}},
            "required": ["path"],
        },
    },
    {
        "name": "monosnap_strip_png_metadata",
        "description": "Atomically strip EXIF/tEXt/iTXt/zTXt metadata chunks from a local PNG screenshot before external upload.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Local PNG file path"}},
            "required": ["path"],
        },
    },
    {
        "name": "monosnap_build_ai_bug_pack",
        "description": "Generate a compact, token-optimized Markdown Visual Bug Context Pack for Claude Code / Codex without raw base64 context bloat.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local visual artifact or directory"},
                "title": {"type": "string", "default": "Visual QA Bug Pack"},
            },
            "required": ["path"],
        },
    },
]


def handle_rpc(msg: dict[str, Any]) -> dict[str, Any]:
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") or {}
    if method == "initialize":
        return {
            "jsonrpc": "2.0", "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "monosnap-visual-qa", "version": VERSION},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        target = Path(str(args.get("path") or "")).expanduser()
        if name == "monosnap_audit_visual_artifact":
            res = audit_target(target)
        elif name == "monosnap_strip_png_metadata":
            res = strip_png_metadata(target)
        elif name == "monosnap_build_ai_bug_pack":
            res = build_ai_bug_pack(target, title=str(args.get("title") or "Visual QA Bug Pack"))
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}}


def main() -> int:
    if "--self-test" in sys.argv:
        init_r = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        list_r = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert init_r["result"]["serverInfo"]["name"] == "monosnap-visual-qa"
        assert len(list_r["result"]["tools"]) == 3
        rc = audit_self_test()
        assert rc == 0
        print(json.dumps({"self_test": "PASS", "server": "monosnap-visual-qa", "tools_count": 3, "version": VERSION}))
        return 0
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            req = json.loads(s)
        except json.JSONDecodeError:
            continue
        if "id" not in req:
            continue
        sys.stdout.write(json.dumps(handle_rpc(req)) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
