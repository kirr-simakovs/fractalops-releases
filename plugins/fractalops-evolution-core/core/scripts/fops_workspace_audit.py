#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Read-Only Workspace Diagnostic (`fops_workspace_audit.py` v1.2.3 — Local Core, Zero-Egress).
- Strictly READ-ONLY, stdlib-only, ZERO network imports, ZERO secret reads.
- Symlink-aware cross-IDE parity (`CLAUDE.md -> AGENTS.md` = EXACT_SYMLINK_PARITY).
- INV-ZERO-LOSS-RULES: NEVER penalizes or suggests truncating long CLAUDE.md / AGENTS.md / rules files.
- Complete Context Tax: counts repo root instructions + `.claude/rules/*.md` + `~/.claude/rules/*.md` without double-counting symlinks.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from pathlib import Path

HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
INSTRUCTION_FILES = [
    "CLAUDE.md",
    "AGENTS.md",
    ".cursorrules",
    ".cursor/rules/fractalops-evolution.mdc",
    ".github/copilot-instructions.md",
    ".windsurfrules",
    ".claude/CLAUDE.md",
]


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4) if text else 0


def check_gitignore_covers_env(root: Path) -> bool:
    gi = root / ".gitignore"
    if not gi.exists():
        return False
    try:
        lines = [ln.strip() for ln in gi.read_text(encoding="utf-8", errors="replace").splitlines()]
    except OSError:
        return False
    return any(
        ln in {".env", ".env*", "*.env", ".env.local"} or ln.startswith(".env")
        for ln in lines
        if ln and not ln.startswith("#")
    )


def _safe_resolve_within(path: Path, allowed_root: Path) -> Path | None:
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(allowed_root.resolve())
        return resolved
    except Exception:
        return None


def scan_rules_dir(rules_dir: Path, label: str) -> dict:
    files = []
    total_tokens = 0
    total_lines = 0
    if rules_dir.exists() and rules_dir.is_dir():
        for p in sorted(rules_dir.glob("*.md")):
            try:
                resolved = p.resolve(strict=True)
                if not resolved.is_file():
                    continue
                text = resolved.read_text(encoding="utf-8", errors="replace")
                toks = estimate_tokens(text)
                lns = len(text.splitlines())
                total_tokens += toks
                total_lines += lns
                files.append({"file": p.name, "lines": lns, "est_tokens": toks, "is_symlink": p.is_symlink()})
            except OSError:
                continue
    return {"scope": label, "files_count": len(files), "total_lines": total_lines, "total_est_tokens": total_tokens, "files": files}


def detect_existing_memory(root: Path, global_rules_count: int) -> list[str]:
    detected = []
    candidates = [
        (".brain/STATE.md", ".brain/STATE.md"),
        (".brain/03_invariants.edn", ".brain/03_invariants.edn"),
        ("MEMORY.md", "MEMORY.md"),
        ("memory", "memory/"),
        (".claude/rules", ".claude/rules/"),
        ("HANDOVER.md", "HANDOVER.md"),
        ("RAG", "RAG/"),
    ]
    for rel, name in candidates:
        if (root / rel).exists():
            detected.append(name)
    if global_rules_count > 0:
        detected.append("~/.claude/rules/")
    return detected


def audit_workspace(root: Path, include_home_rules: bool = True, home_override: Path | None = None) -> dict:
    root = root.resolve()
    home_dir = home_override if home_override is not None else Path.home()
    security_findings = []
    optional_notes = []
    instr_stats = {}
    resolved_targets = {}
    unique_counted_targets = set()
    repo_instr_tokens = 0

    for rel in INSTRUCTION_FILES:
        p = root / rel
        if not p.exists() and not p.is_symlink():
            continue
        is_sym = p.is_symlink()
        target = _safe_resolve_within(p, root) if is_sym else (p.resolve() if p.is_file() else None)
        if target is None or not target.is_file():
            if is_sym:
                optional_notes.append({
                    "code": "EXTERNAL_OR_BROKEN_SYMLINK",
                    "file": rel,
                    "detail": f"{rel} points outside repository boundary or is broken; skipped for safety.",
                })
            continue
        text = target.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        toks = estimate_tokens(text)
        resolved_targets[rel] = target
        entry = {
            "lines": len(lines),
            "bytes": len(text.encode("utf-8")),
            "est_tokens": toks,
            "is_symlink": is_sym,
            "policy": "PRESERVED_INTACT_NEVER_TRUNCATE",
        }
        if is_sym:
            entry["symlink_target"] = str(target.relative_to(root))
        instr_stats[rel] = entry

        if target not in unique_counted_targets:
            unique_counted_targets.add(target)
            repo_instr_tokens += toks
            u_hits = HIDDEN_UNICODE_RE.findall(text)
            if u_hits:
                security_findings.append({
                    "severity": "CRITICAL",
                    "code": "HIDDEN_UNICODE_LLM01",
                    "file": rel,
                    "detail": f"Detected {len(u_hits)} invisible/bidi Unicode characters (OWASP LLM01 Trojan Source risk).",
                })

    claude_target = resolved_targets.get("CLAUDE.md") or resolved_targets.get(".claude/CLAUDE.md")
    agents_target = resolved_targets.get("AGENTS.md")
    if claude_target and agents_target and claude_target == agents_target:
        cross_ide_parity = "EXACT_SYMLINK_PARITY"
    elif claude_target and agents_target:
        cross_ide_parity = "BOTH_PRESENT"
    elif claude_target and not agents_target:
        cross_ide_parity = "CLAUDE_ONLY"
        optional_notes.append({
            "code": "OPTIONAL_CODEX_COMPANION",
            "detail": "CLAUDE.md found without AGENTS.md. Optional for Codex parity: symlink AGENTS.md -> CLAUDE.md.",
        })
    elif agents_target and not claude_target:
        cross_ide_parity = "CODEX_ONLY"
        optional_notes.append({
            "code": "OPTIONAL_CLAUDE_COMPANION",
            "detail": "AGENTS.md found without CLAUDE.md. Optional for Claude Code parity: symlink CLAUDE.md -> AGENTS.md.",
        })
    else:
        cross_ide_parity = "NONE_FOUND"

    repo_rules = scan_rules_dir(root / ".claude" / "rules", "repo:.claude/rules")
    home_rules = scan_rules_dir(home_dir / ".claude" / "rules", "global:~/.claude/rules") if include_home_rules else {
        "scope": "global:~/.claude/rules", "files_count": 0, "total_lines": 0, "total_est_tokens": 0, "files": []
    }
    total_context_tax_tokens = repo_instr_tokens + repo_rules["total_est_tokens"] + home_rules["total_est_tokens"]

    env_files = [p.name for p in root.glob(".env*") if p.is_file() and not p.name.endswith((".example", ".template", ".sample"))]
    gi_ok = check_gitignore_covers_env(root)
    if env_files and not gi_ok:
        security_findings.append({
            "severity": "CRITICAL",
            "code": "ENV_GITIGNORE_GAP",
            "file": ".gitignore",
            "detail": f"Found {len(env_files)} local .env file(s) without .env protection in .gitignore.",
        })

    memory_detected = detect_existing_memory(root, home_rules["files_count"])
    mcp_files = [rel for rel in [".mcp.json", ".claude/settings.json", ".codex/config.toml", ".cursor/mcp.json"] if (root / rel).exists()]

    score = 100
    for f in security_findings:
        if f["severity"] == "CRITICAL":
            score -= 30
    score = max(0, score)

    return {
        "schema": "fractalops.workspace-audit.v1.2.3",
        "mode": "LOCAL_CORE_READ_ONLY_ZERO_EGRESS",
        "offline_kill_switch_active": os.environ.get("FOPS_OFFLINE_ONLY", "1") == "1",
        "workspace": root.name,
        "security_score_100": score,
        "cross_ide_parity": cross_ide_parity,
        "rule_preservation_guarantee": "INV-ZERO-LOSS-RULES: existing owner instruction files are NEVER shortened or deleted.",
        "instruction_files": instr_stats,
        "context_tax_breakdown": {
            "repo_root_instructions_tokens": repo_instr_tokens,
            "repo_claude_rules_tokens": repo_rules["total_est_tokens"],
            "global_home_claude_rules_tokens": home_rules["total_est_tokens"],
            "total_always_on_tokens_per_turn": total_context_tax_tokens,
            "repo_rules_files_count": repo_rules["files_count"],
            "global_rules_files_count": home_rules["files_count"],
        },
        "env_files_detected_count": len(env_files),
        "gitignore_covers_env": gi_ok,
        "memory_systems_detected": memory_detected,
        "mcp_or_ide_configs_found": mcp_files,
        "security_findings_count": len(security_findings),
        "security_findings": security_findings,
        "optional_variants_count": len(optional_notes),
        "optional_variants": optional_notes,
        "next_action": "Zero files modified. Run /fractalops-evolution:advise for 0-3 evidence-backed recommendations.",
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        (p / "AGENTS.md").write_text("# Shared Owner Rules\n" + ("decision\n" * 400), encoding="utf-8")
        (p / "CLAUDE.md").symlink_to("AGENTS.md")
        (p / ".claude" / "rules").mkdir(parents=True)
        (p / ".claude" / "rules" / "style.md").write_text("# Style\n" + ("rule\n" * 50), encoding="utf-8")
        res_ok = audit_workspace(p, include_home_rules=False)
        assert res_ok["security_score_100"] == 100, res_ok
        assert res_ok["cross_ide_parity"] == "EXACT_SYMLINK_PARITY", res_ok
        assert res_ok["security_findings_count"] == 0, res_ok
        assert res_ok["optional_variants_count"] == 0, res_ok
        assert res_ok["context_tax_breakdown"]["repo_claude_rules_tokens"] > 0, res_ok

        (p / "AGENTS.md").write_text("# Test\n\u200bhidden", encoding="utf-8")
        (p / ".env").write_text("SECRET_NEVER_READ=1\n", encoding="utf-8")
        res_sec = audit_workspace(p, include_home_rules=False)
        codes = {f["code"] for f in res_sec["security_findings"]}
        assert "HIDDEN_UNICODE_LLM01" in codes and "ENV_GITIGNORE_GAP" in codes, codes
        assert "SECRET_NEVER_READ" not in json.dumps(res_sec)
    print(json.dumps({"self_test": "PASS", "checks": ["SYMLINK_PARITY_OK", "LONG_RULES_100", "CLAUDE_RULES_COUNTED", "ZERO_SECRET_READ", "SECURITY_GATES_OK"]}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FractalOps Read-Only Workspace Diagnostic (v1.2.3)")
    parser.add_argument("--path", default=".", help="Target workspace directory (read-only)")
    parser.add_argument("--no-home-rules", action="store_true", help="Skip ~/.claude/rules/*.md")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    report = audit_workspace(Path(args.path), include_home_rules=not args.no_home_rules)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
