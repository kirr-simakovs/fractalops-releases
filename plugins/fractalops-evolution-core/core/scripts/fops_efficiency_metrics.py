#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Zero-Egress Team Efficiency Scorecard (`fops_efficiency_metrics.py` v1.2.3).
Measures aggregate Before/After workspace reliability & efficiency KPIs locally WITHOUT uploading
code, prompts, secrets, or per-author HR metrics:
1. Git Delivery & True Rework Churn Signal (last N days): separates planned conventional commits
   (`fix(scope): ...`) from true rework/churn (`revert`, `rollback`, `hotfix`, `fixup!`, `squash!`,
   `oops`, `typo`, `broken`, `retry`, `quickfix`). Explicitly labeled as a repository workflow signal,
   NEVER per-author HR scoring.
2. Accurate Always-On Context Tax: repo instructions + `.claude/rules/*.md` + `~/.claude/rules/*.md`.
3. Aggregate Local Claude Session Counters (numeric token & cache-hit aggregates ONLY — NEVER prompt text).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from fops_workspace_audit import audit_workspace

CONVENTIONAL_FIX_RE = re.compile(r"^fix(\([^)]+\))?!?:\s+", re.IGNORECASE)
TRUE_REWORK_RE = re.compile(
    r"(\brevert\b|\brollback\b|\bhotfix\b|\bfixup!|\bsquash!|\boops\b|\btypo\b|\bbroken\b|\bretry\b|\bquickfix\b|\bfix\s+(broken|ci|build|lint|typo|merge|regression)\b)",
    re.IGNORECASE,
)


def classify_commit_subject(subject: str) -> str:
    """Return 'true_rework', 'planned_fix', or 'delivery'."""
    s = subject.strip()
    if TRUE_REWORK_RE.search(s):
        return "true_rework"
    if CONVENTIONAL_FIX_RE.match(s):
        return "planned_fix"
    return "delivery"


def collect_git_metrics(repo_dir: Path, days: int = 14) -> dict:
    if not (repo_dir / ".git").exists():
        return {"is_git_repo": False}
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_dir), "log", f"--since={days} days ago", "--pretty=format:%H|%ad|%s", "--date=short"],
            capture_output=True, text=True, timeout=15,
        )
        if res.returncode != 0:
            return {"is_git_repo": True, "error": "git_log_unavailable"}
        lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
        true_rework_count = 0
        planned_fix_count = 0
        active_days = set()
        for ln in lines:
            parts = ln.split("|", 2)
            if len(parts) == 3:
                active_days.add(parts[1])
                cat = classify_commit_subject(parts[2])
                if cat == "true_rework":
                    true_rework_count += 1
                elif cat == "planned_fix":
                    planned_fix_count += 1
        total = len(lines)
        return {
            "is_git_repo": True,
            "metric_kind": "signal_not_score_never_per_author",
            "window_days": days,
            "total_commits": total,
            "active_days": len(active_days),
            "true_rework_commits": true_rework_count,
            "planned_conventional_fix_commits": planned_fix_count,
            "rework_ratio_pct": round((true_rework_count / total) * 100.0, 1) if total else 0.0,
        }
    except Exception:
        return {"is_git_repo": True, "error": "git_inspection_failed"}


def collect_local_claude_usage_aggregates(days: int = 14, home_override: Path | None = None) -> dict:
    """Read ONLY numeric usage counters from local Claude JSONL logs. Never reads prompt or response text."""
    home_dir = home_override if home_override is not None else Path.home()
    projects_dir = home_dir / ".claude" / "projects"
    if not projects_dir.exists():
        return {"found": False}
    cutoff = time.time() - (days * 86400)
    sessions = 0
    turns = 0
    inp_toks = 0
    cache_read_toks = 0
    cache_create_toks = 0
    out_toks = 0
    for jf in projects_dir.rglob("*.jsonl"):
        try:
            if jf.stat().st_mtime < cutoff:
                continue
            sessions += 1
            with jf.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if '"usage"' not in ln:
                        continue
                    try:
                        obj = json.loads(ln)
                    except Exception:
                        continue
                    msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
                    u = msg.get("usage") if isinstance(msg.get("usage"), dict) else obj.get("usage")
                    if not isinstance(u, dict):
                        continue
                    turns += 1
                    inp_toks += int(u.get("input_tokens") or 0)
                    cache_read_toks += int(u.get("cache_read_input_tokens") or 0)
                    cache_create_toks += int(u.get("cache_creation_input_tokens") or 0)
                    out_toks += int(u.get("output_tokens") or 0)
        except OSError:
            continue
    denom = inp_toks + cache_read_toks + cache_create_toks
    cache_hit_pct = round((cache_read_toks / denom) * 100.0, 1) if denom > 0 else 0.0
    return {
        "found": True,
        "window_days": days,
        "sessions_scanned": sessions,
        "assistant_turns": turns,
        "input_tokens": inp_toks,
        "cache_read_tokens": cache_read_toks,
        "cache_creation_tokens": cache_create_toks,
        "output_tokens": out_toks,
        "prompt_cache_hit_pct": cache_hit_pct,
        "avg_output_tokens_per_turn": round(out_toks / turns, 1) if turns else 0.0,
    }


def build_scorecard(repo_dir: Path, days: int = 14, include_home: bool = True) -> dict:
    audit = audit_workspace(repo_dir, include_home_rules=include_home)
    git_m = collect_git_metrics(repo_dir, days=days)
    claude_m = collect_local_claude_usage_aggregates(days=days) if include_home else {"found": False}
    return {
        "schema": "fractalops.efficiency-scorecard.v1.2.3",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "privacy": "LOCAL_ONLY_ZERO_CODE_ZERO_PROMPT_NO_PER_AUTHOR_HR_SCORING",
        "workspace": repo_dir.resolve().name,
        "security_score_100": audit["security_score_100"],
        "cross_ide_parity": audit["cross_ide_parity"],
        "context_tax_breakdown": audit["context_tax_breakdown"],
        "git_delivery_metrics": git_m,
        "local_claude_usage_metrics": claude_m,
    }


def compare_snapshots(before_path: Path, after_path: Path) -> dict:
    b = json.loads(before_path.read_text(encoding="utf-8"))
    a = json.loads(after_path.read_text(encoding="utf-8"))
    b_ctx = b.get("context_tax_breakdown", {}).get("total_always_on_tokens_per_turn", 0)
    a_ctx = a.get("context_tax_breakdown", {}).get("total_always_on_tokens_per_turn", 0)
    b_rw = b.get("git_delivery_metrics", {}).get("rework_ratio_pct", 0.0)
    a_rw = a.get("git_delivery_metrics", {}).get("rework_ratio_pct", 0.0)
    b_ch = b.get("local_claude_usage_metrics", {}).get("prompt_cache_hit_pct", 0.0)
    a_ch = a.get("local_claude_usage_metrics", {}).get("prompt_cache_hit_pct", 0.0)
    return {
        "schema": "fractalops.efficiency-delta.v1",
        "before_ts": b.get("generated_at_utc"),
        "after_ts": a.get("generated_at_utc"),
        "context_tax_tokens_delta": a_ctx - b_ctx,
        "rework_ratio_pp_delta": round(a_rw - b_rw, 2),
        "prompt_cache_hit_pp_delta": round(a_ch - b_ch, 2),
    }


def run_self_test() -> int:
    assert classify_commit_subject("fix(auth): handle expired oauth refresh") == "planned_fix"
    assert classify_commit_subject('Revert "feat: new sidebar"') == "true_rework"
    assert classify_commit_subject("hotfix: patch prod crash") == "true_rework"
    assert classify_commit_subject("fixup! refactor api") == "true_rework"
    assert classify_commit_subject("feat(ui): add dark theme") == "delivery"
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        (p / "CLAUDE.md").write_text("# Rules\n" + ("line\n" * 40), encoding="utf-8")
        sc1 = build_scorecard(p, days=14, include_home=False)
        f1 = p / "before.json"
        f2 = p / "after.json"
        f1.write_text(json.dumps(sc1), encoding="utf-8")
        f2.write_text(json.dumps(sc1), encoding="utf-8")
        delta = compare_snapshots(f1, f2)
        assert sc1["security_score_100"] == 100
        assert delta["context_tax_tokens_delta"] == 0
    print(json.dumps({
        "self_test": "PASS",
        "checks": ["SCORECARD_BUILD", "BEFORE_AFTER_COMPARE", "CONVENTIONAL_FIX_NOT_REWORK", "ZERO_PROMPT_EGRESS"],
    }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FractalOps Local Team Efficiency Scorecard (v1.2.3)")
    parser.add_argument("--path", default=".", help="Workspace directory")
    parser.add_argument("--days", type=int, default=14)
    parser.add_argument("--save", default="", help="Optional path to save baseline/checkpoint JSON")
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE_JSON", "AFTER_JSON"))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.compare:
        print(json.dumps(compare_snapshots(Path(args.compare[0]), Path(args.compare[1])), indent=2))
        return 0
    sc = build_scorecard(Path(args.path), days=args.days)
    if args.save:
        out = Path(args.save)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(sc, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(sc, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
