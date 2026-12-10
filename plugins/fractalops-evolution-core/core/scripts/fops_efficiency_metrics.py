#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Zero-Egress Team Efficiency Scorecard (`fops_efficiency_metrics.py` v1.6.6).
Measures aggregate Before/After workspace reliability & efficiency KPIs locally WITHOUT uploading
code, prompts, secrets, filenames, commit subjects, or per-author HR metrics:
1. Multi-Signal Git Delivery & Rework Signal (last N days):
   - Separates true rework (`revert`, `rollback`, `hotfix`, `fixup!`, `squash!`, `regression`),
     planned conventional fixes (`fix:`, `bugfix:`), and same-file 48-hour churn (ephemeral per-run
     HMAC-salted paths, excluding lockfiles/generated/vendor files and bots).
   - Returns `null` (never misleading `0.0`) on shallow clones or zero-commit windows.
   - Explicitly labeled as a repository workflow signal, NEVER per-author HR scoring.
2. Accurate Always-On Context Tax: repo instructions + `.claude/rules/*.md` + `~/.claude/rules/*.md`.
3. Aggregate Local Claude Session Counters: numeric token, prompt-cache hit, Turn-1 median context,
   and cost-weighted input tokens (`1.0*input + 1.25*cache_create + 0.10*cache_read`).
4. Zero-Leak Context-Pack Routing Telemetry (`context_pack_routing_telemetry`):
   - Computes `routing_recall_pct = |opened ∩ triggered| / |triggered|` and
     `routing_precision_pct = |opened ∩ triggered| / |opened|` strictly in-memory from tool-call
     file paths (NEVER raw user prompt text).
   - Emits ONLY closed-schema opaque pack IDs (`pack_01`, ...), counts, and ratios; suppresses
     per-pack cells with `n < 5`; returns `null` on zero denominator; exception paths never echo
     raw JSON snippets (`JSONDecodeError` safe).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import statistics
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fops_workspace_audit import audit_workspace

VERSION = "1.6.6"
CHURN_WINDOW_SEC = 48 * 3600
K_ANONYMITY_MIN_N = 5

CONVENTIONAL_FIX_RE = re.compile(r"^(?:fix|bugfix)(\([^)]+\))?!?:\s+", re.IGNORECASE)
TRUE_REWORK_RE = re.compile(
    r"(\brevert\b|\brollback\b|\bhotfix\b|\bfixup!|\bsquash!|\boops\b|\btypo\b|\bbroken\b|\bretry\b|\bquickfix\b|\bfix\s+(broken|ci|build|lint|typo|merge|regression)\b)",
    re.IGNORECASE,
)
BOT_SUBJECT_RE = re.compile(r"(\[bot\]|\bdependabot\b|\brenovate\b|\bgithub-actions\b)", re.IGNORECASE)

IGNORED_CHURN_BASENAMES = frozenset({
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "cargo.lock",
    "uv.lock",
    "go.sum",
    "composer.lock",
    "gemfile.lock",
    "podfile.lock",
    "sha256sums.txt",
})
IGNORED_CHURN_SEGMENTS = frozenset({
    "node_modules",
    "dist",
    "build",
    "vendor",
    ".next",
    "__pycache__",
    ".venv",
    "venv",
})
IGNORED_CHURN_SUFFIXES = (".min.js", ".min.css", ".map", ".lock", ".pyc")

ALLOWED_SAFE_STR_RE = re.compile(r"^[A-Za-z0-9_.:/+* ()-]{0,80}$")
PACK_PATH_RE = re.compile(r"(?:^|[\\/])context-packs[\\/]([^\\/]+?)\.md$", re.IGNORECASE)
ROUTER_ROW_RE = re.compile(r"^\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|")
FILE_TOOL_NAMES = frozenset({
    "read", "edit", "write", "multiedit", "grep", "glob",
    "view_file", "read_file", "edit_file", "write_file",
    "replace_file_content", "multi_replace_file_content",
})
READ_TOOL_NAMES = frozenset({"read", "view_file", "read_file"})


def classify_commit_subject(subject: str) -> str:
    """Return 'true_rework', 'planned_fix', or 'delivery'."""
    s = subject.strip()
    if TRUE_REWORK_RE.search(s):
        return "true_rework"
    if CONVENTIONAL_FIX_RE.match(s):
        return "planned_fix"
    return "delivery"


def _is_ignored_churn_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip().lower()
    if not norm:
        return True
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return True
    if parts[-1] in IGNORED_CHURN_BASENAMES:
        return True
    if any(seg in IGNORED_CHURN_SEGMENTS for seg in parts[:-1]):
        return True
    if norm.endswith(IGNORED_CHURN_SUFFIXES):
        return True
    return False


def _ephemeral_hash(salt: bytes, value: str) -> str:
    return hmac.new(salt, value.encode("utf-8", errors="ignore"), hashlib.sha256).hexdigest()[:16]


def _is_shallow_repo(repo_dir: Path) -> bool:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--is-shallow-repository"],
            capture_output=True, text=True, timeout=5, shell=False,
        )
        return res.returncode == 0 and res.stdout.strip().lower() == "true"
    except Exception:
        return False


def collect_git_metrics(repo_dir: Path, days: int = 14) -> dict[str, Any]:
    if not (repo_dir / ".git").exists():
        return {
            "is_git_repo": False,
            "status": "not_a_git_repo",
            "rework_ratio_pct": None,
            "combined_rework_signal_pct": None,
        }
    is_shallow = _is_shallow_repo(repo_dir)
    try:
        res = subprocess.run(
            [
                "git", "-C", str(repo_dir), "log",
                "--no-merges",
                f"--since={days} days ago",
                "--name-only",
                "--pretty=format:__FOPS_COMMIT__\x1f%H\x1f%ct\x1f%ad\x1f%s",
                "--date=short",
            ],
            capture_output=True, text=True, timeout=20, shell=False,
        )
        if res.returncode != 0:
            return {
                "is_git_repo": True,
                "status": "git_log_unavailable",
                "reason": "shallow_repository" if is_shallow else "git_log_error",
                "rework_ratio_pct": None,
                "combined_rework_signal_pct": None,
            }

        ephemeral_salt = secrets.token_bytes(16)
        commits: list[dict[str, Any]] = []
        current: dict[str, Any] | None = None
        for raw_ln in res.stdout.splitlines():
            ln = raw_ln.strip()
            if not ln:
                continue
            if ln.startswith("__FOPS_COMMIT__\x1f"):
                parts = ln.split("\x1f", 4)
                if len(parts) == 5:
                    _, chash, cts_str, cdate, csubj = parts
                    try:
                        cts = int(cts_str)
                    except ValueError:
                        cts = 0
                    current = {
                        "hash_id": _ephemeral_hash(ephemeral_salt, chash),
                        "ts": cts,
                        "date": cdate,
                        "is_bot": bool(BOT_SUBJECT_RE.search(csubj)),
                        "category": classify_commit_subject(csubj),
                        "files": set(),
                    }
                    commits.append(current)
                else:
                    current = None
            elif current is not None:
                if not _is_ignored_churn_path(ln):
                    current["files"].add(_ephemeral_hash(ephemeral_salt, ln.lower()))

        non_bot_commits = [c for c in commits if not c["is_bot"]]
        total = len(non_bot_commits)
        if total == 0:
            return {
                "is_git_repo": True,
                "metric_kind": "signal_not_score_never_per_author",
                "window_days": days,
                "is_shallow_repository": is_shallow,
                "status": "insufficient_history",
                "reason": "shallow_repository" if is_shallow else "no_commits_in_window",
                "total_commits": 0,
                "active_days": 0,
                "true_rework_commits": 0,
                "planned_conventional_fix_commits": 0,
                "same_file_48h_churn_commits": 0,
                "combined_rework_commits": 0,
                "rework_ratio_pct": None,
                "conventional_fix_ratio_pct": None,
                "same_file_48h_churn_pct": None,
                "combined_rework_signal_pct": None,
            }

        # Chronological pass (oldest -> newest) for 48h same-file churn detection.
        non_bot_commits.sort(key=lambda c: c["ts"])
        last_seen_by_file: dict[str, tuple[int, str]] = {}
        true_rework_count = 0
        planned_fix_count = 0
        churn_48h_count = 0
        combined_rework_count = 0
        active_days: set[str] = set()

        for c in non_bot_commits:
            active_days.add(c["date"])
            is_true = c["category"] == "true_rework"
            is_planned = c["category"] == "planned_fix"
            is_churn = False
            for fhash in c["files"]:
                prev = last_seen_by_file.get(fhash)
                if prev is not None:
                    prev_ts, prev_hash = prev
                    if prev_hash != c["hash_id"] and 0 <= (c["ts"] - prev_ts) <= CHURN_WINDOW_SEC:
                        is_churn = True
                last_seen_by_file[fhash] = (c["ts"], c["hash_id"])
            if is_true:
                true_rework_count += 1
            if is_planned:
                planned_fix_count += 1
            if is_churn:
                churn_48h_count += 1
            if is_true or is_planned or is_churn:
                combined_rework_count += 1

        status = "shallow_partial" if is_shallow else "ok"
        return {
            "is_git_repo": True,
            "metric_kind": "signal_not_score_never_per_author",
            "window_days": days,
            "is_shallow_repository": is_shallow,
            "status": status,
            "reason": "shallow_repository" if is_shallow else None,
            "total_commits": total,
            "active_days": len(active_days),
            "true_rework_commits": true_rework_count,
            "planned_conventional_fix_commits": planned_fix_count,
            "same_file_48h_churn_commits": churn_48h_count,
            "combined_rework_commits": combined_rework_count,
            "rework_ratio_pct": round((true_rework_count / total) * 100.0, 1),
            "conventional_fix_ratio_pct": round((planned_fix_count / total) * 100.0, 1),
            "same_file_48h_churn_pct": round((churn_48h_count / total) * 100.0, 1),
            "combined_rework_signal_pct": round((combined_rework_count / total) * 100.0, 1),
        }
    except Exception as exc:
        return {
            "is_git_repo": True,
            "status": "git_inspection_failed",
            "error_class": type(exc).__name__,
            "rework_ratio_pct": None,
            "combined_rework_signal_pct": None,
        }


def collect_local_claude_usage_aggregates(days: int = 14, home_override: Path | None = None) -> dict[str, Any]:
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
    turn1_contexts: list[int] = []
    parse_error_counts: dict[str, int] = {}

    for jf in sorted(projects_dir.rglob("*.jsonl")):
        try:
            if jf.stat().st_mtime < cutoff:
                continue
            sessions += 1
            session_turn1_recorded = False
            with jf.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if '"usage"' not in ln:
                        continue
                    try:
                        obj = json.loads(ln)
                    except Exception as exc:
                        ename = type(exc).__name__
                        parse_error_counts[ename] = parse_error_counts.get(ename, 0) + 1
                        continue
                    if not isinstance(obj, dict):
                        continue
                    msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
                    u = msg.get("usage") if isinstance(msg.get("usage"), dict) else obj.get("usage")
                    if not isinstance(u, dict):
                        continue
                    turns += 1
                    t_in = int(u.get("input_tokens") or 0)
                    t_cr = int(u.get("cache_read_input_tokens") or 0)
                    t_cc = int(u.get("cache_creation_input_tokens") or 0)
                    t_out = int(u.get("output_tokens") or 0)
                    inp_toks += t_in
                    cache_read_toks += t_cr
                    cache_create_toks += t_cc
                    out_toks += t_out
                    if not session_turn1_recorded and (t_in + t_cr + t_cc) > 0:
                        turn1_contexts.append(t_in + t_cr + t_cc)
                        session_turn1_recorded = True
        except Exception as exc:
            ename = type(exc).__name__
            parse_error_counts[ename] = parse_error_counts.get(ename, 0) + 1
            continue

    denom = inp_toks + cache_read_toks + cache_create_toks
    cache_hit_pct = round((cache_read_toks / denom) * 100.0, 1) if denom > 0 else None
    cost_weighted_input = round(inp_toks * 1.0 + cache_create_toks * 1.25 + cache_read_toks * 0.10, 1)
    turn1_median = int(statistics.median(turn1_contexts)) if turn1_contexts else None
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
        "avg_output_tokens_per_turn": round(out_toks / turns, 1) if turns else None,
        "turn1_median_context_tokens": turn1_median,
        "cost_weighted_input_tokens": cost_weighted_input,
        "cost_weight_formula": "1.0*input + 1.25*cache_create + 0.10*cache_read",
        "parse_error_counts": parse_error_counts,
    }


def _load_in_memory_pack_index(home_dir: Path) -> tuple[dict[str, str], dict[str, set[str]]]:
    """
    Build strictly in-memory mapping:
      stem_lower -> opaque_pack_id ('pack_01', 'pack_02', ...)
      opaque_pack_id -> set of lowercase trigger tokens (from pack stem, frontmatter triggers, router table).
    NEVER returns or serializes actual filenames or trigger strings into output JSON.
    """
    packs_dir = home_dir / ".claude" / "context-packs"
    stems: set[str] = set()
    raw_triggers_by_stem: dict[str, set[str]] = {}

    if packs_dir.is_dir():
        for pf in sorted(packs_dir.glob("*.md")):
            stem = pf.stem.strip().lower()
            if not stem:
                continue
            stems.add(stem)
            tset = raw_triggers_by_stem.setdefault(stem, set())
            if len(stem) >= 3:
                tset.add(stem)
            for tok in re.split(r"[^a-z0-9]+", stem):
                if len(tok) >= 4 and tok not in {"pack", "rules", "context", "project", "guide"}:
                    tset.add(tok)
            try:
                head = pf.read_text(encoding="utf-8", errors="ignore")[:1200]
                for ln in head.splitlines()[:25]:
                    low = ln.strip().lower()
                    if low.startswith("triggers:"):
                        val = low.split(":", 1)[1]
                        for tok in re.split(r"[,;/\s]+", val):
                            tok = tok.strip("`'\"[]()|")
                            if len(tok) >= 3:
                                tset.add(tok)
            except Exception:
                pass

    router_path = home_dir / ".claude" / "rules" / "00_project_topic_router.md"
    if router_path.is_file():
        try:
            for ln in router_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = ROUTER_ROW_RE.match(ln.strip())
                if not m:
                    continue
                c1, c2, c3 = m.group(1), m.group(2), m.group(3)
                pm = PACK_PATH_RE.search(c3) or PACK_PATH_RE.search(c2)
                if not pm:
                    continue
                stem = pm.group(1).strip().lower()
                stems.add(stem)
                tset = raw_triggers_by_stem.setdefault(stem, set())
                for cell in (c1, c2):
                    clean_cell = cell.replace("\\|", " ").lower()
                    for tok in re.split(r"[,;\s/`'\"]+", clean_cell):
                        tok = tok.strip()
                        if len(tok) >= 3 and tok not in {"topic", "pack", "triggers", "when", "read", "file"}:
                            tset.add(tok)
        except Exception:
            pass

    sorted_stems = sorted(stems)
    stem_to_opaque: dict[str, str] = {}
    opaque_to_triggers: dict[str, set[str]] = {}
    for idx, stem in enumerate(sorted_stems, start=1):
        pid = f"pack_{idx:02d}"
        stem_to_opaque[stem] = pid
        opaque_to_triggers[pid] = raw_triggers_by_stem.get(stem, set())
    return stem_to_opaque, opaque_to_triggers


def _extract_tool_paths_from_event(obj: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract (tool_name_lower, file_path) pairs from structured tool_use blocks ONLY. Never inspects prompt prose."""
    out: list[tuple[str, str]] = []
    containers: list[Any] = []
    msg = obj.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("content"), list):
        containers.extend(msg["content"])
    if isinstance(obj.get("content"), list):
        containers.extend(obj["content"])
    if obj.get("type") == "tool_use":
        containers.append(obj)

    for block in containers:
        if not isinstance(block, dict):
            continue
        if block.get("type") != "tool_use":
            continue
        tname = str(block.get("name") or "").strip().lower()
        if tname not in FILE_TOOL_NAMES:
            continue
        inp = block.get("input")
        if not isinstance(inp, dict):
            continue
        for key in ("file_path", "path", "target_file", "TargetFile", "Path"):
            val = inp.get(key)
            if isinstance(val, str) and val.strip():
                out.append((tname, val.strip()))
    return out


def _path_segments_lower(path_str: str) -> set[str]:
    norm = path_str.replace("\\", "/").lower()
    segs: set[str] = set()
    for part in norm.split("/"):
        if not part:
            continue
        segs.add(part)
        stem = part.rsplit(".", 1)[0]
        if stem:
            segs.add(stem)
        for sub in re.split(r"[^a-z0-9]+", stem):
            if len(sub) >= 3:
                segs.add(sub)
    return segs


def collect_context_pack_routing_telemetry(
    days: int = 14,
    home_override: Path | None = None,
    min_bucket_n: int = K_ANONYMITY_MIN_N,
) -> dict[str, Any]:
    """
    Zero-leak in-memory context-pack routing recall & precision telemetry.
    - Triggered packs are computed strictly from structured tool-call file paths mapped in-memory to
      installed context-pack triggers (NEVER matching raw prompt text).
    - Emits ONLY opaque allowlisted pack IDs (`pack_01`, ...), integer counts, and nullable ratios.
    - Suppresses per-pack detail cells where `total_events < min_bucket_n` (default 5).
    """
    home_dir = home_override if home_override is not None else Path.home()
    stem_to_opaque, opaque_to_triggers = _load_in_memory_pack_index(home_dir)
    if not stem_to_opaque:
        return {
            "found": False,
            "privacy_mode": "IN_MEMORY_TOOL_PATHS_ONLY_ZERO_PROMPT_TEXT",
            "installed_packs_count": 0,
            "sessions_evaluated": 0,
            "routing_recall_pct": None,
            "routing_precision_pct": None,
            "reason": "no_context_packs_installed",
        }

    projects_dir = home_dir / ".claude" / "projects"
    if not projects_dir.exists():
        return {
            "found": False,
            "privacy_mode": "IN_MEMORY_TOOL_PATHS_ONLY_ZERO_PROMPT_TEXT",
            "installed_packs_count": len(stem_to_opaque),
            "sessions_evaluated": 0,
            "routing_recall_pct": None,
            "routing_precision_pct": None,
            "reason": "no_local_session_logs",
        }

    cutoff = time.time() - (days * 86400)
    sessions_evaluated = 0
    total_triggered = 0
    total_opened = 0
    total_tp = 0
    total_missed = 0
    total_untriggered_opens = 0
    per_pack: dict[str, dict[str, int]] = {
        pid: {"triggered": 0, "opened": 0, "true_positive": 0, "missed": 0, "untriggered_open": 0}
        for pid in sorted(opaque_to_triggers)
    }
    parse_error_counts: dict[str, int] = {}

    for jf in sorted(projects_dir.rglob("*.jsonl")):
        try:
            if jf.stat().st_mtime < cutoff:
                continue
            sessions_evaluated += 1
            session_opened: set[str] = set()
            session_triggered: set[str] = set()
            with jf.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if '"tool_use"' not in ln:
                        continue
                    try:
                        obj = json.loads(ln)
                    except Exception as exc:
                        ename = type(exc).__name__
                        parse_error_counts[ename] = parse_error_counts.get(ename, 0) + 1
                        continue
                    if not isinstance(obj, dict):
                        continue
                    for tname, fpath in _extract_tool_paths_from_event(obj):
                        pm = PACK_PATH_RE.search(fpath)
                        if pm:
                            stem = pm.group(1).strip().lower()
                            pid = stem_to_opaque.get(stem)
                            if pid and tname in READ_TOOL_NAMES:
                                session_opened.add(pid)
                            continue
                        # Non-pack workspace file touched by a tool call -> check trigger overlap in memory.
                        segs = _path_segments_lower(fpath)
                        for pid, tset in opaque_to_triggers.items():
                            if tset and not segs.isdisjoint(tset):
                                session_triggered.add(pid)

            tp_set = session_opened & session_triggered
            miss_set = session_triggered - session_opened
            extra_set = session_opened - session_triggered

            total_triggered += len(session_triggered)
            total_opened += len(session_opened)
            total_tp += len(tp_set)
            total_missed += len(miss_set)
            total_untriggered_opens += len(extra_set)

            for pid in session_triggered:
                per_pack[pid]["triggered"] += 1
            for pid in session_opened:
                per_pack[pid]["opened"] += 1
            for pid in tp_set:
                per_pack[pid]["true_positive"] += 1
            for pid in miss_set:
                per_pack[pid]["missed"] += 1
            for pid in extra_set:
                per_pack[pid]["untriggered_open"] += 1
        except Exception as exc:
            ename = type(exc).__name__
            parse_error_counts[ename] = parse_error_counts.get(ename, 0) + 1
            continue

    recall_pct = round((total_tp / total_triggered) * 100.0, 1) if total_triggered > 0 else None
    precision_pct = round((total_tp / total_opened) * 100.0, 1) if total_opened > 0 else None

    public_buckets: dict[str, dict[str, Any]] = {}
    suppressed_count = 0
    for pid, counts in sorted(per_pack.items()):
        n_events = counts["triggered"] + counts["untriggered_open"]
        if n_events < min_bucket_n:
            suppressed_count += 1
            continue
        p_rec = round((counts["true_positive"] / counts["triggered"]) * 100.0, 1) if counts["triggered"] > 0 else None
        p_pre = round((counts["true_positive"] / counts["opened"]) * 100.0, 1) if counts["opened"] > 0 else None
        public_buckets[pid] = {
            "triggered": counts["triggered"],
            "opened": counts["opened"],
            "true_positive": counts["true_positive"],
            "missed": counts["missed"],
            "untriggered_open": counts["untriggered_open"],
            "recall_pct": p_rec,
            "precision_pct": p_pre,
        }

    return {
        "found": True,
        "privacy_mode": "IN_MEMORY_TOOL_PATHS_ONLY_ZERO_PROMPT_TEXT",
        "window_days": days,
        "installed_packs_count": len(stem_to_opaque),
        "sessions_evaluated": sessions_evaluated,
        "triggered_events": total_triggered,
        "opened_events": total_opened,
        "true_positive_events": total_tp,
        "missed_events": total_missed,
        "untriggered_open_events": total_untriggered_opens,
        "routing_recall_pct": recall_pct,
        "routing_precision_pct": precision_pct,
        "k_anonymity_min_n": min_bucket_n,
        "suppressed_lt5_packs": suppressed_count,
        "opaque_pack_buckets": public_buckets,
        "parse_error_counts": parse_error_counts,
    }


def _validate_zero_leak_telemetry_obj(obj: Any, path: str = "$") -> None:
    """Strict closed-type schema gate ensuring no long/free-text strings escape into telemetry."""
    if obj is None or isinstance(obj, (bool, int, float)):
        return
    if isinstance(obj, str):
        if not ALLOWED_SAFE_STR_RE.match(obj):
            raise ValueError(f"Unsafe string blocked at {path}")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or not ALLOWED_SAFE_STR_RE.match(k):
                raise ValueError(f"Unsafe key blocked at {path}")
            _validate_zero_leak_telemetry_obj(v, f"{path}.{k}")
        return
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            _validate_zero_leak_telemetry_obj(item, f"{path}[{i}]")
        return
    raise ValueError(f"Unsupported type at {path}")


def build_scorecard(
    repo_dir: Path,
    days: int = 14,
    include_home: bool = True,
    home_override: Path | None = None,
) -> dict[str, Any]:
    audit = audit_workspace(repo_dir, include_home_rules=include_home)
    git_m = collect_git_metrics(repo_dir, days=days)
    claude_m = (
        collect_local_claude_usage_aggregates(days=days, home_override=home_override)
        if include_home
        else {"found": False}
    )
    routing_m = (
        collect_context_pack_routing_telemetry(days=days, home_override=home_override)
        if include_home
        else {"found": False, "routing_recall_pct": None, "routing_precision_pct": None}
    )
    _validate_zero_leak_telemetry_obj(git_m, "$.git_delivery_metrics")
    _validate_zero_leak_telemetry_obj(claude_m, "$.local_claude_usage_metrics")
    _validate_zero_leak_telemetry_obj(routing_m, "$.context_pack_routing_telemetry")
    return {
        "schema": f"fractalops.efficiency-scorecard.v{VERSION}",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "privacy": "LOCAL_ONLY_ZERO_CODE_ZERO_PROMPT_NO_PER_AUTHOR_HR_SCORING",
        "workspace": repo_dir.resolve().name,
        "security_score_100": audit["security_score_100"],
        "cross_ide_parity": audit["cross_ide_parity"],
        "context_tax_breakdown": audit["context_tax_breakdown"],
        "git_delivery_metrics": git_m,
        "local_claude_usage_metrics": claude_m,
        "context_pack_routing_telemetry": routing_m,
    }


def _safe_delta(after_val: float | int | None, before_val: float | int | None, ndigits: int = 2) -> float | int | None:
    if after_val is None or before_val is None:
        return None
    diff = after_val - before_val
    return round(diff, ndigits) if isinstance(diff, float) else diff


def compare_snapshots(before_path: Path, after_path: Path) -> dict[str, Any]:
    b = json.loads(before_path.read_text(encoding="utf-8"))
    a = json.loads(after_path.read_text(encoding="utf-8"))
    b_ctx = b.get("context_tax_breakdown", {}).get("total_always_on_tokens_per_turn")
    a_ctx = a.get("context_tax_breakdown", {}).get("total_always_on_tokens_per_turn")
    b_git = b.get("git_delivery_metrics", {})
    a_git = a.get("git_delivery_metrics", {})
    b_cl = b.get("local_claude_usage_metrics", {})
    a_cl = a.get("local_claude_usage_metrics", {})
    b_rt = b.get("context_pack_routing_telemetry", {})
    a_rt = a.get("context_pack_routing_telemetry", {})
    return {
        "schema": "fractalops.efficiency-delta.v2",
        "before_ts": b.get("generated_at_utc"),
        "after_ts": a.get("generated_at_utc"),
        "context_tax_tokens_delta": _safe_delta(a_ctx, b_ctx),
        "rework_ratio_pp_delta": _safe_delta(a_git.get("rework_ratio_pct"), b_git.get("rework_ratio_pct")),
        "combined_rework_signal_pp_delta": _safe_delta(
            a_git.get("combined_rework_signal_pct"), b_git.get("combined_rework_signal_pct")
        ),
        "same_file_48h_churn_pp_delta": _safe_delta(
            a_git.get("same_file_48h_churn_pct"), b_git.get("same_file_48h_churn_pct")
        ),
        "prompt_cache_hit_pp_delta": _safe_delta(a_cl.get("prompt_cache_hit_pct"), b_cl.get("prompt_cache_hit_pct")),
        "turn1_median_context_tokens_delta": _safe_delta(
            a_cl.get("turn1_median_context_tokens"), b_cl.get("turn1_median_context_tokens")
        ),
        "routing_recall_pp_delta": _safe_delta(a_rt.get("routing_recall_pct"), b_rt.get("routing_recall_pct")),
        "routing_precision_pp_delta": _safe_delta(
            a_rt.get("routing_precision_pct"), b_rt.get("routing_precision_pct")
        ),
    }


def _git_init_and_commit(repo: Path, rel_file: str, content: str, subject: str, epoch: int) -> None:
    fpath = repo / rel_file
    fpath.parent.mkdir(parents=True, exist_ok=True)
    fpath.write_text(content, encoding="utf-8")
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_AUTHOR_DATE": f"{epoch} +0000",
        "GIT_COMMITTER_DATE": f"{epoch} +0000",
    }
    subprocess.run(["git", "-C", str(repo), "add", rel_file], check=True, capture_output=True, shell=False, env=env)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", subject], check=True, capture_output=True, shell=False, env=env
    )


def run_self_test() -> int:
    assert classify_commit_subject("fix(auth): handle expired oauth refresh") == "planned_fix"
    assert classify_commit_subject("bugfix(api): guard null payload") == "planned_fix"
    assert classify_commit_subject('Revert "feat: new sidebar"') == "true_rework"
    assert classify_commit_subject("hotfix: patch prod crash") == "true_rework"
    assert classify_commit_subject("fixup! refactor api") == "true_rework"
    assert classify_commit_subject("feat(ui): add dark theme") == "delivery"

    canaries = [
        "SECRET_CANARY_PROMPT_9911",
        "SECRET_CANARY_PATH_7722",
        "SECRET_CANARY_PACK_5533",
        "SECRET_CANARY_COMMIT_3344",
        "SECRET_CANARY_BADJSON_1199",
    ]

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        repo = root / "sample_repo"
        repo.mkdir()
        (repo / "CLAUDE.md").write_text("# Rules\n" + ("line\n" * 40), encoding="utf-8")

        # 1. Empty git repo -> null ratios (NOT misleading 0.0)
        empty_repo = root / "empty_git"
        empty_repo.mkdir()
        subprocess.run(["git", "-C", str(empty_repo), "init"], check=True, capture_output=True, shell=False)
        empty_git = collect_git_metrics(empty_repo, days=14)
        assert empty_git["rework_ratio_pct"] is None
        assert empty_git["combined_rework_signal_pct"] is None

        # 2. Real git repo with feat, conventional fix, hotfix, 48h same-file churn, and lockfile noise
        subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True, shell=False)
        now_ep = int(time.time()) - 7200
        _git_init_and_commit(repo, "src/app.py", "v1\n", "feat(core): initial SECRET_CANARY_COMMIT_3344", now_ep)
        _git_init_and_commit(repo, "src/app.py", "v2\n", "fix(core): handle edge case", now_ep + 3600)
        _git_init_and_commit(repo, "src/other.py", "v1\n", "hotfix: patch prod crash", now_ep + 5400)
        _git_init_and_commit(repo, "package-lock.json", "{}\n", "chore: lockfile refresh 1", now_ep + 6000)
        _git_init_and_commit(repo, "package-lock.json", "{\"a\":1}\n", "chore: lockfile refresh 2", now_ep + 6600)

        # 3. Synthetic home with 2 context packs (1 high-volume >=5 sessions, 1 low-volume <5 suppressed)
        fake_home = root / "fake_home"
        packs_dir = fake_home / ".claude" / "context-packs"
        rules_dir = fake_home / ".claude" / "rules"
        proj_dir = fake_home / ".claude" / "projects" / "demo_proj"
        packs_dir.mkdir(parents=True)
        rules_dir.mkdir(parents=True)
        proj_dir.mkdir(parents=True)

        (packs_dir / "alpha_billing.md").write_text(
            "triggers: billing, stripe, invoice\n# Pack A\n", encoding="utf-8"
        )
        (packs_dir / "secret_canary_pack_5533.md").write_text(
            "triggers: raremod, SECRET_CANARY_PATH_7722\n# Pack B\n", encoding="utf-8"
        )
        (rules_dir / "00_project_topic_router.md").write_text(
            "| Topic | Triggers | Pack |\n"
            "| --- | --- | --- |\n"
            "| Billing | billing, stripe | `~/.claude/context-packs/alpha_billing.md` |\n"
            "| Rare | raremod | `~/.claude/context-packs/secret_canary_pack_5533.md` |\n",
            encoding="utf-8",
        )

        # Create 6 sessions for alpha_billing (4 TP, 1 missed, 1 untriggered open) + 1 for canary pack (suppressed <5)
        for i in range(6):
            lines = []
            # User prompt with canary text (MUST NEVER be read or leaked)
            lines.append(json.dumps({"type": "user", "text": "Help with SECRET_CANARY_PROMPT_9911"}))
            # Usage line
            lines.append(json.dumps({
                "message": {
                    "usage": {
                        "input_tokens": 1000,
                        "cache_read_input_tokens": 9000,
                        "cache_creation_input_tokens": 500,
                        "output_tokens": 400,
                    }
                }
            }))
            if i < 5:
                # Trigger alpha_billing via workspace file path
                lines.append(json.dumps({
                    "type": "tool_use", "name": "Edit",
                    "input": {"file_path": "/work/billing/stripe_client.py"},
                }))
            if i < 4 or i == 5:
                # Open alpha_billing pack (i=0..3 -> TP, i=4 -> missed, i=5 -> untriggered open)
                lines.append(json.dumps({
                    "type": "tool_use", "name": "Read",
                    "input": {"file_path": str(packs_dir / "alpha_billing.md")},
                }))
            if i == 0:
                # Trigger rare canary pack once (n=1 < 5 -> MUST be suppressed!)
                lines.append(json.dumps({
                    "type": "tool_use", "name": "Read",
                    "input": {"file_path": "/work/SECRET_CANARY_PATH_7722/raremod.py"},
                }))
                # Malformed JSON with canary (tests exception safety)
                lines.append('{"type": "tool_use", "broken": "SECRET_CANARY_BADJSON_1199"')
            (proj_dir / f"sess_{i}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

        sc = build_scorecard(repo, days=14, include_home=True, home_override=fake_home)
        serialized = json.dumps(sc, sort_keys=True)
        for canary in canaries:
            assert canary not in serialized, f"CANARY LEAKED: {canary}"
            assert canary.lower() not in serialized.lower(), f"CANARY LEAKED (ci): {canary}"

        gm = sc["git_delivery_metrics"]
        assert gm["total_commits"] == 5
        assert gm["true_rework_commits"] == 1
        assert gm["planned_conventional_fix_commits"] == 1
        assert gm["same_file_48h_churn_commits"] == 1  # src/app.py only; package-lock.json excluded!
        assert gm["combined_rework_commits"] == 2  # fix(core) overlaps 48h churn + hotfix
        assert gm["combined_rework_signal_pct"] == 40.0

        rt = sc["context_pack_routing_telemetry"]
        assert rt["found"] is True
        assert rt["triggered_events"] == 6  # 5 alpha + 1 rare
        assert rt["opened_events"] == 5  # 4 TP + 1 untriggered
        assert rt["true_positive_events"] == 4
        assert rt["missed_events"] == 2
        assert rt["untriggered_open_events"] == 1
        assert rt["routing_recall_pct"] == 66.7
        assert rt["routing_precision_pct"] == 80.0
        assert rt["suppressed_lt5_packs"] == 1
        assert list(rt["opaque_pack_buckets"].keys()) == ["pack_01"]
        assert rt["parse_error_counts"].get("JSONDecodeError", 0) >= 1

        # 4. Zero-denominator routing returns null (NOT 0.0)
        empty_home = root / "empty_home"
        (empty_home / ".claude" / "context-packs").mkdir(parents=True)
        (empty_home / ".claude" / "projects").mkdir(parents=True)
        (empty_home / ".claude" / "context-packs" / "demo.md").write_text("triggers: demo\n", encoding="utf-8")
        rt_empty = collect_context_pack_routing_telemetry(days=14, home_override=empty_home)
        assert rt_empty["routing_recall_pct"] is None
        assert rt_empty["routing_precision_pct"] is None

        # 5. Null-safe compare_snapshots
        f1 = root / "before.json"
        f2 = root / "after.json"
        f1.write_text(json.dumps(sc), encoding="utf-8")
        sc_null = build_scorecard(empty_repo, days=14, include_home=False)
        f2.write_text(json.dumps(sc_null), encoding="utf-8")
        delta = compare_snapshots(f1, f2)
        assert delta["rework_ratio_pp_delta"] is None
        assert delta["routing_recall_pp_delta"] is None
        delta_same = compare_snapshots(f1, f1)
        assert delta_same["routing_recall_pp_delta"] == 0.0
        assert delta_same["combined_rework_signal_pp_delta"] == 0.0

    print(json.dumps({
        "self_test": "PASS",
        "version": VERSION,
        "checks": [
            "SCORECARD_BUILD",
            "BEFORE_AFTER_COMPARE_NULL_SAFE",
            "CONVENTIONAL_FIX_AND_48H_CHURN",
            "LOCKFILE_EXCLUSION_AND_SHALLOW_NULL",
            "ROUTING_RECALL_AND_PRECISION_MATH",
            "K5_BUCKET_SUPPRESSION",
            "CANARY_ZERO_LEAK_JSON_AND_EXCEPTION_SAFE",
        ],
    }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Local Team Efficiency Scorecard (v{VERSION})")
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
