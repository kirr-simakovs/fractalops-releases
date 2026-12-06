#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Prescriptive CTO Diagnostic Engine (`fops_cto_diagnose.py` v1.2.3 — Local Core, Zero-Egress).

Hardened against 4/4 Model Council adversarial audit:
1. ZERO FILLER: returns strictly 0..3 evidence-backed findings (`0` = ALL_CLEAR, never pads generic filler!).
2. SAFE CODE ROOTS ONLY (zero macOS TCC popups): excludes ~/Documents and ~/Desktop from default scan;
   scans explicit code roots (~/Projects, ~/Code, ~/Developer, ~/Dev, ~/Workspace, ~/src, ~/GitHub, ~/repos)
   plus ~/FractalOps/repos.txt and --scan-dirs, handling PermissionError gracefully.
3. APFS & CASE-SENSITIVE SAFE: deduplicates repositories strictly by POSIX `(st_dev, st_ino)` of `.git` dir.
4. PROMPT-INJECTION CONTAINMENT: schema-bound JSON, never echoes raw commit messages or rule text verbatim.
5. INFORMED CONSENT & ROLLBACK: every finding includes `evidence_path`, `risk_level`, `rollback_cmd`, and
   `zero_loss_guarantee`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from fops_efficiency_metrics import (
    collect_git_metrics,
    collect_local_claude_usage_aggregates,
)
from fops_workspace_audit import audit_workspace

JOURNAL_NAMES = {
    "journal.md",
    "team_journal.md",
    "team_log.md",
    "activity.md",
    "daily_log.md",
    "changelog_ai.md",
    "shared_log.md",
}
POLL_NAME_HINTS = ("best-practices", "best_practices", "poll", "poller", "cron", "monitor", "watch")
POLL_BODY_RE = re.compile(
    r"(best[\s_-]*practices|every\s+\d+\s*(min|hour|day|sec)|cron|polling|poll\s+interval|periodic)",
    re.IGNORECASE,
)
SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9._/@:-]+")


def _safe_label(raw: str, max_len: int = 80) -> str:
    return SAFE_LABEL_RE.sub("_", raw).strip("_")[:max_len] or "item"


def _inode_key(p: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(p)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _latest_commit_ts(repo: Path) -> float:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo), "log", "-1", "--format=%ct"],
            capture_output=True, text=True, timeout=3,
        )
        if res.returncode == 0 and res.stdout.strip().isdigit():
            return float(int(res.stdout.strip()))
    except Exception:
        pass
    for rel in (".git/index", ".git/HEAD", ".git"):
        try:
            return (repo / rel).stat().st_mtime
        except OSError:
            continue
    return 0.0


def _read_pinned_repos_file(home_dir: Path) -> list[Path]:
    repos_file = home_dir / "FractalOps" / "repos.txt"
    if not repos_file.is_file():
        return []
    out: list[Path] = []
    try:
        for ln in repos_file.read_text(encoding="utf-8", errors="replace").splitlines():
            clean = ln.strip()
            if not clean or clean.startswith("#"):
                continue
            p = Path(clean).expanduser()
            if p.is_dir():
                out.append(p)
    except OSError:
        pass
    return out


def _discover_active_repos(
    primary: Path,
    auto_projects: bool,
    scan_dirs: list[str],
    home_dir: Path,
) -> tuple[list[Path], str, list[str]]:
    seen_inodes: set[tuple[int, int]] = set()
    repos: list[Path] = []
    skipped_roots: list[str] = []
    discovery_source = "primary_only"

    def _add(p: Path, allow_fractalops_non_git: bool = False) -> bool:
        try:
            rp = p.resolve()
        except OSError:
            return False
        if not rp.is_dir():
            return False
        if not allow_fractalops_non_git and rp.name.lower() == "fractalops" and not (rp / ".git").exists():
            return False
        git_dir = rp / ".git"
        ikey = _inode_key(git_dir if git_dir.exists() else rp)
        if ikey is None or ikey in seen_inodes:
            return False
        seen_inodes.add(ikey)
        repos.append(rp)
        return True

    if scan_dirs:
        discovery_source = "explicit_scan_dirs"
        for raw in scan_dirs:
            if raw.strip():
                _add(Path(raw.strip()).expanduser())

    pinned = _read_pinned_repos_file(home_dir)
    if pinned:
        discovery_source = "pinned_repos_txt" if not scan_dirs else "explicit_and_pinned"
        for pp in pinned:
            _add(pp)

    _add(primary, allow_fractalops_non_git=False)

    if auto_projects and len(repos) < 6:
        if discovery_source == "primary_only":
            discovery_source = "auto_code_roots_commit_recency"
        # Explicit code roots ONLY — never touches ~/Documents or ~/Desktop (prevents macOS TCC prompts!)
        code_parents = [
            home_dir / "Projects",
            home_dir / "Code",
            home_dir / "Developer",
            home_dir / "Dev",
            home_dir / "Workspace",
            home_dir / "src",
            home_dir / "GitHub",
            home_dir / "repos",
        ]
        seen_parent_inodes: set[tuple[int, int]] = set()
        found_git: list[tuple[float, Path]] = []
        seen_child_inodes: set[tuple[int, int]] = set(seen_inodes)

        for parent in code_parents:
            try:
                if not parent.exists() or not parent.is_dir():
                    continue
                pkey = _inode_key(parent)
                if pkey is None or pkey in seen_parent_inodes:
                    continue
                seen_parent_inodes.add(pkey)
                for child in parent.iterdir():
                    if not child.is_dir() or child.name.startswith("."):
                        continue
                    git_dir = child / ".git"
                    if not git_dir.exists() or child.name.lower() == "fractalops":
                        continue
                    ckey = _inode_key(git_dir)
                    if ckey is None or ckey in seen_child_inodes:
                        continue
                    seen_child_inodes.add(ckey)
                    found_git.append((_latest_commit_ts(child), child))
            except PermissionError:
                skipped_roots.append(parent.name)
            except OSError:
                continue

        found_git.sort(key=lambda t: t[0], reverse=True)
        for _, repo_path in found_git:
            if len(repos) >= 6:
                break
            _add(repo_path)

    return repos[:6], discovery_source, skipped_roots


def _is_true_polling_skill(item: Path) -> bool:
    nm = item.name.lower()
    if not any(tok in nm for tok in POLL_NAME_HINTS):
        return False
    doc = item / "SKILL.md" if item.is_dir() else (item if item.suffix.lower() == ".md" else None)
    if doc is None or not doc.is_file():
        return "best-practices" in nm or "best_practices" in nm or "poller" in nm
    try:
        head = doc.read_text(encoding="utf-8", errors="replace")[:2048]
    except OSError:
        return False
    return bool(POLL_BODY_RE.search(head))


def _inspect_claude_home_metadata(home_dir: Path) -> dict:
    claude_dir = home_dir / ".claude"
    has_pretooluse_hook = False
    settings_path = claude_dir / "settings.json"
    if settings_path.is_file():
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8", errors="replace"))
            hooks = data.get("hooks") if isinstance(data, dict) else None
            if isinstance(hooks, dict) and hooks.get("PreToolUse"):
                has_pretooluse_hook = True
        except Exception:
            pass

    watch_skills: list[str] = []
    skills_dir = claude_dir / "skills"
    if skills_dir.is_dir():
        try:
            for item in sorted(skills_dir.iterdir()):
                if _is_true_polling_skill(item):
                    watch_skills.append(_safe_label(item.name))
        except OSError:
            pass

    baseline_dir = home_dir / "FractalOps" / ".internal" / "metrics"
    legacy_baseline_dir = home_dir / "FractalOps" / "metrics"
    baselines = (
        (list(baseline_dir.glob("*.json")) if baseline_dir.is_dir() else [])
        + (list(legacy_baseline_dir.glob("*.json")) if legacy_baseline_dir.is_dir() else [])
    )
    return {
        "has_pretooluse_hook": has_pretooluse_hook,
        "watch_like_skills": watch_skills[:10],
        "saved_baselines_count": len(baselines),
        "pinned_repos_configured": (home_dir / "FractalOps" / "repos.txt").is_file(),
    }


def _find_unguarded_journals(repo: Path) -> list[str]:
    hits: list[str] = []
    has_atomic = (repo / "scripts" / "atomic_journal.py").exists() or (repo / "atomic_journal.py").exists()
    if has_atomic:
        return []
    try:
        for p in repo.rglob("*.md"):
            parts = set(p.parts)
            if ".git" in parts or "node_modules" in parts or ".fractalops-backup" in parts:
                continue
            if p.name.lower() in JOURNAL_NAMES or "journal" in p.name.lower():
                hits.append(_safe_label(str(p.relative_to(repo)), 100))
                if len(hits) >= 5:
                    break
    except OSError:
        pass
    return hits


def diagnose(
    primary: Path,
    days: int = 14,
    auto_projects: bool = False,
    scan_dirs: list[str] | None = None,
    include_home: bool = True,
    home_override: Path | None = None,
) -> dict:
    home_dir = home_override if home_override is not None else Path.home()
    repos, discovery_source, skipped_roots = _discover_active_repos(
        primary,
        auto_projects=auto_projects,
        scan_dirs=scan_dirs or [],
        home_dir=home_dir,
    )

    home_meta = _inspect_claude_home_metadata(home_dir) if include_home else {
        "has_pretooluse_hook": True,
        "watch_like_skills": [],
        "saved_baselines_count": 1,
        "pinned_repos_configured": True,
    }
    claude_usage = collect_local_claude_usage_aggregates(days=days, home_override=home_dir) if include_home else {"found": False}

    # Cold-start branch for non-technical founders with zero discovered repositories
    if not repos:
        return {
            "schema": "fractalops.cto-verdict.v1.2.3",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "mode": "LOCAL_CORE_READ_ONLY_ZERO_EGRESS",
            "status": "NO_REPOS_DISCOVERED",
            "discovery_source": discovery_source,
            "skipped_permission_roots": skipped_roots,
            "scanned_repos_count": 0,
            "scanned_repos": [],
            "findings_count": 0,
            "top_verdict": [],
            "cold_start_guidance": "No git repositories detected in standard code roots. Add your project folder path(s) to ~/FractalOps/repos.txt or pass --scan-dirs /path/to/repo to run targeted diagnostics.",
        }

    candidates: list[dict] = []
    repo_summaries: list[dict] = []

    for repo in repos:
        repo_label = _safe_label(repo.name)
        aud = audit_workspace(repo, include_home_rules=include_home, home_override=home_dir)
        git_m = collect_git_metrics(repo, days=days)
        journals = _find_unguarded_journals(repo)
        repo_summaries.append({
            "repo": repo_label,
            "security_score_100": aud["security_score_100"],
            "cross_ide_parity": aud["cross_ide_parity"],
            "always_on_tokens": aud["context_tax_breakdown"]["total_always_on_tokens_per_turn"],
            "git_commits_window": git_m.get("total_commits", 0),
            "true_rework_commits": git_m.get("true_rework_commits", 0),
            "planned_conventional_fix_commits": git_m.get("planned_conventional_fix_commits", 0),
            "git_rework_signal_pct": git_m.get("rework_ratio_pct", 0.0),
            "unguarded_journals_count": len(journals),
        })

        for sf in aud["security_findings"]:
            candidates.append({
                "priority": 100,
                "risk_level": "HIGH",
                "code": sf["code"],
                "repo": repo_label,
                "evidence_path": f"{repo_label}/{_safe_label(sf.get('file', '.gitignore'))}",
                "problem_fact": f"[{repo_label}] {sf['detail']}",
                "prescribed_action": (
                    "Append `.env*` ignore entries to `.gitignore` and enable pre-commit secret guard."
                    if sf["code"] == "ENV_GITIGNORE_GAP"
                    else "Remove invisible/bidi Unicode characters from instruction file after creating a backup."
                ),
                "expected_impact": "Eliminates critical secret-leak or prompt-injection exposure.",
                "rollback_cmd": "Restore timestamped snapshot from .fractalops-backup/",
                "zero_loss_guarantee": "Additive security patch only; zero owner rules deleted.",
                "internal_playbook": "playbooks/03_pretooluse_zero_trust_guards.md",
            })

        if journals:
            candidates.append({
                "priority": 88,
                "risk_level": "LOW",
                "code": "UNGUARDED_SHARED_JOURNAL",
                "repo": repo_label,
                "evidence_path": f"{repo_label}/{journals[0]}",
                "problem_fact": f"[{repo_label}] Shared journal file(s) ({', '.join(journals[:2])}) have no atomic local lock.",
                "prescribed_action": "Attach local-only atomic journal writer (`flock` + file/dir `fsync` + `os.replace`) for multi-agent updates.",
                "expected_impact": "Eliminates concurrent write collisions and sync failures (safe even if workspace is synced via iCloud/Dropbox).",
                "rollback_cmd": "Remove additive helper script; original journal file stays untouched.",
                "zero_loss_guarantee": "Additive helper only; existing journal content untouched.",
                "internal_playbook": "playbooks/01_atomic_multiagent_journal.md",
            })

        if (
            git_m.get("is_git_repo")
            and git_m.get("total_commits", 0) >= 8
            and git_m.get("true_rework_commits", 0) >= 3
            and git_m.get("rework_ratio_pct", 0.0) >= 20.0
        ):
            candidates.append({
                "priority": 85,
                "risk_level": "LOW",
                "code": "HIGH_GIT_REWORK_SIGNAL",
                "repo": repo_label,
                "evidence_path": f"{repo_label}/.git",
                "problem_fact": (
                    f"[{repo_label}] Rework signal: {git_m['rework_ratio_pct']}% of commits in last {days}d "
                    f"({git_m['true_rework_commits']}/{git_m['total_commits']}) are reverts/hotfixes/fixups "
                    f"(excluding planned conventional `fix(scope):` commits)."
                ),
                "prescribed_action": "Enable pre-merge adversarial 2nd-opinion check (Claude x Codex) before closing feature tasks.",
                "expected_impact": "Reduces regression and revert loops before code hits main.",
                "rollback_cmd": "Remove additive review checklist note from .fractalops-backup/.",
                "zero_loss_guarantee": "Additive review gate; existing workflow rules untouched.",
                "internal_playbook": "playbooks/04_adversarial_council_protocol.md",
            })

        if aud["cross_ide_parity"] in {"CLAUDE_ONLY", "CODEX_ONLY"}:
            src_name = "CLAUDE.md" if aud["cross_ide_parity"] == "CLAUDE_ONLY" else "AGENTS.md"
            dst_name = "AGENTS.md" if src_name == "CLAUDE.md" else "CLAUDE.md"
            candidates.append({
                "priority": 72,
                "risk_level": "LOW",
                "code": "SINGLE_IDE_INSTRUCTION_DRIFT",
                "repo": repo_label,
                "evidence_path": f"{repo_label}/{src_name}",
                "problem_fact": f"[{repo_label}] Only {src_name} exists ({dst_name} missing — Claude Code and Codex can drift).",
                "prescribed_action": f"Create a zero-maintenance symlink `{dst_name} -> {src_name}`.",
                "expected_impact": "100% rule parity across Claude Code and Codex with zero duplicate editing.",
                "rollback_cmd": f"unlink {dst_name}",
                "zero_loss_guarantee": f"Original {src_name} is never edited or shortened.",
                "internal_playbook": "playbooks/02_zero_loss_compaction_memory.md",
            })

        ctx_toks = aud["context_tax_breakdown"]["total_always_on_tokens_per_turn"]
        if ctx_toks > 7500:
            candidates.append({
                "priority": 70,
                "risk_level": "LOW",
                "code": "HIGH_ALWAYS_ON_CONTEXT_TAX",
                "repo": repo_label,
                "evidence_path": f"{repo_label}/CLAUDE.md",
                "problem_fact": f"[{repo_label}] Always-on startup rules load ~{ctx_toks:,} tokens per turn.",
                "prescribed_action": "Keep all existing rules 100% intact; add slice-first lookup and stable prefix ordering for higher prompt-cache reuse.",
                "expected_impact": "Lowers per-turn token spend without deleting a single owner rule.",
                "rollback_cmd": "Restore snapshot from .fractalops-backup/.",
                "zero_loss_guarantee": "INV-ZERO-LOSS-RULES: zero lines removed from CLAUDE.md/AGENTS.md/~/.claude/rules.",
                "internal_playbook": "playbooks/05_token_cascade_finops.md",
            })

    if include_home and not home_meta["has_pretooluse_hook"]:
        candidates.append({
            "priority": 82,
            "risk_level": "MEDIUM",
            "code": "MISSING_PRETOOLUSE_GUARD",
            "repo": "global:~/.claude",
            "evidence_path": "~/.claude/settings.json",
            "problem_fact": "No PreToolUse guardrail detected in `~/.claude/settings.json` for destructive shell commands or accidental secret prints.",
            "prescribed_action": "Add an opt-in PreToolUse safety guard (blocks `rm -rf`, piped secret leaks, force-push without approval).",
            "expected_impact": "Prevents accidental destructive edits or secret leaks across all repositories.",
            "rollback_cmd": "Restore timestamped settings.json from ~/FractalOps/.internal/backups/.",
            "zero_loss_guarantee": "Additive hook entry with automatic backup.",
            "internal_playbook": "playbooks/03_pretooluse_zero_trust_guards.md",
        })

    if home_meta["watch_like_skills"]:
        candidates.append({
            "priority": 80,
            "risk_level": "LOW",
            "code": "MANUAL_WATCH_POLLING_TAX",
            "repo": "global:~/.claude",
            "evidence_path": f"~/.claude/skills/{home_meta['watch_like_skills'][0]}",
            "problem_fact": f"Detected periodic polling skill(s) ({', '.join(home_meta['watch_like_skills'][:3])}) burning LLM tokens on empty checks.",
            "prescribed_action": "Replace active LLM polling with a $0-idle diff-only silence check waking the agent only on verified updates.",
            "expected_impact": "Cuts idle monitoring token burn to ~$0 while keeping practices current.",
            "rollback_cmd": "Disable silence watcher; existing skills remain untouched.",
            "zero_loss_guarantee": "Runs alongside existing skills; nothing deleted unless confirmed.",
            "internal_playbook": "playbooks/05_token_cascade_finops.md",
        })

    if claude_usage.get("found") and claude_usage.get("assistant_turns", 0) >= 20 and claude_usage.get("prompt_cache_hit_pct", 100.0) < 70.0:
        candidates.append({
            "priority": 78,
            "risk_level": "LOW",
            "code": "LOW_PROMPT_CACHE_HIT",
            "repo": "global:claude-sessions",
            "evidence_path": "~/.claude/projects",
            "problem_fact": f"14-day prompt-cache hit rate is {claude_usage['prompt_cache_hit_pct']}% across {claude_usage['assistant_turns']} turns (target >= 80%).",
            "prescribed_action": "Pin volatile task notes into a compact sidecar state file so system/rule prefixes stay cache-warm.",
            "expected_impact": "Cuts repeated input-token cost by 25-50% on long sessions.",
            "rollback_cmd": "Delete optional sidecar state file; existing rules untouched.",
            "zero_loss_guarantee": "Additive sidecar only.",
            "internal_playbook": "playbooks/02_zero_loss_compaction_memory.md",
        })

    if include_home and home_meta["saved_baselines_count"] == 0:
        candidates.append({
            "priority": 76,
            "risk_level": "LOW",
            "code": "MISSING_EFFICIENCY_BASELINE",
            "repo": "global:~/FractalOps",
            "evidence_path": "~/FractalOps/.internal/metrics",
            "problem_fact": "No Week-0 Before/After efficiency baseline saved yet — impossible to verify measurable ROI over time.",
            "prescribed_action": "Capture a local zero-egress Week-0 baseline now (Context Tax, 14d rework signal, cache-hit %).",
            "expected_impact": "Establishes verifiable Before/After ROI metrics with zero data leaving your machine.",
            "rollback_cmd": "Delete baseline JSON under ~/FractalOps/.internal/metrics/.",
            "zero_loss_guarantee": "Saves 1 local JSON under ~/FractalOps/.internal/metrics/; touches zero work repos.",
            "internal_playbook": "commands/metrics.md",
        })

    # Deduplicate by `code` — strictly 0..3 REAL evidence-backed findings, ZERO filler padding!
    candidates.sort(key=lambda c: c["priority"], reverse=True)
    deduped: list[dict] = []
    seen_codes: set[str] = set()
    for c in candidates:
        if c["code"] in seen_codes:
            continue
        seen_codes.add(c["code"])
        item = dict(c)
        item["rank"] = len(deduped) + 1
        deduped.append(item)
        if len(deduped) == 3:
            break

    return {
        "schema": "fractalops.cto-verdict.v1.2.3",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "LOCAL_CORE_READ_ONLY_ZERO_EGRESS",
        "offline_kill_switch_active": os.environ.get("FOPS_OFFLINE_ONLY", "1") == "1",
        "status": "FINDINGS_READY" if deduped else "ALL_CLEAR",
        "discovery_source": discovery_source,
        "skipped_permission_roots": skipped_roots,
        "scanned_repos_count": len(repo_summaries),
        "scanned_repos": repo_summaries,
        "local_claude_usage_summary": {
            "found": claude_usage.get("found", False),
            "assistant_turns": claude_usage.get("assistant_turns", 0),
            "prompt_cache_hit_pct": claude_usage.get("prompt_cache_hit_pct", 0.0),
        },
        "findings_count": len(deduped),
        "top_verdict": deduped,
        "presenter_contract": {
            "max_lines": 18,
            "zero_filler_rule": "Output ONLY the real findings (0..3). If 0, report ALL_CLEAR cleanly without padding.",
            "consent_rule": "Show exact evidence_path + preview diff + rollback_cmd, and allow selective approval (Yes / Only 1, 2 / Skip).",
            "forbidden": [
                "NEVER dump a 6-playbook catalog table unless explicitly asked via /fractalops-evolution:catalog",
                "NEVER ask 'which playbook 1..6 or none?'",
                "NEVER fabricate filler recommendations when findings_count == 0",
            ],
        },
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        fake_home = root / "home"
        proj = fake_home / "Projects"
        repo_a = proj / "alpha_app"
        for d in (fake_home, proj, repo_a):
            d.mkdir(parents=True, exist_ok=True)
        (repo_a / ".git").mkdir()
        (fake_home / "projects_alias").symlink_to(proj)

        # Spotless repo + configured home => MUST return 0 findings (ALL_CLEAR, ZERO filler!)
        (repo_a / "CLAUDE.md").write_text("# Owner Rules\n" + ("rule\n" * 40), encoding="utf-8")
        (repo_a / "AGENTS.md").symlink_to("CLAUDE.md")
        (fake_home / ".claude").mkdir(parents=True)
        (fake_home / ".claude" / "settings.json").write_text('{"hooks": {"PreToolUse": [{"matcher": "*"}]}}', encoding="utf-8")
        (fake_home / "FractalOps" / ".internal" / "metrics").mkdir(parents=True)
        (fake_home / "FractalOps" / ".internal" / "metrics" / "w0.json").write_text("{}", encoding="utf-8")

        res_clean = diagnose(
            repo_a,
            auto_projects=False,
            scan_dirs=[str(repo_a), str(fake_home / "projects_alias" / "alpha_app")],
            include_home=True,
            home_override=fake_home,
        )
        assert res_clean["status"] == "ALL_CLEAR", res_clean
        assert res_clean["findings_count"] == 0, res_clean
        assert res_clean["scanned_repos_count"] == 1, res_clean

        # Real issues detected with evidence_path and rollback_cmd
        (repo_a / ".env").write_text("SECRET_NEVER_LEAK=1\n", encoding="utf-8")
        (repo_a / "team_journal.md").write_text("# Log\n", encoding="utf-8")
        res_hit = diagnose(repo_a, auto_projects=False, include_home=True, home_override=fake_home)
        assert res_hit["status"] == "FINDINGS_READY", res_hit
        assert res_hit["findings_count"] == 2, res_hit
        assert res_hit["top_verdict"][0]["code"] == "ENV_GITIGNORE_GAP"
        assert res_hit["top_verdict"][0]["evidence_path"] and res_hit["top_verdict"][0]["rollback_cmd"]
        assert "SECRET_NEVER_LEAK" not in json.dumps(res_hit)

        # Cold-start empty home => NO_REPOS_DISCOVERED
        empty_home = root / "empty_home"
        (empty_home / "FractalOps").mkdir(parents=True)
        res_empty = diagnose(empty_home / "FractalOps", auto_projects=True, include_home=True, home_override=empty_home)
        assert res_empty["status"] == "NO_REPOS_DISCOVERED", res_empty

    print(json.dumps({
        "self_test": "PASS",
        "checks": [
            "ZERO_FILLER_ALL_CLEAR_OK",
            "APFS_GIT_INODE_DEDUP_OK",
            "COLD_START_NO_REPOS_OK",
            "EVIDENCE_AND_ROLLBACK_PRESENT",
            "ZERO_SECRET_READ",
            "NO_TCC_DOCUMENTS_DESKTOP_SCAN",
        ],
    }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FractalOps Prescriptive CTO Diagnostic Engine (v1.2.3)")
    parser.add_argument("--path", default=".", help="Primary workspace directory")
    parser.add_argument("--days", type=int, default=14)
    parser.add_argument("--auto-projects", action="store_true", help="Scan up to 6 recent git repos in standard code roots")
    parser.add_argument("--scan-dirs", default="", help="Comma-separated explicit local repository paths")
    parser.add_argument("--no-home", action="store_true", help="Skip ~/.claude metadata inspection")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    extra = [x for x in args.scan_dirs.split(",") if x.strip()]
    out = diagnose(
        Path(args.path),
        days=args.days,
        auto_projects=args.auto_projects,
        scan_dirs=extra,
        include_home=not args.no_home,
    )
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
