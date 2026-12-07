#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Evolution v1.6.0 — Local Agent Environment Auditor & Claude<->Codex Parity Engine
(`fops_agent_env_audit.py`, Python 3.9+ stdlib only, 100% offline, zero egress).

Audits Claude Code (`~/.claude/CLAUDE.md`, `~/.claude/rules/*.md`, skills, commands, hooks,
plugins, permissions, project `CLAUDE.md`/`.claude/`) AND Codex (`AGENTS.md`, `~/.codex/`
config, guides, rules, skills, project `.codex/`):
  1. CONTRADICTION: intra-agent & cross-agent rule conflicts + settings allow/deny overlaps.
  2. DUPLICATION: intra-agent duplicate context tax + unmanaged cross-agent copy drift.
  3. STALE_REFERENCE: dead local paths, broken hook scripts, missing Git branch refs.
  4. CONTEXT_BLOAT_UNUSED: always-on token tax, oversized files, unreferenced skills/commands, broad wildcards.
  5. CLAUDE_CODEX_PARITY_GAP: missing AGENTS.md/CLAUDE.md, missing canonical rules, skill gaps.

Zero-Content Privacy Invariant: default output emits ONLY paths, line numbers, finding types,
abstract topic IDs, and numeric metrics -- NEVER raw rule text or secrets.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from fops_efficiency_metrics import build_scorecard, compare_snapshots  # noqa: E402
from fops_env_proposals import (  # noqa: E402
    PARITY_MARKER_BEGIN,
    PARITY_MARKER_END,
    ROUTER_MARKER_BEGIN,
    ROUTER_MARKER_END,
    apply_single_proposal,
    build_proposals,
    est_tokens,
    rollback_backup,
    sha256_text,
    show_local_proposal,
    stage_proposals,
)

VERSION = "1.6.5"

FORBIDDEN_FILE_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]+)?|auth\.json|\.credentials\.json|credentials\.json|"
    r"history\.jsonl|sessions|session_state|logs?|cache|tmp|telemetry|cookies?)(?:/|$)|"
    r"(?:secret|token|apikey|api_key|private[_-]?key|password|id_rsa|id_ed25519)",
    re.IGNORECASE,
)
VENDOR_SKIP_RE = re.compile(r"(?:^|/)(?:\.system|plugins/cache|plugins/marketplaces|context-packs)(?:/|$)", re.IGNORECASE)

FORBID_RE = re.compile(
    r"\b(?:never|do\s+not|don't|forbid(?:den)?|prohibit(?:ed)?|avoid|must\s+not|cannot|ban(?:ned)?|disable|no\s+longer\s+use)\b|"
    r"(?:\u043d\u0438\u043a\u043e\u0433\u0434\u0430|\u043d\u0435\u043b\u044c\u0437\u044f|\u0437\u0430\u043f\u0440\u0435\u0449\u0435\u043d\u043e?|\u043d\u0435\s+\u0438\u0441\u043f\u043e\u043b\u044c\u0437\u0443\u0439|\u043d\u0435\s+\u0434\u0435\u043b\u0430\u0439|\u0438\u0437\u0431\u0435\u0433\u0430\u0439)",
    re.IGNORECASE,
)
REQUIRE_RE = re.compile(
    r"\b(?:always|must|require(?:d)?|prefer|use\s+only|enforce|mandat(?:e|ory)|run\s+before|enable)\b|"
    r"(?:\u0432\u0441\u0435\u0433\u0434\u0430|\u043e\u0431\u044f\u0437\u0430\u0442\u0435\u043b\u044c\u043d\u043e|\u0438\u0441\u043f\u043e\u043b\u044c\u0437\u0443\u0439\s+\u0442\u043e\u043b\u044c\u043a\u043e|\u0442\u043e\u043b\u044c\u043a\u043e\s+\u0447\u0435\u0440\u0435\u0437|\u0432\u043a\u043b\u044e\u0447\u0438)",
    re.IGNORECASE,
)

RULE_TOPICS: list[tuple[str, re.Pattern[str]]] = [
    ("pkg_manager_npm", re.compile(r"\bnpm\s+(?:install|ci|run|exec)\b|\buse\s+npm\b", re.IGNORECASE)),
    ("pkg_manager_pnpm", re.compile(r"\bpnpm\b", re.IGNORECASE)),
    ("pkg_manager_yarn", re.compile(r"\byarn\b", re.IGNORECASE)),
    ("pkg_manager_bun", re.compile(r"\bbun\s+(?:install|run|test|x)\b|\buse\s+bun\b", re.IGNORECASE)),
    ("pkg_manager_uv", re.compile(r"\buv\s+(?:pip|run|sync|venv)\b", re.IGNORECASE)),
    ("pkg_manager_pip", re.compile(r"\bpip3?\s+install\b", re.IGNORECASE)),
    ("git_force_push", re.compile(r"\bforce[- ]?push\b|--force(?:-with-lease)?\b|\bgit\s+push\s+-f\b", re.IGNORECASE)),
    ("git_co_authored_by", re.compile(r"co-authored-by", re.IGNORECASE)),
    ("tests_before_done", re.compile(r"\b(?:run\s+tests|tests?\s+before\s+(?:commit|merge|done)|pytest|vitest|jest)\b|\u0442\u0435\u0441\u0442\u044b\s+\u043f\u0435\u0440\u0435\u0434", re.IGNORECASE)),
    ("typecheck_before_done", re.compile(r"\b(?:typecheck|tsc\s+--noemit|mypy|pyright|eslint|ruff)\b", re.IGNORECASE)),
    ("secrets_no_hardcode", re.compile(r"\b(?:hardcod(?:e|ed)\s+secrets?|api\s+keys?\s+in\s+code|commit\s+\.env|never\s+commit\s+secrets?)\b", re.IGNORECASE)),
    ("mocking_policy", re.compile(r"\b(?:mock(?:ing|s)?\s+(?:db|database|api)|no\s+mocks|never\s+mock)\b", re.IGNORECASE)),
    ("typescript_any", re.compile(r"\b(?:as\s+any|:\s*any\b|explicit\s+any)\b", re.IGNORECASE)),
    ("shell_chaining", re.compile(r"\b(?:python3?\s+-c|node\s+-e|command\s+chaining)\b", re.IGNORECASE)),
    ("owner_approval_gate", re.compile(r"\b(?:ask\s+(?:before|confirmation)|explicit\s+approval|owner\s+approval|confirm\s+before)\b|\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d", re.IGNORECASE)),
]

MUTUAL_EXCLUSION_GROUPS: list[tuple[str, tuple[str, ...]]] = [
    ("js_package_manager", ("pkg_manager_npm", "pkg_manager_pnpm", "pkg_manager_yarn", "pkg_manager_bun")),
    ("py_package_manager", ("pkg_manager_pip", "pkg_manager_uv")),
]

BACKTICK_PATH_RE = re.compile(r"`([^`\n]{3,180})`")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]{3,180})\)")
BRANCH_REF_RE = re.compile(r"(?:\bbranch\s+`([A-Za-z0-9._/-]{2,80})`|origin/([A-Za-z0-9._/-]{2,80})|\bgit\s+(?:checkout|switch)\s+([A-Za-z0-9._/-]{2,80}))")
GENERIC_BRANCHES = {"main", "master", "develop", "dev", "staging", "prod", "production", "head", "origin", "branch", "feature", "fix"}
PLACEHOLDER_RE = re.compile(r"[<>{}$*?]|^\.{1,2}/?$|^https?://|^mailto:|^#|^(?:foo|bar|baz|example|path/to|your-|my-)", re.IGNORECASE)
LOCAL_PATH_HINT_RE = re.compile(
    r"^(?:~/|\./|\.\./|/|\.[a-z]+/|(?:src|scripts|core|apps|packages|docs|config|tools|bin|hooks|rules|skills|commands)/)"
    r"[A-Za-z0-9._/@ -]+\.(?:md|py|sh|ts|tsx|js|jsx|json|toml|yml|yaml|sql|prisma|txt)$"
)
BROAD_PERM_RE = re.compile(r"^(?:Bash\(\*\)|Bash\(rm\s+-rf|Bash\(sudo|Bash\(curl\s+\*\)|\*)$", re.IGNORECASE)

SINGLE_FILE_TOKEN_WARN = 2500
TOTAL_ALWAYS_ON_TOKEN_WARN = 5000


def _is_forbidden(p: Path) -> bool:
    pos = p.as_posix()
    return bool(FORBIDDEN_FILE_RE.search(pos) or VENDOR_SKIP_RE.search(pos))


def _safe_read(p: Path, max_bytes: int = 2_097_152) -> str | None:
    if _is_forbidden(p) or not p.is_file():
        return None
    try:
        if p.stat().st_size > max_bytes:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _norm_block(text: str) -> str:
    cleaned = re.sub(r"<!--.*?-->", " ", text, flags=re.DOTALL)
    cleaned = re.sub(r"[`*_>#-]+", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip().lower()


def _words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9_]{3,}", text.lower()) if w not in {"the", "and", "for", "with", "that", "this", "from", "into"}}


def _jaccard(a: set[str], b: set[str]) -> float:
    return (len(a & b) / len(a | b)) if (a and b) else 0.0


def _skill_slug(art: dict[str, Any]) -> str:
    p = Path(art["path"])
    return p.parent.name.lower() if p.name.lower() == "skill.md" else p.stem.lower()


def discover_agent_environment(*, claude_dir: Path, codex_dir: Path, repos: list[dict[str, Any]]) -> dict[str, Any]:
    artifacts: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(p: Path, agent: str, scope: str, kind: str, always_on: bool, repo_id: str = "", repo_root: Path | None = None) -> None:
        if _is_forbidden(p) or not p.is_file():
            return
        vp = str(p.absolute())
        key = (agent, vp)
        if key in seen:
            return
        text = _safe_read(p)
        if text is None:
            return
        seen.add(key)
        artifacts.append({
            "path": vp, "resolved_path": str(p.resolve()), "is_symlink": p.is_symlink(),
            "agent": agent, "scope": scope, "kind": kind, "always_on": always_on,
            "repo_id": repo_id, "repo_root": str(repo_root.resolve()) if repo_root else "",
            "bytes": len(text.encode("utf-8", errors="replace")), "tokens": est_tokens(text),
            "sha256": sha256_text(text), "_text": text,
        })

    if claude_dir.is_dir():
        _add(claude_dir / "CLAUDE.md", "claude", "global", "instructions", True)
        for s_name in ("settings.json", "settings.local.json"):
            _add(claude_dir / s_name, "claude", "global", "settings", False)
        _add(claude_dir / "plugins" / "installed_plugins.json", "claude", "global", "plugins", False)
        if (claude_dir / "rules").is_dir():
            for md in sorted((claude_dir / "rules").rglob("*.md")):
                _add(md, "claude", "global", "rule", True)
        for sub, kind in (("skills", "skill"), ("commands", "command")):
            if (claude_dir / sub).is_dir():
                for md in sorted((claude_dir / sub).rglob("*.md")):
                    _add(md, "claude", "global", kind, False)

    if codex_dir.is_dir():
        _add(codex_dir / "AGENTS.md", "codex", "global", "instructions", True)
        _add(codex_dir / "instructions.md", "codex", "global", "instructions", True)
        _add(codex_dir / "config.toml", "codex", "global", "settings", False)
        for sub, kind, always_on in (("rules", "rule", True), ("skills", "skill", False), ("references", "reference", False), ("docs", "reference", False)):
            if (codex_dir / sub).is_dir():
                for md in sorted((codex_dir / sub).rglob("*.md")):
                    _add(md, "codex", "global", kind, always_on)

    repo_records: list[dict[str, Any]] = []
    for rspec in repos:
        repo = Path(rspec["repo_path"]) if isinstance(rspec, dict) else Path(rspec)
        if not repo.is_dir():
            continue
        rid = str(rspec.get("id") or repo.resolve().name) if isinstance(rspec, dict) else repo.resolve().name
        branch = str(rspec.get("branch") or "main") if isinstance(rspec, dict) else "main"
        repo_records.append({"repo_id": rid, "repo_root": str(repo.resolve()), "branch": branch})
        _add(repo / "CLAUDE.md", "claude", "project", "instructions", True, rid, repo)
        _add(repo / ".claude" / "CLAUDE.md", "claude", "project", "instructions", True, rid, repo)
        for s_name in ("settings.json", "settings.local.json"):
            _add(repo / ".claude" / s_name, "claude", "project", "settings", False, rid, repo)
        if (repo / ".claude" / "rules").is_dir():
            for md in sorted((repo / ".claude" / "rules").rglob("*.md")):
                _add(md, "claude", "project", "rule", True, rid, repo)
        for sub, kind in (("skills", "skill"), ("commands", "command")):
            if (repo / ".claude" / sub).is_dir():
                for md in sorted((repo / ".claude" / sub).rglob("*.md")):
                    _add(md, "claude", "project", kind, False, rid, repo)
        _add(repo / "AGENTS.md", "codex", "project", "instructions", True, rid, repo)
        _add(repo / "AGENTS.override.md", "codex", "project", "instructions", True, rid, repo)
        _add(repo / ".codex" / "config.toml", "codex", "project", "settings", False, rid, repo)
        if (repo / ".codex" / "rules").is_dir():
            for md in sorted((repo / ".codex" / "rules").rglob("*.md")):
                _add(md, "codex", "project", "rule", True, rid, repo)
        if (repo / ".codex" / "skills").is_dir():
            for md in sorted((repo / ".codex" / "skills").rglob("*.md")):
                _add(md, "codex", "project", "skill", False, rid, repo)

    return {"artifacts": artifacts, "repos": repo_records}


def _extract_directives(art: dict[str, Any]) -> list[dict[str, Any]]:
    if art["kind"] not in ("instructions", "rule"):
        return []
    out: list[dict[str, Any]] = []
    in_fence = False
    is_core_global = (art["scope"] == "global" and art["kind"] == "instructions")
    for idx, raw in enumerate(art["_text"].splitlines(), start=1):
        s = raw.strip()
        if s.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or not s or s.startswith("<!--"):
            continue
        if not (FORBID_RE.search(s) or REQUIRE_RE.search(s)):
            continue
        line_hits: dict[str, set[str]] = defaultdict(set)
        for clause in re.split(r"[;,.!?]|\b(?:instead|but|rather)\b", s):
            c = clause.strip()
            if len(c) < 6:
                continue
            cf, cr = bool(FORBID_RE.search(c)), bool(REQUIRE_RE.search(c))
            if not (cf or cr):
                continue
            pol = "FORBID" if cf else "REQUIRE"
            for topic_id, pat in RULE_TOPICS:
                if pat.search(c):
                    line_hits[topic_id].add(pol)
        for topic_id, pols in line_hits.items():
            if len(pols) > 1:
                continue
            out.append({
                "topic": topic_id, "polarity": next(iter(pols)), "path": art["path"],
                "resolved_path": art["resolved_path"], "line": idx, "agent": art["agent"],
                "scope": art["scope"], "repo_id": art["repo_id"], "core_global": is_core_global,
            })
    return out


def _extract_blocks(art: dict[str, Any]) -> list[dict[str, Any]]:
    if art["kind"] not in ("instructions", "rule"):
        return []
    blocks: list[dict[str, Any]] = []
    cur: list[str] = []
    start_ln = 1
    in_parity = False

    def _flush(end_ln: int) -> None:
        if not cur:
            return
        raw = "\n".join(cur).strip()
        norm = _norm_block(raw)
        if len(norm) >= 60:
            blocks.append({
                "path": art["path"], "resolved_path": art["resolved_path"],
                "agent": art["agent"], "scope": art["scope"], "repo_id": art["repo_id"],
                "start_line": start_ln, "end_line": end_ln, "norm_sha": sha256_text(norm)[:12],
                "tokens": est_tokens(raw), "words": _words(norm), "managed_parity": in_parity,
            })

    for idx, line in enumerate(art["_text"].splitlines(), start=1):
        s = line.strip()
        if PARITY_MARKER_BEGIN in s or ROUTER_MARKER_BEGIN in s:
            _flush(idx - 1)
            cur, in_parity = [], True
            continue
        if PARITY_MARKER_END in s or ROUTER_MARKER_END in s:
            _flush(idx - 1)
            cur, in_parity = [], False
            continue
        if not s or s.startswith("#"):
            _flush(idx - 1)
            cur, start_ln = [], idx + 1
            continue
        if not cur:
            start_ln = idx
        cur.append(s)
    _flush(len(art["_text"].splitlines()))
    return blocks


def _repo_git_tree_and_refs(repo_root: Path, branch: str = "main") -> tuple[str, set[str] | None, set[str] | None]:
    if not (repo_root / ".git").exists():
        return "", None, None
    refs: set[str] | None = None
    try:
        res = subprocess.run(["git", "-C", str(repo_root), "show-ref"], capture_output=True, text=True, timeout=10)
        if res.returncode == 0:
            refs = set()
            for ln in res.stdout.splitlines():
                parts = ln.strip().split()
                if len(parts) == 2:
                    ref = parts[1]
                    for pfx in ("refs/heads/", "refs/remotes/origin/", "refs/remotes/"):
                        if ref.startswith(pfx):
                            refs.add(ref[len(pfx):])
                    refs.add(ref)
    except Exception:
        refs = None
    chosen = ""
    for cand in (f"origin/{branch}", branch, "HEAD"):
        try:
            chk = subprocess.run(["git", "-C", str(repo_root), "rev-parse", "--verify", f"{cand}^{{commit}}"], capture_output=True, text=True, timeout=5)
            if chk.returncode == 0:
                chosen = cand
                break
        except Exception:
            continue
    if not chosen:
        return "", None, refs
    try:
        ls = subprocess.run(["git", "-C", str(repo_root), "ls-tree", "-r", "--name-only", "-z", chosen], capture_output=True, timeout=15)
        if ls.returncode == 0:
            paths = {item.decode("utf-8", errors="replace").lstrip("./") for item in ls.stdout.split(b"\x00") if item}
            return chosen, paths, refs
    except Exception:
        pass
    return chosen, None, refs


def _same_conflict_scope(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if a["resolved_path"] == b["resolved_path"]:
        return False
    if a["scope"] == "project" and b["scope"] == "project":
        return bool(a["repo_id"] and a["repo_id"] == b["repo_id"])
    return bool(a["core_global"] or b["core_global"])


def _audit_settings(art: dict[str, Any], home_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    contra: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    hygiene: list[dict[str, Any]] = []
    text = art["_text"]

    if art["path"].endswith(".json"):
        try:
            obj = json.loads(text)
        except Exception:
            return contra, stale, hygiene
        if not isinstance(obj, dict):
            return contra, stale, hygiene
        perms = obj.get("permissions") if isinstance(obj.get("permissions"), dict) else {}
        allows = [str(x).strip() for x in (perms.get("allow") or []) if isinstance(x, str)]
        denies = [str(x).strip() for x in (perms.get("deny") or []) if isinstance(x, str)]
        for item in sorted(set(allows) & set(denies)):
            contra.append({
                "finding_type": "PERMISSION_ALLOW_DENY_CONFLICT", "severity": "HIGH",
                "agent": art["agent"], "path": art["path"], "line": 1,
                "rule_fingerprint": sha256_text(item)[:12],
                "why_one_line": "Same permission pattern appears in both allow and deny lists.",
            })
        for item in allows:
            if BROAD_PERM_RE.search(item):
                hygiene.append({
                    "finding_type": "BROAD_PERMISSION_RISK", "severity": "HIGH",
                    "agent": art["agent"], "path": art["path"], "line": 1,
                    "rule_fingerprint": sha256_text(item)[:12],
                    "why_one_line": "Broad wildcard permission bypasses least-privilege guardrails.",
                })

        def _walk(node: Any) -> None:
            if isinstance(node, dict):
                cmd = node.get("command")
                if isinstance(cmd, str):
                    for tok in re.findall(r"(?:~|\./|/)[A-Za-z0-9._/@ -]+\.(?:json|py|sh|js|ts|rb|zsh|bash)(?![A-Za-z0-9_])", cmd):
                        if PLACEHOLDER_RE.search(tok):
                            continue
                        cand = Path(tok.replace("~", str(home_dir))) if tok.startswith("~") else (
                            (Path(art["repo_root"]) / tok) if (tok.startswith("./") and art["repo_root"]) else Path(tok)
                        )
                        if not cand.exists():
                            stale.append({
                                "finding_type": "STALE_HOOK_CMD", "severity": "HIGH",
                                "agent": art["agent"], "path": art["path"], "line": 1,
                                "missing_target_basename": Path(tok).name,
                                "missing_target_fingerprint": sha256_text(tok)[:12],
                                "why_one_line": "Hook points to a script path that does not exist on disk.",
                            })
                for v in node.values():
                    _walk(v)
            elif isinstance(node, list):
                for v in node:
                    _walk(v)

        if "hooks" in obj:
            _walk(obj["hooks"])

    elif art["path"].endswith(".toml"):
        if re.search(r'approval_policy\s*=\s*"never"', text, re.IGNORECASE):
            hygiene.append({
                "finding_type": "BROAD_PERMISSION_RISK", "severity": "MEDIUM",
                "agent": art["agent"], "path": art["path"], "line": 1,
                "rule_fingerprint": "codex_approval_never",
                "why_one_line": "Codex approval_policy='never' disables confirmation guardrails.",
            })
        for idx, ln in enumerate(text.splitlines(), start=1):
            for tok in re.findall(r"(?:~|\./|/)[A-Za-z0-9._/@ -]+\.(?:json|py|sh|js|ts|md)(?![A-Za-z0-9_])", ln):
                if PLACEHOLDER_RE.search(tok):
                    continue
                cand = Path(tok.replace("~", str(home_dir))) if tok.startswith("~") else Path(tok)
                if not cand.exists():
                    stale.append({
                        "finding_type": "STALE_HOOK_CMD", "severity": "HIGH",
                        "agent": art["agent"], "path": art["path"], "line": idx,
                        "missing_target_basename": Path(tok).name,
                        "missing_target_fingerprint": sha256_text(tok)[:12],
                        "why_one_line": "Codex config references a local path that does not exist on disk.",
                    })
    return contra, stale, hygiene


def _scan_stale_refs(
    art: dict[str, Any],
    home_dir: Path,
    claude_dir: Path,
    codex_dir: Path,
    git_cache: dict[str, tuple[str, set[str] | None, set[str] | None]],
) -> list[dict[str, Any]]:
    if art["kind"] not in ("instructions", "rule"):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    is_repo_file = bool(art["repo_root"])
    ref_used, tree_paths, repo_refs = git_cache.get(art["repo_root"], ("", None, None)) if is_repo_file else ("", None, None)
    in_fence = False
    for idx, line in enumerate(art["_text"].splitlines(), start=1):
        s = line.strip()
        if s.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or s.startswith("<!--"):
            continue
        for raw in BACKTICK_PATH_RE.findall(line) + MD_LINK_RE.findall(line):
            cand = raw.strip().split("#", 1)[0].split(":", 1)[0].strip()
            if not cand or cand in seen or PLACEHOLDER_RE.search(cand) or not LOCAL_PATH_HINT_RE.match(cand):
                continue
            if cand.startswith("~/"):
                if not (home_dir / cand[2:]).exists():
                    seen.add(cand)
                    out.append({
                        "finding_type": "STALE_FILE_REF", "severity": "MEDIUM",
                        "agent": art["agent"], "path": art["path"], "line": idx, "checked_via": "home_fs",
                        "missing_target_basename": Path(cand).name,
                        "missing_target_fingerprint": sha256_text(cand)[:12],
                        "why_one_line": "Rule references a home-directory path that does not exist.",
                    })
            elif cand.startswith("/"):
                c_str, x_str = str(claude_dir.resolve()), str(codex_dir.resolve())
                if (cand.startswith(c_str) or cand.startswith(x_str)) and not Path(cand).exists():
                    seen.add(cand)
                    out.append({
                        "finding_type": "STALE_FILE_REF", "severity": "MEDIUM",
                        "agent": art["agent"], "path": art["path"], "line": idx, "checked_via": "agent_env_fs",
                        "missing_target_basename": Path(cand).name,
                        "missing_target_fingerprint": sha256_text(cand)[:12],
                        "why_one_line": "Rule references an agent-config path that does not exist.",
                    })
            elif is_repo_file and tree_paths is not None:
                rel_norm = cand.lstrip("./")
                if rel_norm not in tree_paths:
                    seen.add(cand)
                    out.append({
                        "finding_type": "STALE_FILE_REF", "severity": "MEDIUM",
                        "agent": art["agent"], "path": art["path"], "line": idx, "checked_via": f"git_tree:{ref_used}",
                        "missing_target_basename": Path(cand).name,
                        "missing_target_fingerprint": sha256_text(cand)[:12],
                        "why_one_line": f"Repo rule references a path absent from {ref_used} Git tree.",
                    })
        if is_repo_file and repo_refs is not None:
            for m in BRANCH_REF_RE.finditer(line):
                br = next((g for g in m.groups() if g), "").strip()
                if br and br.lower() not in GENERIC_BRANCHES and not PLACEHOLDER_RE.search(br) and br not in repo_refs and f"br:{br}" not in seen:
                    seen.add(f"br:{br}")
                    out.append({
                        "finding_type": "STALE_BRANCH_REF", "severity": "MEDIUM",
                        "agent": art["agent"], "path": art["path"], "line": idx, "checked_via": "git_show_ref",
                        "missing_target_basename": br,
                        "missing_target_fingerprint": sha256_text(br)[:12],
                        "why_one_line": "Rule references a Git branch not found in local or origin refs.",
                    })
    return out


def audit_agent_environment(
    *,
    claude_dir: Path,
    codex_dir: Path,
    repos: list[dict[str, Any]],
    home_dir: Path | None = None,
    state_root: Path | None = None,
    save_proposals: bool = True,
    include_skill_inventory: bool = False,
    exclude_rules: set[str] | None = None,
    include_rules: set[str] | None = None,
    allow_unmarked_stub: bool = False,
) -> dict[str, Any]:
    eff_home = home_dir if home_dir is not None else Path.home()
    env = discover_agent_environment(claude_dir=claude_dir, codex_dir=codex_dir, repos=repos)
    artifacts, repo_records = env["artifacts"], env["repos"]
    repo_roots = [Path(rr["repo_root"]) for rr in repo_records]

    symlink_parity_ok_repos: list[str] = []
    for rr in repo_records:
        c_res = {a["resolved_path"] for a in artifacts if a["repo_root"] == rr["repo_root"] and a["agent"] == "claude" and a["kind"] == "instructions"}
        x_res = {a["resolved_path"] for a in artifacts if a["repo_root"] == rr["repo_root"] and a["agent"] == "codex" and a["kind"] == "instructions"}
        if c_res and x_res and (c_res & x_res):
            symlink_parity_ok_repos.append(rr["repo_id"])
    symlink_ok_set = set(symlink_parity_ok_repos)

    all_directives = [d for art in artifacts for d in _extract_directives(art)]
    contradictions: list[dict[str, Any]] = []
    seen_c: set[tuple[str, str, str]] = set()
    by_topic: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in all_directives:
        by_topic[d["topic"]].append(d)

    for topic, ds in sorted(by_topic.items()):
        reqs = [d for d in ds if d["polarity"] == "REQUIRE"]
        forbs = [d for d in ds if d["polarity"] == "FORBID"]
        for r0 in reqs:
            for f0 in forbs:
                if _same_conflict_scope(r0, f0):
                    sig = (topic, min(r0["path"], f0["path"]), max(r0["path"], f0["path"]))
                    if sig not in seen_c:
                        seen_c.add(sig)
                        contradictions.append({
                            "finding_type": "RULE_CONTRADICTION", "severity": "HIGH", "topic": topic,
                            "scope": "cross_agent" if r0["agent"] != f0["agent"] else f"intra_{r0['agent']}",
                            "primary_agent": r0["agent"], "primary_path": r0["path"], "primary_line": r0["line"],
                            "secondary_agent": f0["agent"], "secondary_path": f0["path"], "secondary_line": f0["line"],
                            "why_one_line": f"Conflicting directives on '{topic}' in the same scope cause rework.",
                        })

    for grp, topics in MUTUAL_EXCLUSION_GROUPS:
        active = [(t, [d for d in by_topic.get(t, []) if d["polarity"] == "REQUIRE"]) for t in topics if any(d["polarity"] == "REQUIRE" for d in by_topic.get(t, []))]
        for i in range(len(active)):
            for j in range(i + 1, len(active)):
                t1, ds1 = active[i]
                t2, ds2 = active[j]
                for d1 in ds1:
                    for d2 in ds2:
                        if _same_conflict_scope(d1, d2):
                            sig = (grp, min(d1["path"], d2["path"]), max(d1["path"], d2["path"]))
                            if sig not in seen_c:
                                seen_c.add(sig)
                                contradictions.append({
                                    "finding_type": "MUTUAL_EXCLUSION_CONFLICT", "severity": "HIGH", "topic": f"{t1}_vs_{t2}",
                                    "scope": "cross_agent" if d1["agent"] != d2["agent"] else f"intra_{d1['agent']}",
                                    "primary_agent": d1["agent"], "primary_path": d1["path"], "primary_line": d1["line"],
                                    "secondary_agent": d2["agent"], "secondary_path": d2["path"], "secondary_line": d2["line"],
                                    "why_one_line": f"Mutually exclusive tool choices ({t1} vs {t2}) conflict in the same scope.",
                                })

    all_blocks = [b for art in artifacts for b in _extract_blocks(art)]
    duplications: list[dict[str, Any]] = []
    seen_d: set[tuple[str, str, int]] = set()
    by_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for b in all_blocks:
        if not b["managed_parity"]:
            by_sha[b["norm_sha"]].append(b)
    for sha, blist in sorted(by_sha.items()):
        if len(blist) < 2:
            continue
        ordered = sorted(blist, key=lambda x: (0 if x["scope"] == "global" else 1, x["path"], x["start_line"]))
        canon = ordered[0]
        for dup in ordered[1:]:
            if dup["resolved_path"] == canon["resolved_path"]:
                continue
            pk = (canon["path"], dup["path"], dup["start_line"])
            if pk in seen_d:
                continue
            seen_d.add(pk)
            same_ag = canon["agent"] == dup["agent"]
            duplications.append({
                "finding_type": "INTRA_AGENT_DUPLICATION" if same_ag else "CROSS_AGENT_RAW_DUPLICATION",
                "severity": "MEDIUM" if same_ag else "LOW", "agent": dup["agent"], "block_fingerprint": sha,
                "canonical_path": canon["path"], "canonical_start_line": canon["start_line"],
                "duplicate_path": dup["path"], "duplicate_start_line": dup["start_line"], "duplicate_end_line": dup["end_line"],
                "wasted_tokens": dup["tokens"] if same_ag else 0,
                "why_one_line": "Duplicate block loaded multiple times inflates context tax." if same_ag else "Manual copy across Claude and Codex without symlink/parity marker risks drift.",
            })

    git_cache = {rr["repo_root"]: _repo_git_tree_and_refs(Path(rr["repo_root"]), rr["branch"]) for rr in repo_records}
    stale_refs: list[dict[str, Any]] = []
    bloat_findings: list[dict[str, Any]] = []
    for art in artifacts:
        if art["kind"] == "settings":
            c_s, s_s, b_s = _audit_settings(art, eff_home)
            contradictions.extend(c_s)
            stale_refs.extend(s_s)
            bloat_findings.extend(b_s)
        else:
            stale_refs.extend(_scan_stale_refs(art, eff_home, claude_dir, codex_dir, git_cache))

    always_on_tokens = {"claude": 0, "codex": 0}
    counted_res: dict[str, set[str]] = {"claude": set(), "codex": set()}
    oversized_always_on: list[dict[str, Any]] = []
    corpus = "\n".join(a["_text"].lower() for a in artifacts if a["kind"] in ("instructions", "rule", "settings"))
    for art in artifacts:
        if art["always_on"]:
            if art["resolved_path"] not in counted_res[art["agent"]]:
                counted_res[art["agent"]].add(art["resolved_path"])
                always_on_tokens[art["agent"]] += art["tokens"]
            if art["tokens"] > SINGLE_FILE_TOKEN_WARN:
                rec = {
                    "finding_type": "ALWAYS_ON_FILE_OVERSIZED", "severity": "HIGH" if art["tokens"] >= 10000 else "MEDIUM",
                    "agent": art["agent"], "scope": art["scope"], "path": art["path"],
                    "tokens": art["tokens"], "threshold_tokens": SINGLE_FILE_TOKEN_WARN,
                    "why_one_line": "Always-loaded rule file inflates every session; candidate for topic-routed context-pack.",
                }
                bloat_findings.append(rec)
                oversized_always_on.append(rec)
        elif include_skill_inventory and art["kind"] in ("skill", "command"):
            slug = _skill_slug(art)
            if slug and len(slug) >= 3 and slug not in corpus:
                bloat_findings.append({
                    "finding_type": "UNREFERENCED_SKILL_OR_COMMAND", "severity": "LOW", "agent": art["agent"],
                    "path": art["path"], "skill_slug": slug, "tokens": art["tokens"],
                    "why_one_line": "Skill/command has no static reference in instructions (opt-in inventory).",
                })

    for ag in ("claude", "codex"):
        if always_on_tokens[ag] > TOTAL_ALWAYS_ON_TOKEN_WARN:
            bloat_findings.append({
                "finding_type": "ALWAYS_ON_TOTAL_BLOAT", "severity": "HIGH", "agent": ag,
                "path": str(claude_dir if ag == "claude" else codex_dir), "tokens": always_on_tokens[ag],
                "threshold_tokens": TOTAL_ALWAYS_ON_TOKEN_WARN,
                "why_one_line": f"Total always-on context for {ag} exceeds {TOTAL_ALWAYS_ON_TOKEN_WARN} tokens per turn.",
            })

    parity_gaps: list[dict[str, Any]] = []
    for rr in repo_records:
        if rr["repo_id"] in symlink_ok_set:
            continue
        c_ins = [a for a in artifacts if a["repo_root"] == rr["repo_root"] and a["agent"] == "claude" and a["kind"] == "instructions"]
        x_ins = [a for a in artifacts if a["repo_root"] == rr["repo_root"] and a["agent"] == "codex" and a["kind"] == "instructions"]
        if c_ins and not x_ins:
            parity_gaps.append({
                "finding_type": "MISSING_AGENT_FILE_PARITY", "severity": "MEDIUM", "scope": "project",
                "advisory_only_product_repo": True, "repo_id": rr["repo_id"], "repo_root": rr["repo_root"],
                "present_agent": "claude", "present_path": c_ins[0]["path"], "missing_in_agent": "codex",
                "expected_path": str(Path(rr["repo_root"]) / "AGENTS.md"),
                "why_one_line": "Repo has CLAUDE.md without AGENTS.md (advisory only -- add symlink via PR).",
            })
        elif x_ins and not c_ins:
            parity_gaps.append({
                "finding_type": "MISSING_AGENT_FILE_PARITY", "severity": "MEDIUM", "scope": "project",
                "advisory_only_product_repo": True, "repo_id": rr["repo_id"], "repo_root": rr["repo_root"],
                "present_agent": "codex", "present_path": x_ins[0]["path"], "missing_in_agent": "claude",
                "expected_path": str(Path(rr["repo_root"]) / "CLAUDE.md"),
                "why_one_line": "Repo has AGENTS.md without CLAUDE.md (advisory only -- add symlink via PR).",
            })

    for sc_kind, rid, r_root in [("global", "", "")] + [("project", rr["repo_id"], rr["repo_root"]) for rr in repo_records]:
        if sc_kind == "project" and rid in symlink_ok_set:
            continue
        c_top = {d["topic"]: d for d in all_directives if d["agent"] == "claude" and d["scope"] == sc_kind and d["repo_id"] == rid}
        x_top = {d["topic"]: d for d in all_directives if d["agent"] == "codex" and d["scope"] == sc_kind and d["repo_id"] == rid}
        for t, d in sorted(c_top.items()):
            if t not in x_top:
                parity_gaps.append({
                    "finding_type": "RULE_MISSING_IN_CODEX", "severity": "MEDIUM", "scope": sc_kind,
                    "repo_id": rid, "repo_root": r_root, "topic": t, "polarity": d["polarity"],
                    "source_agent": "claude", "source_path": d["path"], "source_line": d["line"], "missing_in_agent": "codex",
                    "why_one_line": f"Rule topic '{t}' is enforced in Claude Code but missing in Codex.",
                })
        for t, d in sorted(x_top.items()):
            if t not in c_top:
                parity_gaps.append({
                    "finding_type": "RULE_MISSING_IN_CLAUDE", "severity": "MEDIUM", "scope": sc_kind,
                    "repo_id": rid, "repo_root": r_root, "topic": t, "polarity": d["polarity"],
                    "source_agent": "codex", "source_path": d["path"], "source_line": d["line"], "missing_in_agent": "claude",
                    "why_one_line": f"Rule topic '{t}' is enforced in Codex but missing in Claude Code.",
                })

    if include_skill_inventory:
        c_skills = {_skill_slug(a): a["path"] for a in artifacts if a["agent"] == "claude" and a["kind"] == "skill"}
        x_skills = {_skill_slug(a): a["path"] for a in artifacts if a["agent"] == "codex" and a["kind"] == "skill"}
        for slug, sp in sorted(c_skills.items()):
            if slug and slug not in x_skills:
                parity_gaps.append({"finding_type": "SKILL_PARITY_GAP", "severity": "LOW", "scope": "global", "skill_slug": slug, "source_agent": "claude", "source_path": sp, "missing_in_agent": "codex", "why_one_line": f"Skill '{slug}' exists only in Claude Code (opt-in inventory)."})
        for slug, sp in sorted(x_skills.items()):
            if slug and slug not in c_skills:
                parity_gaps.append({"finding_type": "SKILL_PARITY_GAP", "severity": "LOW", "scope": "global", "skill_slug": slug, "source_agent": "codex", "source_path": sp, "missing_in_agent": "claude", "why_one_line": f"Skill '{slug}' exists only in Codex (opt-in inventory)."})

    proposals, context_routing_plan = build_proposals(
        artifacts=artifacts, repo_roots=repo_roots, contradictions=contradictions,
        duplications=duplications, stale_refs=stale_refs, parity_gaps=parity_gaps,
        oversized_always_on=oversized_always_on, codex_dir=codex_dir, claude_dir=claude_dir,
        exclude_rules=exclude_rules, include_rules=include_rules, allow_unmarked_stub=allow_unmarked_stub,
    )
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    p_dir = stage_proposals(proposals, run_id, state_root=state_root) if save_proposals else ""

    return {
        "schema_version": "fractalops_agent_env_audit_v1.6.4",
        "version": VERSION,
        "offline_only": True,
        "privacy_guarantee": "PATHS_AND_FINDING_TYPES_ONLY_ZERO_RULE_CONTENT_EGRESS",
        "product_repos_mutated_by_proposals": False,
        "run_id": run_id,
        "proposals_dir": p_dir,
        "surfaces_scanned": {
            "claude_files": sum(1 for a in artifacts if a["agent"] == "claude"),
            "codex_files": sum(1 for a in artifacts if a["agent"] == "codex"),
            "claude_skills_count": sum(1 for a in artifacts if a["agent"] == "claude" and a["kind"] == "skill"),
            "codex_skills_count": sum(1 for a in artifacts if a["agent"] == "codex" and a["kind"] == "skill"),
            "repos_scanned": len(repo_records),
            "symlink_parity_ok_repos": symlink_parity_ok_repos,
            "claude_always_on_tokens": always_on_tokens["claude"],
            "codex_always_on_tokens": always_on_tokens["codex"],
        },
        "summary": {
            "contradictions": len(contradictions),
            "duplications": len(duplications),
            "stale_references": len(stale_refs),
            "context_bloat_and_unused": len(bloat_findings),
            "claude_codex_parity_gaps": len(parity_gaps),
            "symlink_parity_ok_repos": len(symlink_parity_ok_repos),
            "proposals_ready": len(proposals),
            "always_on_tokens_claude": always_on_tokens["claude"],
            "always_on_tokens_codex": always_on_tokens["codex"],
            "excluded_always_on_count": len(context_routing_plan["excluded_always_on_files"]),
            "estimated_tokens_savable_per_turn": context_routing_plan["estimated_total_tokens_saved_per_turn"],
            "context_routing_note": context_routing_plan.get("context_routing_note", ""),
        },
        "context_routing_plan": context_routing_plan,
        "contradictions": contradictions,
        "duplications": duplications,
        "stale_references": stale_refs,
        "context_bloat_and_unused": bloat_findings,
        "claude_codex_parity_gaps": parity_gaps,
        "proposals": [
            {
                "id": p["id"], "step_order": p.get("step_order", 0), "target_path": p["target_path"],
                "finding_type": p["finding_type"], "why_one_line": p["why_one_line"],
                "preserves_owner_rules": p["preserves_owner_rules"],
                "requires_owner_deletion_confirm": p["requires_owner_deletion_confirm"],
                "precondition_copy_path": p.get("precondition_copy_path", ""),
                "expected_impact": p["expected_impact"],
                "diff_file": str(Path(p_dir) / "diffs" / f"{p['id']}.patch") if p_dir else "",
            }
            for p in proposals
        ],
        "inventory_paths": [
            {"path": a["path"], "agent": a["agent"], "scope": a["scope"], "kind": a["kind"], "always_on": a["always_on"], "is_symlink": a["is_symlink"], "tokens": a["tokens"], "bytes": a["bytes"]}
            for a in artifacts
        ],
    }


def snapshot_before_after_metrics(
    *, repo_dir: Path, claude_dir: Path, codex_dir: Path, repos: list[dict[str, Any]],
    days: int = 14, include_home: bool = True, home_dir: Path | None = None, state_root: Path | None = None,
) -> dict[str, Any]:
    sc = build_scorecard(repo_dir, days=days, include_home=include_home)
    env = audit_agent_environment(claude_dir=claude_dir, codex_dir=codex_dir, repos=repos, home_dir=home_dir, state_root=state_root, save_proposals=False)
    sc["agent_env_summary"] = env["summary"]
    return sc


def compare_env_metrics(before_path: Path, after_path: Path) -> dict[str, Any]:
    delta = compare_snapshots(before_path, after_path)
    b_env = json.loads(before_path.read_text(encoding="utf-8")).get("agent_env_summary") or {}
    a_env = json.loads(after_path.read_text(encoding="utf-8")).get("agent_env_summary") or {}
    delta["agent_env_deltas"] = {
        "contradictions_delta": int(a_env.get("contradictions", 0)) - int(b_env.get("contradictions", 0)),
        "duplications_delta": int(a_env.get("duplications", 0)) - int(b_env.get("duplications", 0)),
        "stale_references_delta": int(a_env.get("stale_references", 0)) - int(b_env.get("stale_references", 0)),
        "claude_codex_parity_gaps_delta": int(a_env.get("claude_codex_parity_gaps", 0)) - int(b_env.get("claude_codex_parity_gaps", 0)),
        "always_on_tokens_claude_delta": int(a_env.get("always_on_tokens_claude", 0)) - int(b_env.get("always_on_tokens_claude", 0)),
        "always_on_tokens_codex_delta": int(a_env.get("always_on_tokens_codex", 0)) - int(b_env.get("always_on_tokens_codex", 0)),
    }
    return delta


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="fops_env_audit_v161_") as tmp:
        root = Path(tmp)
        fake_home = root / "home"
        c_dir, x_dir, s_root = fake_home / ".claude", fake_home / ".codex", fake_home / ".fractalops"
        repo_a, repo_b = root / "product-alpha", root / "product-beta"
        (c_dir / "rules").mkdir(parents=True)
        (c_dir / "skills" / "deploy-guard").mkdir(parents=True)
        (x_dir / "skills" / ".system" / "vendor-builtin").mkdir(parents=True)
        (repo_a / "scripts").mkdir(parents=True)
        (repo_b / "scripts").mkdir(parents=True)

        canary = "CANARY_SECRET_RULE_LINE_DO_NOT_LEAK_9911"
        (x_dir / "auth.json").write_text('{"token": "' + canary + '"}', encoding="utf-8")
        (x_dir / "skills" / ".system" / "vendor-builtin" / "SKILL.md").write_text("Run `./missing_vendor.py`.\n", encoding="utf-8")

        # Self-declared always-on core rules MUST be excluded unless overridden via --include-rules
        hard_rules_file = c_dir / "rules" / "00_hard_rules.md"
        hard_rules_file.write_text("# Core Rules (\u0434\u0435\u0439\u0441\u0442\u0432\u0443\u044e\u0442 \u0432\u0441\u0435\u0433\u0434\u0430 / Always-On)\n" + ("- Universal invariant for all sessions.\n" * 320), encoding="utf-8")

        # Heavy project rule whose heading says "hard rules" / mandatory rules (NOT always-on) MUST STILL BE ROUTED!
        # Also verify >20 owner triggers (27 items) AND pipe `|` inside a trigger are preserved cleanly without splitting Markdown cells.
        red_line_rule = "RED LINE: Never drop prod tables or deploy manually outside CI."
        owner_27_triggers = ", ".join([*(f"alpha-trig-{i:02d}" for i in range(1, 27)), "alpha-pipe|token"])
        heavy_body = (
            "# Product Alpha \u2014 \u0436\u0451\u0441\u0442\u043a\u0438\u0435 \u043f\u0440\u0430\u0432\u0438\u043b\u0430 (Hard Rules)\n"
            f"triggers: {owner_27_triggers}\n"
            f"<!-- fractalops:keep-in-stub:begin -->\n- {red_line_rule}\n<!-- fractalops:keep-in-stub:end -->\n"
            + ("- Architecture invariant for Product Alpha billing pipeline and worker queues.\n" * 220)
        )
        heavy_file = c_dir / "rules" / "product_alpha.md"
        heavy_file.write_text(heavy_body, encoding="utf-8")

        # Heavy project rule WITHOUT red-line markers -> Step 3 MUST stay gated (AWAITING_OWNER_RED_LINE_MARKERS)
        unmarked_file = c_dir / "rules" / "product_gamma.md"
        unmarked_file.write_text("# Product Gamma\n" + ("- Detailed gamma workflow reference note.\n" * 240), encoding="utf-8")

        # Codex config.toml referencing an existing hooks.json MUST NOT truncate to .js
        real_hooks = x_dir / "hooks.json"
        real_hooks.write_text("{}\n", encoding="utf-8")
        (x_dir / "config.toml").write_text(f'[hooks.state."{real_hooks}:pre"]\nenabled = true\n', encoding="utf-8")
        (c_dir / "CLAUDE.md").write_text(
            f"# Global Core\n- Never force push to main.\n- {canary} must not leak.\n- Relative `./unbound_example.py` stays quiet.\n",
            encoding="utf-8",
        )
        (c_dir / "skills" / "deploy-guard" / "SKILL.md").write_text("# Deploy Guard\nVerify.\n", encoding="utf-8")
        (c_dir / "settings.json").write_text(json.dumps({"permissions": {"allow": ["Bash(*)", "Bash(git status)"], "deny": ["Bash(git status)"]}}), encoding="utf-8")
        (x_dir / "AGENTS.md").write_text("# Global Codex\n- Keep diffs focused.\n", encoding="utf-8")

        git_env = {**os.environ, "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@local", "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@local"}
        subprocess.run(["git", "init", "-b", "main", str(repo_a)], check=True, capture_output=True, env=git_env)
        (repo_a / "AGENTS.md").write_text(
            "# Alpha\n- Deploy only via GitHub Actions; manual deploy is forbidden.\n"
            "- Active script: `./scripts/real_in_main.py`\n- Dead script: `./scripts/really_dead.py`\n",
            encoding="utf-8",
        )
        os.symlink("AGENTS.md", repo_a / "CLAUDE.md")
        subprocess.run(["git", "-C", str(repo_a), "add", "."], check=True, capture_output=True, env=git_env)
        subprocess.run(["git", "-C", str(repo_a), "commit", "-m", "feat: base"], check=True, capture_output=True, env=git_env)
        base_sha = subprocess.run(["git", "-C", str(repo_a), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        (repo_a / "scripts" / "real_in_main.py").write_text("print('ok')\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo_a), "add", "."], check=True, capture_output=True, env=git_env)
        subprocess.run(["git", "-C", str(repo_a), "commit", "-m", "feat: add real script"], check=True, capture_output=True, env=git_env)
        subprocess.run(["git", "-C", str(repo_a), "checkout", "--detach", base_sha], check=True, capture_output=True, env=git_env)
        assert not (repo_a / "scripts" / "real_in_main.py").exists()

        subprocess.run(["git", "init", "-b", "main", str(repo_b)], check=True, capture_output=True, env=git_env)
        (repo_b / "AGENTS.md").write_text("# Beta\n- Deploy only via GitHub Actions; manual deploy is forbidden.\n", encoding="utf-8")
        os.symlink("AGENTS.md", repo_b / "CLAUDE.md")
        subprocess.run(["git", "-C", str(repo_b), "add", "."], check=True, capture_output=True, env=git_env)
        subprocess.run(["git", "-C", str(repo_b), "commit", "-m", "feat: init beta"], check=True, capture_output=True, env=git_env)

        repos_spec = [{"id": "product-alpha", "repo_path": str(repo_a), "branch": "main"}, {"id": "product-beta", "repo_path": str(repo_b), "branch": "main"}]
        bf = root / "before.json"
        bf.write_text(json.dumps(snapshot_before_after_metrics(repo_dir=repo_a, claude_dir=c_dir, codex_dir=x_dir, repos=repos_spec, include_home=False, home_dir=fake_home, state_root=s_root)), encoding="utf-8")

        rep = audit_agent_environment(claude_dir=c_dir, codex_dir=x_dir, repos=repos_spec, home_dir=fake_home, state_root=s_root, save_proposals=True)
        assert canary not in json.dumps(rep)
        assert rep["summary"]["symlink_parity_ok_repos"] == 2
        assert not any(g["finding_type"] == "MISSING_AGENT_FILE_PARITY" for g in rep["claude_codex_parity_gaps"])
        assert all(not p["target_path"].startswith(str(repo_a)) and not p["target_path"].startswith(str(repo_b)) for p in rep["proposals"])
        stale_names = {s["missing_target_basename"] for s in rep["stale_references"]}
        assert "really_dead.py" in stale_names and "real_in_main.py" not in stale_names and "missing_vendor.py" not in stale_names and "unbound_example.py" not in stale_names
        assert [c["finding_type"] for c in rep["contradictions"]] == ["PERMISSION_ALLOW_DENY_CONFLICT"]
        assert not any(b["finding_type"] == "UNREFERENCED_SKILL_OR_COMMAND" for b in rep["context_bloat_and_unused"])
        assert not any(g["finding_type"] == "SKILL_PARITY_GAP" for g in rep["claude_codex_parity_gaps"])

        plan = rep["context_routing_plan"]
        assert plan["enabled"] and plan["heavy_files_count"] == 2
        assert any("00_hard_rules.md" in e["path"] for e in plan["excluded_always_on_files"])
        alpha_pack = next(p for p in plan["packs"] if p["topic_slug"] == "product_alpha")
        gamma_pack = next(p for p in plan["packs"] if p["topic_slug"] == "product_gamma")
        assert alpha_pack["triggers_source"] == "owner_triggers_line" and alpha_pack["red_line_blocks_preserved"] == 1
        assert gamma_pack["triggers_source"] == "missing_owner_triggers_please_fill" and gamma_pack["step3_status"] == "AWAITING_OWNER_RED_LINE_MARKERS" and gamma_pack["activate_stub_proposal_id"] == ""
        assert not any("hooks.js" in s.get("missing_target_basename", "") for s in rep["stale_references"])

        p_stage, p_router, p_codex_router, p_stub = (
            alpha_pack["stage_proposal_id"],
            plan["router_claude_proposal_id"],
            plan["router_codex_proposal_id"],
            alpha_pack["activate_stub_proposal_id"],
        )
        preview = show_local_proposal(p_stage, rep["run_id"], state_root=s_root)
        assert preview["truncated"] and "new_text" not in preview
        assert apply_single_proposal(p_stub, rep["run_id"], yes=True, confirm_owner_rule_change=True, state_root=s_root)["error"] == "PRECONDITION_VERBATIM_COPY_MISSING"
        assert apply_single_proposal(p_stage, rep["run_id"], yes=True, state_root=s_root)["ok"]
        assert (c_dir / "context-packs" / "product_alpha.md").read_text(encoding="utf-8") == heavy_body
        assert apply_single_proposal(p_router, rep["run_id"], yes=True, state_root=s_root)["ok"]
        assert apply_single_proposal(p_codex_router, rep["run_id"], yes=True, state_root=s_root)["ok"]
        router_txt = (c_dir / "rules" / "00_project_topic_router.md").read_text(encoding="utf-8")
        codex_router_txt = (x_dir / "AGENTS.md").read_text(encoding="utf-8")
        assert "alpha-trig-01" in router_txt and "alpha-trig-26" in router_txt and r"alpha-pipe\|token" in router_txt
        assert r"alpha-pipe\|token" in codex_router_txt
        alpha_row = next(ln for ln in router_txt.splitlines() if "product_alpha.md" in ln)
        assert len(re.split(r"(?<!\\)\|", alpha_row.strip()[1:-1])) == 4
        assert not apply_single_proposal(p_stub, rep["run_id"], yes=True, confirm_owner_rule_change=False, state_root=s_root)["ok"]
        r3 = apply_single_proposal(p_stub, rep["run_id"], yes=True, confirm_owner_rule_change=True, state_root=s_root)
        stub_written = heavy_file.read_text(encoding="utf-8")
        assert r3["ok"] and red_line_rule in stub_written and "alpha-pipe|token" in stub_written

        # v1.6.5 incremental multi-run regression test:
        # Run 2 runs AFTER product_alpha.md is already a small stub (so not in Run 2's oversized list).
        # Must preserve product_alpha's existing row (including custom owner edit, no double-escaping `\\|`),
        # pick up pre-existing disk context-packs/legacy_delta.md, AND append new product_beta_rules.md
        # cleanly in BOTH Claude and Codex routers with ZERO deletion of product_alpha!
        router_file_p = c_dir / "rules" / "00_project_topic_router.md"
        router_file_p.write_text(
            router_txt.replace("alpha-trig-01", "alpha-owner-edited-01"),
            encoding="utf-8",
        )
        (c_dir / "context-packs" / "legacy_delta.md").write_text(
            "# Legacy Delta\ntriggers: delta-sync, delta|legacy\n" + ("- Legacy context note.\n" * 60),
            encoding="utf-8",
        )
        (c_dir / "rules" / "product_beta_rules.md").write_text(
            "# Product Beta\ntriggers: beta|api, beta-worker\n" + ("- Detailed beta architecture workflow reference note.\n" * 240),
            encoding="utf-8",
        )
        rep2 = audit_agent_environment(claude_dir=c_dir, codex_dir=x_dir, repos=repos_spec, home_dir=fake_home, state_root=s_root, save_proposals=True)
        plan2 = rep2["context_routing_plan"]
        assert not any(p["topic_slug"] == "product_alpha" for p in plan2["packs"])
        assert plan2["preserved_existing_router_rows_count"] >= 2
        p_r2_claude = plan2["router_claude_proposal_id"]
        p_r2_codex = plan2["router_codex_proposal_id"]
        assert p_r2_claude and p_r2_codex
        diff_claude = show_local_proposal(p_r2_claude, rep2["run_id"], full_diff=True, state_root=s_root)["unified_diff"]
        assert "-| `product_alpha`" not in diff_claude
        assert apply_single_proposal(p_r2_claude, rep2["run_id"], yes=True, state_root=s_root)["ok"]
        assert apply_single_proposal(p_r2_codex, rep2["run_id"], yes=True, state_root=s_root)["ok"]
        r2_claude_txt = router_file_p.read_text(encoding="utf-8")
        r2_codex_txt = (x_dir / "AGENTS.md").read_text(encoding="utf-8")
        for combined in (r2_claude_txt, r2_codex_txt):
            assert "product_alpha.md" in combined and "alpha-owner-edited-01" in combined
            assert r"alpha-pipe\|token" in combined and r"alpha-pipe\\|token" not in combined
            assert "legacy_delta.md" in combined and r"delta\|legacy" in combined
            assert "product_beta_rules.md" in combined and r"beta\|api" in combined
            for row_ln in (ln for ln in combined.splitlines() if "context-packs/" in ln):
                assert len(re.split(r"(?<!\\)\|", row_ln.strip()[1:-1])) == 4
        # Clean temporary extra files before existing rollback & --include-rules assertions
        (c_dir / "rules" / "product_beta_rules.md").unlink()
        (c_dir / "context-packs" / "legacy_delta.md").unlink()

        af = root / "after.json"
        af.write_text(json.dumps(snapshot_before_after_metrics(repo_dir=repo_a, claude_dir=c_dir, codex_dir=x_dir, repos=repos_spec, include_home=False, home_dir=fake_home, state_root=s_root)), encoding="utf-8")
        delta = compare_env_metrics(bf, af)
        assert delta["agent_env_deltas"]["always_on_tokens_claude_delta"] < -3000
        assert rollback_backup(r3["backup_id"], yes=True, state_root=s_root)["ok"]
        assert heavy_file.read_text(encoding="utf-8") == heavy_body

        # Verify --include-rules overrides self-declared always-on exclusion cleanly
        rep_incl = audit_agent_environment(
            claude_dir=c_dir, codex_dir=x_dir, repos=repos_spec, home_dir=fake_home,
            state_root=s_root, save_proposals=False, include_rules={"00_hard_rules.md"},
        )
        assert rep_incl["context_routing_plan"]["heavy_files_count"] == 3
        assert not rep_incl["context_routing_plan"]["excluded_always_on_files"]

        print(json.dumps({
            "self_test": "PASS", "version": VERSION, "offline_only": True,
            "symlink_parity_ok_verified": True, "zero_product_repo_proposals": True,
            "git_object_stale_ref_verified": True, "vendor_system_skipped": True,
            "zero_false_contradiction": True, "zero_skill_noise_default": True,
            "context_pack_3step_precondition_and_rollback_verified": True,
            "incremental_router_merge_and_pipe_escape_verified": True,
            "always_on_tokens_saved_in_test": -delta["agent_env_deltas"]["always_on_tokens_claude_delta"],
        }))
    return 0


def _resolve_repos(products_file: str, repos_csv: str) -> list[dict[str, Any]]:
    repos: list[dict[str, Any]] = []
    seen: set[str] = set()
    if products_file and Path(products_file).expanduser().is_file():
        cfg = json.loads(Path(products_file).expanduser().read_text(encoding="utf-8"))
        for p in cfg.get("products") or []:
            rp = Path(str(p.get("repo_path") or "")).expanduser()
            if rp.is_dir() and str(rp.resolve()) not in seen:
                seen.add(str(rp.resolve()))
                repos.append({"id": str(p.get("id") or rp.resolve().name), "repo_path": str(rp.resolve()), "branch": str(p.get("branch") or "main")})
    if repos_csv:
        for item in repos_csv.split(","):
            rp = Path(item.strip()).expanduser()
            if rp.is_dir() and str(rp.resolve()) not in seen:
                seen.add(str(rp.resolve()))
                repos.append({"id": rp.resolve().name, "repo_path": str(rp.resolve()), "branch": "main"})
    if not repos and ((Path.cwd() / ".git").exists() or (Path.cwd() / "CLAUDE.md").is_file() or (Path.cwd() / "AGENTS.md").is_file()):
        repos.append({"id": Path.cwd().resolve().name, "repo_path": str(Path.cwd().resolve()), "branch": "main"})
    return repos


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Agent Environment Auditor & Topic-Routed Context Pack Planner (v{VERSION})")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--claude-dir", default="~/.claude")
    parser.add_argument("--codex-dir", default="~/.codex")
    parser.add_argument("--products-file", default="")
    parser.add_argument("--repos", default="")
    parser.add_argument("--include-skill-inventory", action="store_true")
    parser.add_argument("--exclude-rules", default="", help="Comma-separated rule filenames/slugs to keep always-on")
    parser.add_argument("--include-rules", default="", help="Comma-separated rule filenames/slugs to force-route into context-packs/ (overrides auto-exclusion)")
    parser.add_argument("--allow-unmarked-stub", action="store_true", help="Allow generating Step 3 stubs even without keep-in-stub red-line markers")
    parser.add_argument("--show-proposal", default="")
    parser.add_argument("--full-diff", action="store_true", help="Show full untruncated unified diff in --show-proposal")
    parser.add_argument("--apply", default="")
    parser.add_argument("--proposal-run", default="")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--confirm-owner-rule-change", action="store_true")
    parser.add_argument("--rollback", default="")
    parser.add_argument("--snapshot-metrics", default="")
    parser.add_argument("--compare-metrics", nargs=2, metavar=("BEFORE_JSON", "AFTER_JSON"))
    parser.add_argument("--days", type=int, default=14)
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.compare_metrics:
        print(json.dumps(compare_env_metrics(Path(args.compare_metrics[0]), Path(args.compare_metrics[1])), indent=2))
        return 0
    if args.show_proposal:
        print(json.dumps(show_local_proposal(args.show_proposal, args.proposal_run, full_diff=args.full_diff), indent=2))
        return 0
    if args.apply:
        res = apply_single_proposal(args.apply, args.proposal_run, yes=args.yes, confirm_owner_rule_change=args.confirm_owner_rule_change)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    if args.rollback:
        res = rollback_backup(args.rollback, yes=args.yes)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    c_dir, x_dir = Path(args.claude_dir).expanduser(), Path(args.codex_dir).expanduser()
    pf = args.products_file or (str(Path.home() / "FractalOps" / "products.json") if (Path.home() / "FractalOps" / "products.json").is_file() else "")
    repos = _resolve_repos(pf, args.repos)
    if args.snapshot_metrics:
        r0 = Path(repos[0]["repo_path"]) if repos else Path.cwd()
        snap = snapshot_before_after_metrics(repo_dir=r0, claude_dir=c_dir, codex_dir=x_dir, repos=repos, days=args.days)
        out = Path(args.snapshot_metrics).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(snap, indent=2))
        return 0
    excl = {x.strip() for x in args.exclude_rules.split(",") if x.strip()}
    incl = {x.strip() for x in args.include_rules.split(",") if x.strip()}
    if pf and Path(pf).expanduser().is_file():
        try:
            pf_cfg = json.loads(Path(pf).expanduser().read_text(encoding="utf-8"))
            excl.update(str(x).strip() for x in (pf_cfg.get("exclude_rules") or []) if str(x).strip())
            incl.update(str(x).strip() for x in (pf_cfg.get("include_rules") or []) if str(x).strip())
        except Exception:
            pass
    print(json.dumps(audit_agent_environment(claude_dir=c_dir, codex_dir=x_dir, repos=repos, include_skill_inventory=args.include_skill_inventory, exclude_rules=excl, include_rules=incl, allow_unmarked_stub=args.allow_unmarked_stub), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
