#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Evolution v1.6.1 — Safe One-by-One Diff Proposal Engine, Topic-Routed Context Packs,
Precondition-Verified Shrink Guard, Immutable Backup & Rollback (`fops_env_proposals.py`).

Safety invariants:
1. NEVER generates file-edit proposals inside product repositories (PR-managed / shared by agents).
   All file proposals target ONLY agent environment configs (`~/.claude/`, `~/.codex/`).
2. Proposals staged privately in `~/.fractalops/proposals/<run_id>/` (0o700/0o600).
3. Strictly ONE proposal applied per `--apply PROP-XXX --proposal-run <run_id> --yes` call.
4. Hard Owner-Rule Protection:
   - Never deletes or shortens owner text unless `--confirm-owner-rule-change` is passed.
   - For oversized rule -> on-demand context-pack stubs (`ACTIVATE_ON_DEMAND_STUB`), enforces a
     fail-closed SHA-256 precondition confirming the byte-for-byte verbatim copy ALREADY exists
     in `~/.claude/context-packs/` before shrinking the always-on file!
5. Immutable byte-for-byte backup + 1-command `--rollback <backup_id> --yes`.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import math
import os
import re
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "1.6.6"
PARITY_MARKER_BEGIN = "<!-- fractalops:parity-sync:begin -->"
PARITY_MARKER_END = "<!-- fractalops:parity-sync:end -->"
ROUTER_MARKER_BEGIN = "<!-- fractalops:topic-router:begin -->"
ROUTER_MARKER_END = "<!-- fractalops:topic-router:end -->"
# Match ONLY explicit always-load declarations (NEVER broad phrases like "hard rules" / mandatory rules)
ALWAYS_ON_DECLARATION_RE = re.compile(
    r"fractalops:always-on|always[- ]on|always\s+load|load\s+always|"
    r"\u0434\u0435\u0439\u0441\u0442\u0432\u0443\u044e\u0442\s+\u0432\u0441\u0435\u0433\u0434\u0430|"
    r"\u0433\u0440\u0443\u0437\u0438\u0442\u044c\s+\u0432\u0441\u0435\u0433\u0434\u0430|"
    r"\u0433\u0440\u0443\u0437\u0438\u0442\u0441\u044f\s+\u0432\u0441\u0435\u0433\u0434\u0430",
    re.IGNORECASE,
)
TRIGGERS_LINE_RE = re.compile(r"^\s*(?:[-*]\s*)?triggers?\s*:\s*(.+)$", re.IGNORECASE)
RED_LINE_BLOCK_RE = re.compile(
    r"<!--\s*(?:fractalops:keep-in-stub|keep-in-stub|keep-always|red-line):begin\s*-->(.*?)<!--\s*(?:fractalops:keep-in-stub|keep-in-stub|keep-always|red-line):end\s*-->",
    re.DOTALL | re.IGNORECASE,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def est_tokens(text: str) -> int:
    return int(math.ceil(len(text.encode("utf-8", errors="replace")) / 4.0)) if text else 0


def default_state_root(state_root: Path | None = None) -> Path:
    root = state_root if state_root is not None else (Path.home() / ".fractalops")
    root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root


def write_private_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd, tmp_name = tempfile.mkstemp(prefix=".fops_tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def atomic_write_target(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".fops_apply_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
        if path.exists():
            try:
                os.chmod(tmp_name, path.stat().st_mode & 0o777)
            except OSError:
                pass
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _read_text_plain(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    except OSError:
        return ""


def _is_inside_any(target: Path, roots: list[Path]) -> bool:
    t_res = str(target.resolve()) if target.exists() else str(target.absolute())
    for r in roots:
        r_str = str(r.resolve()).rstrip("/") + "/"
        if t_res == r_str[:-1] or t_res.startswith(r_str):
            return True
    return False


def _extract_topic_slug(path: Path) -> str:
    stem = re.sub(r"^[0-9]+[_-]+", "", path.stem).strip()
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", stem).strip("-").lower()
    return slug or path.stem.lower()


def _is_declared_always_on(text: str) -> bool:
    head = "\n".join(text.splitlines()[:8])
    return bool(ALWAYS_ON_DECLARATION_RE.search(head))


def _extract_owner_triggers(text: str) -> tuple[list[str], bool]:
    """Read owner's explicit `triggers:` line verbatim from the first 12 lines (ZERO truncation, preserves `|` inside tokens, NEVER auto-generates noisy keywords)."""
    for ln in text.splitlines()[:12]:
        m = TRIGGERS_LINE_RE.match(ln.strip())
        if m:
            raw = m.group(1).strip().strip("[]").strip()
            parts = [p.strip().strip('"\'`') for p in re.split(r"[,;]+", raw) if p.strip().strip('"\'`')]
            if parts:
                return parts, True
    return [], False


def _escape_md_table_cell(text: str) -> str:
    """Escape unescaped `|` characters and collapse newlines so a Markdown table cell never splits into extra columns."""
    clean = re.sub(r"[\r\n]+", " ", str(text or "")).strip()
    return re.sub(r"(?<!\\)\|", lambda _m: r"\|", clean)


def _split_md_table_row(line: str) -> list[str]:
    """Split a Markdown table row strictly on unescaped `|` characters (preserving `\\|` inside cells)."""
    s = line.strip()
    if not (s.startswith("|") and s.endswith("|")):
        return []
    return [c.strip() for c in re.split(r"(?<!\\)\|", s[1:-1])]


def _router_row_key(pack_col: str, topic_col: str) -> str:
    """Canonical merge key for a topic-router row (prefers context-packs filename, falls back to topic slug)."""
    m = re.search(r"context-packs/([^`/\s|]+)", pack_col)
    if m:
        return m.group(1).strip().lower()
    return topic_col.strip().strip("`").strip().lower()


def _parse_existing_router_rows(text: str) -> list[tuple[str, str]]:
    """Extract existing `(merge_key, row_line)` pairs from an existing router file/block in original order."""
    if not text:
        return []
    scope = text
    if ROUTER_MARKER_BEGIN in text and ROUTER_MARKER_END in text:
        m = re.search(re.escape(ROUTER_MARKER_BEGIN) + r"(.*?)" + re.escape(ROUTER_MARKER_END), text, flags=re.DOTALL)
        if m:
            scope = m.group(1)
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw_ln in scope.splitlines():
        ln = raw_ln.strip()
        if not (ln.startswith("|") and ln.endswith("|")):
            continue
        cells = _split_md_table_row(ln)
        if len(cells) < 3:
            continue
        if cells[0].lower() == "topic" or all(set(c.replace(":", "").replace("-", "").strip()) == set() for c in cells):
            continue
        key = _router_row_key(cells[2], cells[0])
        if not key or key in seen:
            continue
        seen.add(key)
        if len(cells) == 4:
            norm = f"| {cells[0]} | {_escape_md_table_cell(cells[1])} | {cells[2]} | {cells[3]} |"
        else:
            norm = ln
        rows.append((key, norm))
    return rows


def _discover_disk_context_pack_rows(packs_dir: Path) -> list[tuple[str, str]]:
    """Reconstruct canonical router rows for previously migrated verbatim packs already on disk in context-packs/."""
    if not packs_dir.is_dir():
        return []
    out: list[tuple[str, str]] = []
    for p in sorted(packs_dir.glob("*.md")):
        if p.is_symlink() or not p.is_file():
            continue
        txt = _read_text_plain(p)
        if not txt.strip():
            continue
        slug = _extract_topic_slug(p)
        owner_trigs, has_trigs = _extract_owner_triggers(txt)
        trigs_table = _escape_md_table_cell(", ".join(owner_trigs)) if has_trigs else "<!-- OWNER_TODO: fill triggers -->"
        tok = est_tokens(txt)
        row = f"| `{_escape_md_table_cell(slug)}` | {trigs_table} | `~/.claude/context-packs/{p.name}` | ~{tok:,} tok |"
        out.append((p.name.lower(), row))
    return out


def _extract_red_line_blocks(text: str) -> list[str]:
    return [m.group(1).strip() for m in RED_LINE_BLOCK_RE.finditer(text) if m.group(1).strip()]


def build_proposals(
    *,
    artifacts: list[dict[str, Any]],
    repo_roots: list[Path],
    contradictions: list[dict[str, Any]],
    duplications: list[dict[str, Any]],
    stale_refs: list[dict[str, Any]],
    parity_gaps: list[dict[str, Any]],
    oversized_always_on: list[dict[str, Any]],
    codex_dir: Path,
    claude_dir: Path,
    exclude_rules: set[str] | None = None,
    include_rules: set[str] | None = None,
    allow_unmarked_stub: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Generate per-file unified diff proposals strictly inside agent env dirs (`~/.claude/`, `~/.codex/`).
    NEVER proposes direct writes inside product repositories.
    """
    by_path = {a["path"]: a for a in artifacts}
    proposals: list[dict[str, Any]] = []
    seq = 0

    def _add(
        target: Path,
        finding_type: str,
        why_one_line: str,
        new_text: str,
        *,
        preserves_owner_rules: bool = True,
        requires_owner_deletion_confirm: bool = False,
        context_tokens_delta: int = 0,
        parity_delta: int = 0,
        precondition_copy_path: str = "",
        precondition_copy_sha256: str = "",
        step_order: int = 0,
    ) -> str:
        nonlocal seq
        # HARD INVARIANT: Never propose local edits inside product repos (PR-managed)
        if _is_inside_any(target, repo_roots):
            return ""
        old_text = _read_text_plain(target)
        if old_text == new_text:
            return ""
        seq += 1
        pid = f"PROP-{seq:03d}"
        diff_lines = list(difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{target.name}",
            tofile=f"b/{target.name}",
        ))
        proposals.append({
            "id": pid,
            "target_path": str(target),
            "finding_type": finding_type,
            "why_one_line": why_one_line,
            "preserves_owner_rules": preserves_owner_rules,
            "requires_owner_deletion_confirm": requires_owner_deletion_confirm,
            "step_order": step_order,
            "precondition_copy_path": precondition_copy_path,
            "precondition_copy_sha256": precondition_copy_sha256,
            "base_exists": target.is_file(),
            "base_sha256": sha256_text(old_text) if target.is_file() else "",
            "expected_impact": {"context_tokens_delta": context_tokens_delta, "parity_delta": parity_delta},
            "_unified_diff": "".join(diff_lines),
            "_new_text": new_text,
        })
        return pid

    # 1. PRIORITY #1: Topic-Based On-Demand Context Pack Routing for Oversized Always-On Rules
    # Works from shared parent workspace folders (matches topic keywords, NOT just cwd path!)
    # AND keeps 100% of owner rule bytes verbatim in `~/.claude/context-packs/`.
    packs_dir = claude_dir / "context-packs"
    routed_items: list[dict[str, Any]] = []
    excluded_always_on_files: list[dict[str, Any]] = []
    current_router_rows: list[tuple[str, str]] = []
    total_savable = 0
    excl_set = {x.strip().lower() for x in (exclude_rules or set()) if x.strip()}
    incl_set = {x.strip().lower() for x in (include_rules or set()) if x.strip()}

    for item in oversized_always_on:
        src_path = Path(item["path"])
        if src_path.is_symlink() or _is_inside_any(src_path, repo_roots):
            continue
        in_rules_dir = ("/rules/" in src_path.as_posix())
        if not in_rules_dir or item["path"] not in by_path:
            continue
        src_art = by_path[item["path"]]
        src_text = src_art["_text"]
        src_tokens = int(src_art["tokens"])
        src_sha = src_art["sha256"]
        slug = _extract_topic_slug(src_path)

        # SAFETY GUARD #1: Explicit --exclude-rules always wins; --include-rules overrides auto-detected header
        in_excl = (src_path.name.lower() in excl_set or slug in excl_set)
        in_incl = (src_path.name.lower() in incl_set or slug in incl_set)
        if in_excl or (not in_incl and _is_declared_always_on(src_text)):
            excluded_always_on_files.append({
                "path": str(src_path),
                "tokens": src_tokens,
                "reason": "owner_excluded_list" if in_excl else "self_declared_always_on_header",
            })
            continue

        # SAFETY GUARD #2: Use owner's explicit `triggers:` line ONLY (never hallucinate noisy keywords!)
        owner_triggers, has_owner_triggers = _extract_owner_triggers(src_text)
        triggers_cell = ", ".join(owner_triggers) if has_owner_triggers else "<!-- OWNER_TODO: fill triggers -->"
        red_lines = _extract_red_line_blocks(src_text)
        pack_path = packs_dir / src_path.name

        # Step 1 (SAFE ADDITIVE): Copy full file byte-for-byte verbatim into ~/.claude/context-packs/
        p_stage = _add(
            pack_path,
            "CONTEXT_PACK_STAGE_VERBATIM",
            f"Step 1/3: Copy {src_path.name} ({src_tokens:,} tokens) verbatim into on-demand context-packs/ (0 bytes lost).",
            src_text,
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
            context_tokens_delta=0,
            step_order=1,
        )

        # SAFETY GUARD #3: Preserve owner red-line blocks verbatim inside Step 3 stub;
        # do NOT emit Step 3 stub until owner has placed red-line markers (unless --allow-unmarked-stub)
        red_line_section = ""
        if red_lines:
            red_line_section = (
                "\n## Red Lines (Always-On Verbatim Invariants)\n\n"
                + "\n\n".join(f"<!-- fractalops:keep-in-stub:begin -->\n{blk}\n<!-- fractalops:keep-in-stub:end -->" for blk in red_lines)
                + "\n"
            )
        stub_text = (
            f"# {slug} (On-Demand Context Pack Pointer)\n\n"
            f"Full project rules ({src_tokens:,} tokens, 100% preserved verbatim) are stored off the always-on hot path at:\n"
            f"`~/.claude/context-packs/{src_path.name}`\n\n"
            f"- **Triggers:** {triggers_cell}\n"
            f"- **When to load:** ONLY when the user task or target repo matches the triggers above.\n"
            f"{red_line_section}"
        )
        stub_tokens = est_tokens(stub_text)
        saved_tokens = max(0, src_tokens - stub_tokens)

        p_stub = ""
        step3_status = "READY_WITH_RED_LINES" if red_lines else ("READY_UNMARKED_OVERRIDE" if allow_unmarked_stub else "AWAITING_OWNER_RED_LINE_MARKERS")
        if red_lines or allow_unmarked_stub:
            p_stub = _add(
                src_path,
                "ACTIVATE_ON_DEMAND_STUB",
                f"Step 3/3: Replace always-on {src_path.name} with {stub_tokens}-token stub keeping {len(red_lines)} red-line block(s) verbatim (-{saved_tokens:,} tokens/turn).",
                stub_text,
                preserves_owner_rules=False,
                requires_owner_deletion_confirm=True,
                context_tokens_delta=-saved_tokens,
                precondition_copy_path=str(pack_path),
                precondition_copy_sha256=src_sha,
                step_order=3,
            )

        total_savable += saved_tokens
        triggers_table_cell = _escape_md_table_cell(triggers_cell) if has_owner_triggers else triggers_cell
        row_line = f"| `{_escape_md_table_cell(slug)}` | {triggers_table_cell} | `~/.claude/context-packs/{src_path.name}` | ~{src_tokens:,} tok |"
        current_router_rows.append((src_path.name.lower(), row_line))
        routed_items.append({
            "source_path": str(src_path),
            "pack_path": str(pack_path),
            "topic_slug": slug,
            "triggers_source": "owner_triggers_line" if has_owner_triggers else "missing_owner_triggers_please_fill",
            "red_line_blocks_preserved": len(red_lines),
            "step3_status": step3_status,
            "current_always_on_tokens": src_tokens,
            "stub_tokens": stub_tokens,
            "estimated_tokens_saved_per_turn": saved_tokens,
            "stage_proposal_id": p_stage,
            "activate_stub_proposal_id": p_stub,
        })

    # Additive union merge across: (1) existing Claude router rows, (2) existing Codex router rows,
    # (3) existing verbatim ~/.claude/context-packs/*.md files on disk, and (4) newly staged packs.
    # Guarantees incremental multi-run migrations NEVER drop previously migrated rows from either agent.
    router_file = claude_dir / "rules" / "00_project_topic_router.md"
    existing_claude_router = _read_text_plain(router_file)
    codex_agents = codex_dir / "AGENTS.md"
    existing_codex = _read_text_plain(codex_agents)

    existing_claude_rows = _parse_existing_router_rows(existing_claude_router)
    existing_codex_rows = _parse_existing_router_rows(existing_codex)
    disk_pack_rows = _discover_disk_context_pack_rows(packs_dir)

    merged_rows_by_key: dict[str, str] = {}
    for k, row in existing_claude_rows:
        merged_rows_by_key[k] = row
    for k, row in existing_codex_rows:
        merged_rows_by_key.setdefault(k, row)
    for k, row in disk_pack_rows:
        merged_rows_by_key.setdefault(k, row)
    current_keys = {k for k, _ in current_router_rows}
    preserved_existing_count = sum(1 for k in merged_rows_by_key if k not in current_keys)
    for k, row in current_router_rows:
        merged_rows_by_key[k] = row
    merged_router_rows = list(merged_rows_by_key.values())

    router_claude_pid = ""
    router_codex_pid = ""
    if merged_router_rows:
        router_block = (
            f"{ROUTER_MARKER_BEGIN}\n"
            "# Project Topic Router (Always-On Core -> On-Demand Context Packs)\n\n"
            "Many sessions launch from a shared workspace folder rather than inside a single repo. "
            "Keep this short core always loaded and load a heavy project pack ONLY when the user prompt, "
            "mentioned product, or active files match its topic row:\n\n"
            "| Topic | Trigger Keywords (editable by owner) | On-Demand Pack Path | Full Size |\n"
            "|---|---|---|---|\n"
            + "\n".join(merged_router_rows)
            + "\n\n"
            "Rule: Before editing code or answering architecture questions for a listed topic, read its On-Demand Pack Path "
            "(or grep relevant sections). Skip packs for unrelated projects to keep prompt cache warm and context tax low.\n"
            f"{ROUTER_MARKER_END}\n"
        )
        if ROUTER_MARKER_BEGIN in existing_claude_router and ROUTER_MARKER_END in existing_claude_router:
            new_claude_router = re.sub(
                re.escape(ROUTER_MARKER_BEGIN) + r".*?" + re.escape(ROUTER_MARKER_END),
                lambda _m: router_block.strip(),
                existing_claude_router,
                flags=re.DOTALL,
            )
            if not new_claude_router.endswith("\n"):
                new_claude_router += "\n"
        elif existing_claude_router.strip():
            new_claude_router = existing_claude_router.rstrip() + "\n\n" + router_block
        else:
            new_claude_router = router_block
        router_claude_pid = _add(
            router_file,
            "TOPIC_ROUTER_INDEX",
            f"Step 2/3: Update lightweight {est_tokens(router_block)}-token topic router in ~/.claude/rules/ (additive merge preserving {preserved_existing_count} existing pack row(s)).",
            new_claude_router,
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
            context_tokens_delta=est_tokens(new_claude_router) - est_tokens(existing_claude_router),
            parity_delta=1,
            step_order=2,
        )

        # Mirror the exact same merged router rows into Codex global AGENTS.md (zero duplication, zero dropped rows!)
        codex_router_block = (
            f"\n{ROUTER_MARKER_BEGIN}\n"
            "## Shared On-Demand Project Context Packs (Claude <-> Codex Parity)\n"
            "Load the matching pack ONLY when the task topic matches (same verbatim packs used by Claude Code):\n\n"
            "| Topic | Trigger Keywords | On-Demand Pack Path | Full Size |\n"
            "|---|---|---|---|\n"
            + "\n".join(merged_router_rows)
            + f"\n{ROUTER_MARKER_END}\n"
        )
        if ROUTER_MARKER_BEGIN in existing_codex and ROUTER_MARKER_END in existing_codex:
            new_codex = re.sub(
                re.escape(ROUTER_MARKER_BEGIN) + r".*?" + re.escape(ROUTER_MARKER_END),
                lambda _m: codex_router_block.strip(),
                existing_codex,
                flags=re.DOTALL,
            )
        else:
            new_codex = existing_codex.rstrip() + ("\n" if existing_codex.strip() else "") + codex_router_block
        router_codex_pid = _add(
            codex_agents,
            "TOPIC_ROUTER_CODEX_PARITY",
            f"Step 2b/3: Update ~/.codex/AGENTS.md on-demand pack table (additive merge preserving {preserved_existing_count} existing pack row(s)).",
            new_codex,
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
            context_tokens_delta=est_tokens(new_codex) - est_tokens(existing_codex),
            parity_delta=1,
            step_order=2,
        )

    routing_note = ""
    if excluded_always_on_files and not routed_items:
        routing_note = (
            f"All {len(excluded_always_on_files)} oversized rule file(s) stayed always-on "
            "(explicit always-on declaration or --exclude-rules). Pass --include-rules <file.md> to route any of them."
        )
    elif excluded_always_on_files:
        routing_note = (
            f"Kept {len(excluded_always_on_files)} file(s) always-on; routed {len(routed_items)} heavy project rule file(s). "
            "Override via --include-rules / --exclude-rules."
        )

    context_routing_plan = {
        "enabled": bool(routed_items),
        "architecture": "3-Layer Topic-Routed On-Demand Context Packs (works from shared workspace folders, 0 hooks required, 100% owner rule bytes preserved verbatim)",
        "steps": [
            "Step 1 (Safe Additive): Copy each heavy rule file byte-for-byte into ~/.claude/context-packs/ (0 bytes deleted).",
            "Step 2 (Safe Additive): Add ~150-token 00_project_topic_router.md (+ optional Codex AGENTS.md pointer) mapping topic keywords -> pack paths.",
            "Step 3 (Owner-Confirmed + SHA-256 Precondition): Replace always-on ~/.claude/rules/<heavy>.md with a 6-line pointer stub (refuses unless Step 1 verbatim copy matches SHA-256; instant 1-command rollback).",
        ],
        "router_claude_proposal_id": router_claude_pid,
        "router_codex_proposal_id": router_codex_pid,
        "excluded_always_on_files": excluded_always_on_files,
        "context_routing_note": routing_note,
        "red_line_marker_syntax": "Wrap critical invariants in <!-- fractalops:keep-in-stub:begin --> ... <!-- fractalops:keep-in-stub:end --> before Step 3.",
        "heavy_files_count": len(routed_items),
        "total_router_rows_count": len(merged_router_rows),
        "preserved_existing_router_rows_count": preserved_existing_count,
        "estimated_total_tokens_saved_per_turn": total_savable,
        "packs": routed_items,
    }

    # 2. Global Claude <-> Codex canonical rule parity (strictly inside ~/.claude/ or ~/.codex/, NEVER product repos)
    by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for gap in parity_gaps:
        if gap["finding_type"] not in ("RULE_MISSING_IN_CODEX", "RULE_MISSING_IN_CLAUDE"):
            continue
        if gap.get("scope") != "global":
            continue
        t_agent = "codex" if gap["finding_type"] == "RULE_MISSING_IN_CODEX" else "claude"
        t_path = (codex_dir / "AGENTS.md") if t_agent == "codex" else (claude_dir / "CLAUDE.md")
        by_target[str(t_path)].append(gap)

    for t_str, gaps in sorted(by_target.items()):
        t_path = Path(t_str)
        existing = _read_text_plain(t_path)
        bullets: list[str] = []
        seen_keys: set[str] = set()
        for g in gaps:
            k = f"{g['topic']}:{g['polarity']}"
            if k in seen_keys:
                continue
            seen_keys.add(k)
            verb = "Forbid" if g["polarity"] == "FORBID" else "Require"
            bullets.append(f"- [{g['topic']}] {verb} -- keep aligned with `{Path(g['source_path']).name}`.")
        if not bullets:
            continue
        block = (
            f"\n{PARITY_MARKER_BEGIN}\n"
            "## Parity Alignment (Claude Code <-> Codex)\n"
            + "\n".join(bullets)
            + f"\n{PARITY_MARKER_END}\n"
        )
        if PARITY_MARKER_BEGIN in existing and PARITY_MARKER_END in existing:
            new_text = re.sub(
                re.escape(PARITY_MARKER_BEGIN) + r".*?" + re.escape(PARITY_MARKER_END),
                block.strip(),
                existing,
                flags=re.DOTALL,
            )
        else:
            new_text = existing.rstrip() + ("\n" if existing.strip() else "") + block
        _add(
            t_path,
            gaps[0]["finding_type"],
            f"Align {len(bullets)} global rule topic(s) into {t_path.name} without altering existing owner rules.",
            new_text,
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
            context_tokens_delta=est_tokens(block),
            parity_delta=len(bullets),
        )

    # 3. Verified stale refs inside global ~/.claude/ or ~/.codex/ ONLY (never product repos)
    stale_by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for sf in stale_refs:
        if sf["finding_type"] == "STALE_FILE_REF" and sf["path"] in by_path and not _is_inside_any(Path(sf["path"]), repo_roots):
            stale_by_file[sf["path"]].append(sf)

    for f_path, items in sorted(stale_by_file.items()):
        old_text = by_path[f_path]["_text"]
        lines = old_text.splitlines()
        lmap: dict[int, list[str]] = defaultdict(list)
        for it in items:
            lmap[int(it["line"])].append(f"{it['finding_type']}:{it['missing_target_basename']}")
        new_lines = [
            f"{ln} <!-- fractalops:stale-review ({', '.join(sorted(set(lmap[i])))}) -->"
            if (i in lmap and "fractalops:stale-review" not in ln)
            else ln
            for i, ln in enumerate(lines, start=1)
        ]
        new_text = "\n".join(new_lines) + ("\n" if old_text.endswith("\n") else "")
        _add(
            Path(f_path),
            "STALE_FILE_REF",
            f"Flag {len(items)} verified dead home-env reference(s) in {Path(f_path).name} for owner review.",
            new_text,
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
        )

    # 4. Intra-agent duplication cleanup inside ~/.claude/ or ~/.codex/ ONLY (gated by --confirm-owner-rule-change)
    seen_dup: set[str] = set()
    for df in duplications:
        if df["finding_type"] != "INTRA_AGENT_DUPLICATION":
            continue
        sec_path = df["duplicate_path"]
        if sec_path in seen_dup or sec_path not in by_path or _is_inside_any(Path(sec_path), repo_roots):
            continue
        seen_dup.add(sec_path)
        old_text = by_path[sec_path]["_text"]
        lines = old_text.splitlines()
        s_ln = max(1, int(df["duplicate_start_line"]))
        e_ln = min(len(lines), int(df["duplicate_end_line"]))
        ref_name = Path(df["canonical_path"]).name
        rep_line = f"<!-- Deduplicated: canonical rule kept in {ref_name}:{df['canonical_start_line']} -->"
        new_lines = lines[: s_ln - 1] + [rep_line] + lines[e_ln:]
        new_text = "\n".join(new_lines) + ("\n" if old_text.endswith("\n") else "")
        _add(
            Path(sec_path),
            "INTRA_AGENT_DUPLICATION",
            f"Replace duplicate block in {Path(sec_path).name} with pointer to {ref_name} (-{df['wasted_tokens']} tokens/turn).",
            new_text,
            preserves_owner_rules=False,
            requires_owner_deletion_confirm=True,
            context_tokens_delta=-int(df["wasted_tokens"]),
        )

    return proposals, context_routing_plan


def stage_proposals(proposals: list[dict[str, Any]], run_id: str, state_root: Path | None = None) -> str:
    if not proposals:
        return ""
    s_root = default_state_root(state_root)
    p_dir = s_root / "proposals" / run_id
    d_dir = p_dir / "diffs"
    d_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p_dir, 0o700)
        os.chmod(d_dir, 0o700)
    except OSError:
        pass
    staged = []
    for prop in proposals:
        patch_file = d_dir / f"{prop['id']}.patch"
        write_private_file(patch_file, prop["_unified_diff"])
        rec = {k: v for k, v in prop.items() if not k.startswith("_")}
        rec["diff_file"] = str(patch_file)
        rec["new_text"] = prop["_new_text"]
        staged.append(rec)
    write_private_file(p_dir / "proposals.json", json.dumps({"run_id": run_id, "version": VERSION, "proposals": staged}, indent=2) + "\n")
    return str(p_dir)


def _load_staged(proposal_id: str, run_id: str, state_root: Path | None = None) -> dict[str, Any]:
    p_file = default_state_root(state_root) / "proposals" / run_id / "proposals.json"
    if not p_file.is_file():
        raise FileNotFoundError(f"Proposal run not found: {p_file}")
    data = json.loads(p_file.read_text(encoding="utf-8"))
    for prop in data.get("proposals") or []:
        if prop.get("id") == proposal_id:
            return prop
    raise KeyError(f"Proposal ID not found in run {run_id}: {proposal_id}")


def show_local_proposal(proposal_id: str, run_id: str, state_root: Path | None = None, *, full_diff: bool = False, max_lines: int = 120) -> dict[str, Any]:
    prop = _load_staged(proposal_id, run_id, state_root)
    diff_path = Path(prop["diff_file"])
    raw_diff = diff_path.read_text(encoding="utf-8") if diff_path.is_file() else ""
    lines = raw_diff.splitlines()
    truncated = (not full_diff) and (len(lines) > max_lines)
    shown_diff = raw_diff if not truncated else ("\n".join(lines[:max_lines]) + f"\n... [truncated {len(lines) - max_lines} lines; pass --full-diff to view all]")
    return {
        "id": prop["id"],
        "run_id": run_id,
        "target_path": prop["target_path"],
        "finding_type": prop["finding_type"],
        "why_one_line": prop["why_one_line"],
        "step_order": prop.get("step_order", 0),
        "preserves_owner_rules": prop["preserves_owner_rules"],
        "requires_owner_deletion_confirm": prop["requires_owner_deletion_confirm"],
        "precondition_copy_path": prop.get("precondition_copy_path", ""),
        "diff_total_lines": len(lines),
        "diff_bytes": len(raw_diff.encode("utf-8")),
        "truncated": truncated,
        "unified_diff": shown_diff,
    }


def apply_single_proposal(
    proposal_id: str,
    run_id: str,
    *,
    yes: bool = False,
    confirm_owner_rule_change: bool = False,
    state_root: Path | None = None,
) -> dict[str, Any]:
    if not yes:
        return {"ok": False, "error": "OWNER_CONFIRMATION_REQUIRED", "hint": "Pass --yes to apply one reviewed proposal."}
    prop = _load_staged(proposal_id, run_id, state_root)
    if prop.get("requires_owner_deletion_confirm") and not confirm_owner_rule_change:
        return {
            "ok": False,
            "error": "OWNER_RULE_DELETION_GUARD_BLOCKED",
            "proposal_id": proposal_id,
            "hint": "Proposal shortens/replaces owner text; pass --confirm-owner-rule-change alongside --yes after diff review.",
        }
    pre_path_str = str(prop.get("precondition_copy_path") or "").strip()
    pre_sha = str(prop.get("precondition_copy_sha256") or "").strip()
    if pre_path_str and pre_sha:
        pre_path = Path(pre_path_str)
        if not pre_path.is_file() or sha256_bytes(pre_path.read_bytes()) != pre_sha:
            return {
                "ok": False,
                "error": "PRECONDITION_VERBATIM_COPY_MISSING",
                "proposal_id": proposal_id,
                "required_copy_path": pre_path_str,
                "hint": "Apply Step 1 (CONTEXT_PACK_STAGE_VERBATIM) first so 100% of owner rule bytes exist verbatim before replacing with stub.",
            }

    target = Path(prop["target_path"])
    if target.is_symlink() or ".." in target.parts:
        return {
            "ok": False,
            "error": "UNSAFE_TARGET_PATH_REJECTED",
            "proposal_id": proposal_id,
            "target_path": str(target),
            "hint": "Refusing to mutate symlinks or path-traversal targets.",
        }
    existed = target.is_file()
    cur_bytes = target.read_bytes() if existed else b""
    cur_sha = sha256_bytes(cur_bytes) if existed else ""
    if bool(prop.get("base_exists")) != existed or str(prop.get("base_sha256", "")) != cur_sha:
        return {
            "ok": False,
            "error": "FILE_CHANGED_SINCE_AUDIT",
            "proposal_id": proposal_id,
            "target_path": str(target),
            "hint": "Re-run audit to regenerate a fresh proposal against current bytes.",
        }

    s_root = default_state_root(state_root)
    backup_id = f"bkp_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{proposal_id.lower()}"
    b_dir = s_root / "backups" / backup_id
    b_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(b_dir, 0o700)
    except OSError:
        pass
    if existed:
        bak = b_dir / "original.bak"
        bak.write_bytes(cur_bytes)
        try:
            os.chmod(bak, 0o600)
        except OSError:
            pass

    # Re-verify precondition verbatim copy immediately before atomic rename (TOCTOU guard)
    if pre_path_str and pre_sha:
        pre_recheck = Path(pre_path_str)
        if pre_recheck.is_symlink() or not pre_recheck.is_file() or sha256_bytes(pre_recheck.read_bytes()) != pre_sha:
            return {
                "ok": False,
                "error": "PRECONDITION_VERBATIM_COPY_TOCTOU_MISMATCH",
                "proposal_id": proposal_id,
                "required_copy_path": pre_path_str,
            }

    atomic_write_target(target, str(prop["new_text"]).encode("utf-8"))
    after_sha = sha256_bytes(target.read_bytes())
    manifest = {
        "backup_id": backup_id,
        "applied_at_utc": datetime.now(timezone.utc).isoformat(),
        "proposal_id": proposal_id,
        "run_id": run_id,
        "target_path": str(target),
        "existed": existed,
        "original_sha256": cur_sha,
        "after_sha256": after_sha,
        "why_one_line": prop["why_one_line"],
    }
    write_private_file(b_dir / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    with (s_root / "env_audit_journal.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"event": "APPLY", **manifest}) + "\n")

    return {
        "ok": True,
        "applied_proposal": proposal_id,
        "target_path": str(target),
        "backup_id": backup_id,
        "rollback_command": f"python3 fops_agent_env_audit.py --rollback {backup_id} --yes",
        "original_sha256": current_sha_short(cur_sha),
        "after_sha256": current_sha_short(after_sha),
    }


def current_sha_short(s: str) -> str:
    return s[:12] if s else ""


def rollback_backup(backup_id: str, *, yes: bool = False, state_root: Path | None = None) -> dict[str, Any]:
    if not yes:
        return {"ok": False, "error": "OWNER_CONFIRMATION_REQUIRED", "hint": "Pass --yes to execute rollback."}
    s_root = default_state_root(state_root)
    b_dir = s_root / "backups" / backup_id
    m_file = b_dir / "manifest.json"
    if not m_file.is_file():
        return {"ok": False, "error": "BACKUP_NOT_FOUND", "backup_id": backup_id}
    manifest = json.loads(m_file.read_text(encoding="utf-8"))
    target = Path(manifest["target_path"])
    existed = bool(manifest.get("existed"))

    if existed:
        atomic_write_target(target, (b_dir / "original.bak").read_bytes())
        restored_sha = sha256_bytes(target.read_bytes())
        if restored_sha != manifest["original_sha256"]:
            return {"ok": False, "error": "ROLLBACK_SHA_MISMATCH", "backup_id": backup_id}
    else:
        if target.is_file():
            target.unlink()
        restored_sha = ""

    with (s_root / "env_audit_journal.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "event": "ROLLBACK",
            "ts_utc": datetime.now(timezone.utc).isoformat(),
            "backup_id": backup_id,
            "target_path": str(target),
            "restored_existed": existed,
            "restored_sha256": restored_sha,
        }) + "\n")

    return {
        "ok": True,
        "rolled_back": backup_id,
        "target_path": str(target),
        "restored_existed": existed,
        "restored_sha256": restored_sha[:12],
    }
