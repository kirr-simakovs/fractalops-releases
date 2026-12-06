#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Evolution v1.6.0 — Safe One-by-One Diff Proposal Engine, Backup & Rollback
(`fops_env_proposals.py`, Python 3.9+ stdlib only, 100% local, zero network egress).

Safety invariants:
1. Default audit generates proposals ONLY in private local `~/.fractalops/proposals/<run_id>/` (0o700/0o600).
2. Strictly ONE proposal applied per `--apply PROP-XXX --proposal-run <run_id> --yes` call.
3. Hard Owner-Rule Protection: refuses to apply any proposal that shortens or removes owner rule
   lines unless `--confirm-owner-rule-change` is explicitly passed alongside `--yes`.
4. SHA-256 preflight rejects stale patches if the target file changed since audit.
5. Every apply writes an immutable byte-for-byte backup + append-only journal entry and prints
   an exact 1-command `--rollback <backup_id> --yes` command.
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

VERSION = "1.6.0"
PARITY_MARKER_BEGIN = "<!-- fractalops:parity-sync:begin -->"
PARITY_MARKER_END = "<!-- fractalops:parity-sync:end -->"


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


def build_proposals(
    *,
    artifacts: list[dict[str, Any]],
    contradictions: list[dict[str, Any]],
    duplications: list[dict[str, Any]],
    stale_refs: list[dict[str, Any]],
    parity_gaps: list[dict[str, Any]],
    codex_dir: Path,
    claude_dir: Path,
) -> list[dict[str, Any]]:
    """Generate per-file unified diff proposals preserving owner rules by default."""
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
    ) -> None:
        nonlocal seq
        old_text = _read_text_plain(target)
        if old_text == new_text:
            return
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
            "base_exists": target.is_file(),
            "base_sha256": sha256_text(old_text) if target.is_file() else "",
            "expected_impact": {"context_tokens_delta": context_tokens_delta, "parity_delta": parity_delta},
            "_unified_diff": "".join(diff_lines),
            "_new_text": new_text,
        })

    # 1. Missing AGENTS.md / CLAUDE.md parity stub (strictly additive)
    for gap in parity_gaps:
        if gap["finding_type"] != "MISSING_AGENT_FILE_PARITY":
            continue
        repo_root = Path(gap["repo_root"])
        missing_agent = gap["missing_in_agent"]
        src_name = Path(gap["present_path"]).name
        target = (repo_root / "AGENTS.md") if missing_agent == "codex" else (repo_root / "CLAUDE.md")
        heading = "Codex Agent Instructions" if missing_agent == "codex" else "Claude Code Instructions"
        stub = (
            f"# {heading}\n\n"
            f"{PARITY_MARKER_BEGIN}\n"
            f"Follow the canonical project engineering rules in `{src_name}` so Claude Code and Codex enforce identical constraints without drift.\n"
            f"{PARITY_MARKER_END}\n"
        )
        _add(
            target,
            "MISSING_AGENT_FILE_PARITY",
            f"Create {target.name} linked to {src_name} so Claude and Codex share one rule set.",
            stub,
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
            context_tokens_delta=est_tokens(stub),
            parity_delta=1,
        )

    # 2. Missing canonical topics grouped per target file (strictly additive parity block)
    by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for gap in parity_gaps:
        if gap["finding_type"] not in ("RULE_MISSING_IN_CODEX", "RULE_MISSING_IN_CLAUDE"):
            continue
        t_agent = "codex" if gap["finding_type"] == "RULE_MISSING_IN_CODEX" else "claude"
        if gap.get("scope") == "project" and gap.get("repo_root"):
            t_path = Path(gap["repo_root"]) / ("AGENTS.md" if t_agent == "codex" else "CLAUDE.md")
        else:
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
            f"Align {len(bullets)} canonical rule topic(s) into {t_path.name} without altering existing owner rules.",
            new_text,
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
            context_tokens_delta=est_tokens(block),
            parity_delta=len(bullets),
        )

    # 3. Stale reference annotations (non-destructive; never deletes owner line)
    stale_by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for sf in stale_refs:
        if sf["finding_type"] in ("STALE_FILE_REF", "STALE_BRANCH_REF") and sf["path"] in by_path:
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
            f"Flag {len(items)} dead file/branch reference(s) in {Path(f_path).name} for owner update.",
            new_text,
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
        )

    # 4. Contradiction review tags (non-destructive; owner picks the winning rule)
    contra_by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for cf in contradictions:
        if cf["finding_type"] in ("RULE_CONTRADICTION", "MUTUAL_EXCLUSION_CONFLICT"):
            tp = cf.get("secondary_path") or cf.get("path") or ""
            if tp in by_path:
                contra_by_file[tp].append(cf)

    for f_path, items in sorted(contra_by_file.items()):
        old_text = by_path[f_path]["_text"]
        notes = sorted({
            f"<!-- fractalops:conflict-review topic={it['topic']} vs={Path(it['primary_path']).name}:{it['primary_line']} -->"
            for it in items
        })
        if any(n in old_text for n in notes):
            continue
        _add(
            Path(f_path),
            items[0]["finding_type"],
            f"Mark {len(items)} contradiction(s) in {Path(f_path).name} so owner resolves priority safely.",
            old_text.rstrip() + "\n" + "\n".join(notes) + "\n",
            preserves_owner_rules=True,
            requires_owner_deletion_confirm=False,
        )

    # 5. Intra-agent deduplication proposal (explicitly gated by requires_owner_deletion_confirm=True)
    seen_dup: set[str] = set()
    for df in duplications:
        if df["finding_type"] != "INTRA_AGENT_DUPLICATION":
            continue
        sec_path = df["duplicate_path"]
        if sec_path in seen_dup or sec_path not in by_path:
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

    return proposals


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


def show_local_proposal(proposal_id: str, run_id: str, state_root: Path | None = None) -> dict[str, Any]:
    prop = _load_staged(proposal_id, run_id, state_root)
    diff_path = Path(prop["diff_file"])
    return {
        "id": prop["id"],
        "run_id": run_id,
        "target_path": prop["target_path"],
        "finding_type": prop["finding_type"],
        "why_one_line": prop["why_one_line"],
        "preserves_owner_rules": prop["preserves_owner_rules"],
        "requires_owner_deletion_confirm": prop["requires_owner_deletion_confirm"],
        "unified_diff": diff_path.read_text(encoding="utf-8") if diff_path.is_file() else "",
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
            "hint": "Proposal shortens/removes owner text; pass --confirm-owner-rule-change alongside --yes after diff review.",
        }
    target = Path(prop["target_path"])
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
        "original_sha256": cur_sha[:12],
        "after_sha256": after_sha[:12],
    }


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
