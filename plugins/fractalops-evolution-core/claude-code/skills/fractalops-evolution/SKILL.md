---
name: fractalops-evolution
description: Trigger when the user writes "FractalOps", opens ~/FractalOps, or asks for Prescriptive Fractional AI CTO recommendations across Claude Code, Codex, Cursor, VS Code, Antigravity, or MCP.
---

# FractalOps Agent Evolution — Prescriptive Fractional AI CTO (v1.5.1)

## Core Contract (Zero Narrative, Zero Filler, Zero-Trust)
1. **Confirm Approved Scan Scope & Run Local Core (`FOPS_OFFLINE_ONLY=1`):**
   - Run `python3 scripts/fops_cto_diagnose.py --path . --auto-projects` (strictly read-only, zero network calls, zero secret reads, skips `~/Documents` and `~/Desktop`).
2. **Deliver 0-3 Evidence-Backed Recommendations (`<= 18` lines):**
   - If `findings_count == 0`, cleanly report **`ALL_CLEAR`** (never pad filler!).
   - Otherwise output ONLY the real findings (`1..3`) with `evidence_path`, concrete additive fix, measurable impact, and exact 1-command rollback.
3. **Selective, Preview-First Approval (`INV-ZERO-LOSS-RULES`):**
   - End with ONE clear prompt: **`Preview diffs and apply? Reply Yes, Only 1, 2, Preview, or Skip.`**
   - NEVER truncate, shorten, or delete owner rules in `CLAUDE.md`, `AGENTS.md`, or `~/.claude/rules/*.md`.
   - NEVER dump the 6-playbook catalog unless the user explicitly invokes `/fractalops-evolution:catalog`.
   - Respect explicit mode separation: **Local Core (Zero-Egress Verified)** vs **Cloud Router (Opt-In Only)**.
