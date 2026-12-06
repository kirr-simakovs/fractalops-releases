---
description: Prescriptive Fractional AI CTO verdict — scans approved local code roots (read-only, zero-egress) and outputs 0-3 evidence-backed fixes with diff preview and selective rollback-safe approval.
---

# FractalOps Prescriptive Fractional AI CTO Mode (`/fractalops-evolution:advise`)

STRICT UX & ZERO-TRUST CONTRACT:

1. **EXPLICIT LOCAL SCAN SCOPE (ZERO SILENT SURPRISES):**
   - On first run in a new workspace, briefly confirm the approved scan scope (`~/FractalOps/repos.txt` or standard code roots via `--auto-projects`; never touches `~/Documents` or `~/Desktop`, zero network egress).
   - Run `FOPS_OFFLINE_ONLY=1 python3 scripts/fops_cto_diagnose.py --path . --auto-projects`.
2. **ZERO-FILLER & HARD BANS:**
   - **NEVER** dump a 6-playbook catalog table unless the user explicitly invokes `/fractalops-evolution:catalog`.
   - **NEVER** ask *"which playbook 1..6 or none?"*.
   - **NEVER** fabricate filler recommendations: if `findings_count == 0`, report **`ALL_CLEAR`** cleanly in 3 lines!
   - **NEVER** violate `INV-ZERO-LOSS-RULES` (never shorten, delete, or silently overwrite owner `CLAUDE.md`, `AGENTS.md`, or `~/.claude/rules/*.md`).
3. **REQUIRED OUTPUT FORMAT (MAX 18 LINES, IN USER'S LANGUAGE):**
   - For each real finding (`1..3`, strictly from `top_verdict`):
     - **Observed gap + evidence:** `<factual finding>` (`evidence_path`, `risk_level`)
     - **Prescribed additive fix -> expected impact:** `<1 plain business sentence>` -> `<measurable impact>`
     - **Rollback:** `<exact 1-command undo>`
   - End with **ONE selective CTA**:
     > **Preview exact diffs and apply these additive fixes? (Zero existing rules modified or deleted; full backup first.) Reply `Yes`, `Only 1, 2`, `Preview`, or `Skip`.**
4. **ON APPROVAL:**
   - Show the exact unified diff preview, save a timestamped snapshot under `.fractalops-backup/`, apply ONLY the approved item(s), verify cleanly, and return a <= 5-line receipt with the exact undo command.
