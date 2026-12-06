---
description: Prescriptive preview-first adoption — diagnoses approved local repos, previews exact additive diffs (INV-ZERO-LOSS-RULES), and applies selectively with backup & 1-command rollback.
---

# FractalOps Prescriptive Evolution Apply (v1.6.0 — Preview-First, Zero-Loss)

1. Run `FOPS_OFFLINE_ONLY=1 python3 scripts/fops_cto_diagnose.py --path . --auto-projects`. Never pad filler if `findings_count == 0`.
2. Present real findings (`0..3`) with `evidence_path`, `risk_level`, expected impact, and rollback command.
3. Show exact additive diff preview BEFORE writing any byte; wait for explicit user approval (`Yes` / `Only 1, 2` / `Skip`).
4. Snapshot to `.fractalops-backup/`, apply strictly additive diffs (`INV-ZERO-LOSS-RULES`), verify, and print the undo receipt.
