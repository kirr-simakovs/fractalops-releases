---
description: Run zero-egress aggregate Before/After Team Efficiency Scorecard (Context Tax incl. ~/.claude/rules, conventional-commit-aware rework signal, prompt-cache hit %).
---

# FractalOps Zero-Egress Team Efficiency Scorecard (v1.5.2)

STRICT PRIVACY: **LOCAL AGGREGATE SIGNALS ONLY. ZERO CODE, ZERO PROMPT TEXT, ZERO PER-AUTHOR HR SCORING.**

1. Run `FOPS_OFFLINE_ONLY=1 python3 scripts/fops_efficiency_metrics.py --path . --days 14 --save ~/FractalOps/.internal/metrics/baseline_$(date +%Y%m%d).json`.
2. Present a crisp 5-line executive table:
   - **Always-On Context Tax:** repo root instructions + `.claude/rules/*.md` + `~/.claude/rules/*.md`.
   - **Cross-IDE Parity:** `EXACT_SYMLINK_PARITY` / `BOTH_PRESENT` / single-IDE.
   - **14-Day True Rework Signal** (workflow signal, not HR score; excludes planned `fix(scope):` commits).
   - **14-Day Local Prompt-Cache Hit Ratio & Avg Output/Turn** (numeric aggregates only).
3. Explain `--compare before.json after.json` for verifiable Week-0 vs Week-2 ROI measurement.
