---
description: Run Multi-Product Deploy Drift (per-product main SHA, Fly.io machine image tags, docs-only diff filter, last deploy run stop-reason) and Task Delivery Ledger Done Gate (v1.5.2).
---

Run FractalOps Done Gate & Multi-Product Deploy Drift audit:

1. Strictly offline self-test & ledger check (`FOPS_OFFLINE_ONLY=1` default):
```bash
FOPS_OFFLINE_ONLY=1 python3 -B -W error "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_done_gate.py" --self-test
```

2. Multi-product live drift check using `~/FractalOps/products.json` (each product compares ONLY against its own repo's `main`; ignores docs-only commits like `*.md`, `docs/**`, `.github/**`; reads Fly machine tags & last deploy run stop-reason in read-only mode):
```bash
FOPS_OFFLINE_ONLY=0 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_done_gate.py" \
  --products-file ~/FractalOps/products.json --fetch --check-health --check-fly --check-gh-runs
```

3. Hard Done Gate & Daily Stuck Tasks Digest (never claim "Done" while `verdict == "NOT_SHIPPED"`):
```bash
FOPS_OFFLINE_ONLY=0 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_done_gate.py" \
  --products-file ~/FractalOps/products.json --check-health --check-fly --check-gh-runs --daily-stuck
```

Hard Rule (`INV-DONE-GATE-v140`): If any product has `UNSHIPPED_CODE_DRIFT` / `HALF_DEPLOY_DRIFT` or any task gate is `false`, explicitly report `"NOT SHIPPED — blocked by: <reason>"` with the deploy workflow run URL and stop reason, plus a separate `"Intentionally not done"` line.
