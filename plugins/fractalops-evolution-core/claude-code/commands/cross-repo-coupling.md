---
description: Run 100% offline Cross-Repo Coupling, Shared DB Migration Parity & Pre-Merge Deploy Order Engine across products.json (v1.5.0).
---

Run FractalOps Cross-Repo Coupling & Shared-Migration Detector (strictly local, read-only, `FOPS_OFFLINE_ONLY=1` default):

```bash
# 1. Offline self-test (3 synthetic repos, diverged/missing DB migrations, shared module drift, topological deploy order):
FOPS_OFFLINE_ONLY=1 python3 -B -W error "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" --self-test

# 2. Full portfolio audit using ~/FractalOps/products.json:
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" \
  --products-file ~/FractalOps/products.json

# 3. Pre-merge blast-radius & deploy order check for a specific product:
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" \
  --products-file ~/FractalOps/products.json --target-product product-api
```

Hard Rule:
- If `MIGRATION_CONTENT_DRIFT` is reported, reconcile the diverged migration byte-for-byte BEFORE merging.
- Always surface `deploy_order.steps` explicitly when multiple coupled products are being shipped.
