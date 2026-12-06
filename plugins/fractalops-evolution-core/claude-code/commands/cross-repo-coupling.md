---
description: Run 100% offline Zero-Checkout Git-Object Tree Cross-Repo Coupling, Role-Aware DB Migration/Schema Parity & Declared Shared-Mirror Audit across products.json (v1.5.4).
---

Run FractalOps Zero-Checkout Cross-Repo Coupling & Shared-Migration Detector (reads immutable Git object trees via `git ls-tree -r -l -z <ref>` + `git cat-file --batch`, never stale/detached working trees; `FOPS_OFFLINE_ONLY=1` default):

```bash
# 1. Offline self-test (detached HEAD + dirty branch ignored, owner/mirror/co_owner/consumer DB roles, >380 KB schemas, live vs live mirrors):
FOPS_OFFLINE_ONLY=1 python3 -B -W error "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" --self-test

# 2. High-signal portfolio audit using ~/FractalOps/products.json (audits origin/<branch> or live commit objects without checkout):
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" \
  --products-file ~/FractalOps/products.json

# 3. Optional read-only git fetch before object-tree audit (requires FOPS_OFFLINE_ONLY=0):
FOPS_OFFLINE_ONLY=0 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" \
  --products-file ~/FractalOps/products.json --fetch

# 4. Optional pre-merge blast radius for one product (or add --scan-undeclared-clones for heuristic discovery):
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" \
  --products-file ~/FractalOps/products.json --target-product product-core
```

Supported `products.json` fields (`v1.5.4`):
- `migrations_mode`: `"owner"` | `"mirror"` | `"co_owner"` | `"consumer"` (or `"schema_check_only": true` -> skips SQL migration list, still verifies `schema.prisma` parity vs owner up to 8 MiB).
- `shared_code_mirrors`: `[{"name": "...", "from": "repoA", "to": "repoB", "from_ref": "live", "to_ref": "live", "mode": "subset", "paths": ["src/shared/"]}]` (compares Git blob OIDs directly from immutable trees; `"from_ref"` / `"to_ref"` accept `"live"`, `"origin/main"`, or any Git ref/SHA; emits `products_refs`, `worktree_warnings`, and a 1-line reassuring `summary.worktree_audit_note`).
- `safety_guard_patterns`: `["active_runs_present", "candidate_not_fresh"]` (used by `fops_done_gate.py`).
