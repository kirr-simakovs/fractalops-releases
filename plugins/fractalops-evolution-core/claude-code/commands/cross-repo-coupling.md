---
description: Run 100% offline Zero-Noise Cross-Repo Coupling, Role-Aware DB Migration/Schema Parity & Declared Shared-Mirror Audit across products.json (v1.5.2).
---

Run FractalOps Zero-Noise Cross-Repo Coupling & Shared-Migration Detector (strictly local, `git ls-files` tracked files only, `FOPS_OFFLINE_ONLY=1` default):

```bash
# 1. Offline self-test (owner/mirror/consumer DB roles, untracked .claude/worktrees ignored, cycle-free DAG, declared shared_code_mirrors):
FOPS_OFFLINE_ONLY=1 python3 -B -W error "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" --self-test

# 2. High-signal portfolio audit using ~/FractalOps/products.json:
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" \
  --products-file ~/FractalOps/products.json

# 3. Optional pre-merge blast radius for one product (or add --scan-undeclared-clones for heuristic discovery):
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_cross_repo_coupling.py" \
  --products-file ~/FractalOps/products.json --target-product product-core
```

Supported `products.json` fields (`v1.5.2`):
- `migrations_mode`: `"owner"` | `"mirror"` | `"consumer"` (or `"schema_check_only": true` -> skips SQL migration list, still verifies `schema.prisma` parity vs owner).
- `shared_code_mirrors`: `[{"name": "...", "from": "repoA", "to": "repoB", "paths": ["src/shared/"]}]` (exact matches = `mirrors_in_sync` OK; alerts ONLY on `MIRROR_DRIFT` / `MIRROR_FILE_MISSING`).
- `safety_guard_patterns`: `["active_runs_present", "candidate_not_fresh"]` (used by `fops_done_gate.py`).
