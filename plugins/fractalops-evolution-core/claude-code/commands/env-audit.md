---
description: Run 100% offline Claude Code + Codex Agent Environment Audit (contradictions, duplications, stale refs, context bloat, parity gaps), stage safe 1-by-1 diff proposals with backup/rollback, and compare before/after /metrics (v1.6.2).
---

Run FractalOps Agent Environment Auditor & Claude<->Codex Parity Engine (`FOPS_OFFLINE_ONLY=1`, zero egress, report contains ONLY paths & finding types -- never raw rule text):

```bash
# 1. Offline self-test (5 audit checks, zero-content report, owner-rule deletion guard, 1-by-1 apply + rollback, before/after /metrics):
FOPS_OFFLINE_ONLY=1 python3 -B -W error "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_agent_env_audit.py" --self-test

# 2. Capture Before baseline (/metrics + agent env summary):
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_agent_env_audit.py" \
  --snapshot-metrics ~/.fractalops/metrics_before.json

# 3. Run read-only audit across ~/.claude, ~/.codex, and project repos (stages local diffs in ~/.fractalops/proposals/<run_id>/):
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_agent_env_audit.py" \
  --repos /path/to/repo1,/path/to/repo2

# 4. Inspect ONE proposal diff locally before owner approval:
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_agent_env_audit.py" \
  --show-proposal PROP-001 --proposal-run <run_id>

# 5. Apply strictly ONE owner-approved proposal (creates immutable backup + rollback command; never deletes/shortens owner rules without --confirm-owner-rule-change):
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_agent_env_audit.py" \
  --apply PROP-001 --proposal-run <run_id> --yes

# 6. Instant 1-command rollback if needed:
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_agent_env_audit.py" \
  --rollback <backup_id> --yes

# 7. Capture After snapshot and compare rework ratio, context tax, cache hit %, and env hygiene deltas:
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_agent_env_audit.py" \
  --snapshot-metrics ~/.fractalops/metrics_after.json
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_agent_env_audit.py" \
  --compare-metrics ~/.fractalops/metrics_before.json ~/.fractalops/metrics_after.json
```
