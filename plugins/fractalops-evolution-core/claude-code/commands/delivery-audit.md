---
description: Run v1.5.0 Delivery, Safe PR Queue & Live Prod-SHA Engine (read-only, zero-egress default)
---

Run the strictly read-only Delivery, Safe PR Queue & Live Prod-SHA audit:

```bash
# 1. Offline local git path-churn & rework audit (default FOPS_OFFLINE_ONLY=1):
python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_delivery_audit.py" --path . --days 30

# 2. Opt-in full multi-repo GitHub PR triage (checks ALL PR files by default, shows all PRs, guards stale >14d CI):
FOPS_OFFLINE_ONLY=0 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_delivery_audit.py" --repos owner/repo1,owner/repo2 --check-gh-prs --fetch-pr-files --show-all-prs

# 3. Opt-in Live Prod-SHA check (reads ~/FractalOps/health_endpoints.json or inline --health-map):
FOPS_OFFLINE_ONLY=0 python3 -B "${CLAUDE_PLUGIN_ROOT}/core/scripts/fops_delivery_audit.py" --path . --check-health --health-map web=https://app.example.com/health,worker=https://worker.example.com/health
```

Present ONLY evidence-backed findings (`REPO_PR_FETCH_ERROR`, `MODULE_BAND_AID_HOTSPOT`, `REWORK_RATIO_ALARM`, `ZOMBIE_PR_QUEUE`, `INV-DONE-EQUALS-LIVE-SHA`). NEVER auto-close PRs without human review; stale PRs (>14d) always require CI re-run before merge.
