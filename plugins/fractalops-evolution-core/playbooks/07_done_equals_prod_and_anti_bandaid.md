# Playbook 07 — Delivery Integrity, Zombie-PR Caps & 2-Strike Anti-Band-Aid Protocol (`v1.3.0`)

## Why This Matters
Most mature AI engineering teams do not fail from missing linters — they bleed velocity and tokens in four silent traps:
1. **Band-Aid Loops (`MODULE_BAND_AID_HOTSPOT`):** 4+ consecutive `fix(...)` commits hitting the same module in 14 days instead of fixing the underlying invariant.
2. **Rework Saturation (`REWORK_RATIO_ALARM`):** Fix/hotfix commits exceeding 45% (critical >= 60%) of substantive work.
3. **Zombie & Duplicate PR Queues (`ZOMBIE_PR_QUEUE`):** 15-80+ unmerged open PRs stacking on the same module, guaranteeing merge conflicts and wasted context.
4. **Silent Half-Deploys (`INV-DONE-EQUALS-LIVE-SHA`):** An agent reports "Done" after opening a PR or deploying `web`, while `worker`/`api` still run an older commit SHA.

## Non-Negotiable Operational Rules
1. **Run `fops_delivery_audit.py` before starting a sprint or opening new agent branches:**
   ```bash
   python3 core/scripts/fops_delivery_audit.py --path . --days 30 --check-gh-prs
   ```
2. **2-Strike Anti-Spec-Gaming Protocol:**
   - If two consecutive fix attempts fail on the same module or test, **STOP patching**.
   - Write one deterministic failing invariant test reproducing the root cause.
   - Run `/fractalops-evolution:council` (or `fops_egress_council.py`) on the root-cause diff before attempt #3.
3. **Hard WIP Cap:** Max 3 open PRs touching the same module directory. Merge or close stale PRs (>3 days) before generating another branch.
4. **Definition of Done (`INV-DONE-EQUALS-LIVE-SHA`):** A task is NOT "Done" when a PR opens. It is Done only when `HEAD == merged_sha == live_web_sha == live_worker_sha` and healthchecks pass.

## Rollback & Non-Destructive Guarantee
`fops_delivery_audit.py` is 100% read-only and zero-egress by default (`--check-gh-prs` is explicit opt-in). No repository files or branches are mutated.
