# FractalOps Evolution — Auditable Apache-2.0 `$0` Local Core (`v1.5.0`)

- **Homepage (16 Languages):** https://fractalops.ai/evolution
- **Press & Reviewer Kit (16 Languages + Localized PNGs):** https://fractalops.ai/press
- **Marketplace Manifest (Dual-Root SHA-256):** https://fractalops.ai/plugin/marketplace.json
- **Release ZIP SHA-256 (`v1.5.0`):** `b9e44bc26c6e540892cc4b72a01ce881244a3aa880a7ab41e8658dd1e1428562`
- **License:** Apache License 2.0 (see `LICENSE`, `NOTICE`, `TRADEMARKS.md`, `THIRD_PARTY_LICENSES.md`)
- **Author:** Kirr Simakovs (https://www.linkedin.com/in/kirr-simakovs-364a69190/, `ai-lab@monosnap.ai`)

## Explicit Open-Core vs. Hosted Control Plane Boundary
1. **Open Source (`Apache-2.0`, this directory, `$0` forever, zero third-party runtime dependencies):**
   - `core/scripts/fops_delivery_audit.py`: File-path churn hotspot detection, 500-PR non-dropping triage (`close_candidates / merge_ready / triage`), stale-CI guard (`>14d`), and executable `/health` `rev` vs `main` SHA check.
   - `core/scripts/fops_egress_council.py`: Mandatory local `FOPS_EGRESS_AUDIT=1` secret/PII/entropy scrubber with `FOPS_OFFLINE_ONLY=1` fail-closed default.
   - `core/scripts/fops_cto_diagnose.py`, `fops_workspace_audit.py`, `fops_efficiency_metrics.py`, `atomic_journal.py`, `fops_feedback_loop.py`.
   - `mcp-server/fractalops_mcp_server.py`: 6-tool stdlib JSON-RPC 2.0 zero-egress local MCP server.
   - IDE adapters for Claude Code, OpenAI Codex, Cursor / Grok Builder, VS Code, and Google Antigravity 2.
2. **Proprietary Hosted SaaS (closed, optional upgrade at https://fractalops.ai/api/pay?tier=evolution_pro_29):**
   - Hosted single-key 4-family blind adversarial `/council` arbitration router & calibration evals.
   - Double-entry micro-USD credit ledger, Stripe billing state machine, and signed Team seat sync (`fractalops.lock`).
   - 90-day cross-repo drift history, GitHub PR-comment bot, and Enterprise SSO/RBAC.

## 60-Second Independent Zero-Egress Verification
```bash
FOPS_OFFLINE_ONLY=1 python3 -B -W error core/scripts/fops_delivery_audit.py --self-test
FOPS_OFFLINE_ONLY=1 python3 -B -W error core/scripts/fops_egress_council.py --self-test
FOPS_OFFLINE_ONLY=1 python3 -B -W error mcp-server/fractalops_mcp_server.py --self-test
```

All published file hashes and SPDX tags are recorded in `RELEASE_MANIFEST.json`.
