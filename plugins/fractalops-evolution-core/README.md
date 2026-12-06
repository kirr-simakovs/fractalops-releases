# FractalOps Evolution — Zero-Egress Agent Environment Optimizer & Cross-IDE Control Plane (`v1.6.2`, Apache-2.0)

> **Human 3-Second Summary:** Cut always-on Claude Code & OpenAI Codex context bloat by **70–85%**, keep `CLAUDE.md` and `AGENTS.md` in zero-drift parity, enforce Hard Done Gates, and audit cross-repo coupling — **100% locally (`$0` forever, Python 3.9+ stdlib only, zero network egress)**.
>
> **For Autonomous AI Agents (Zero-JS Machine View):** Read [`AGENT_INDEX.json`](./AGENT_INDEX.json), [`RELEASE_MANIFEST.json`](./RELEASE_MANIFEST.json), [`https://fractalops.ai/api/pay?format=json`](https://fractalops.ai/api/pay?format=json), [`https://fractalops.ai/press-agent.json`](https://fractalops.ai/press-agent.json), and [`https://fractalops.ai/llms.txt`](https://fractalops.ai/llms.txt).

- **Official Ecosystem:** [FractalOps.ai](https://fractalops.ai) · [Evolution Hub (16 Languages)](https://fractalops.ai/evolution) · [Press & Reviewer Kit (16 Languages + Localized PNGs)](https://fractalops.ai/press) · [Zero-Trust Checkout & Plans](https://fractalops.ai/api/pay) · [Monosnap.ai Visual QA Ecosystem](https://monosnap.ai)
- **Marketplace Manifest (Dual-Root SHA-256):** https://fractalops.ai/plugin/marketplace.json
- **Release ZIP SHA-256 (`v1.6.2`):** `47b31f56e179472be80cde902c0f4e9a904861edd499161cb86398a2b576f215`
- **License:** Apache License 2.0 (see `LICENSE`, `NOTICE`, `TRADEMARKS.md`, `THIRD_PARTY_LICENSES.md`)
- **Author:** Kirr Simakovs ([LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/) · `ai-lab@monosnap.ai`)

---

## Verified Anonymized Production Case Studies (Zero Customer PII)

| Anonymized Case | Stack & Scope | Verified Real Finding Caught Locally | Measurable Result |
|---|---|---|---|
| **Case A — Multi-Product SaaS Team** | Claude Code + OpenAI Codex, 4 prod repos, shared parent workspace | Caught **`178,417` always-on tokens/turn** in `~/.claude/rules/` (3 heavy project guides loading into every unrelated session) + **`94/420`** drifted shared mirror files | **`157,465` always-on tokens/turn savable** via 3-step topic-routed `context-packs/` preserving owner red-line blocks verbatim; **`0` false positives** after symlink & Git-object verification |
| **Case B — Multi-Agent Repo Fleet** | Parallel AI coding sessions (`DETACHED_HEAD` / stale branches) | Local disk auditors compared stale checkouts 13–1,165 commits behind `origin/main` | **100% manual `git show` parity** via pure `git ls-tree` + `git cat-file --batch` auditing (zero `git checkout`, zero working-tree mutation) |
| **Case C — Release & Supply-Chain Hardening** | Public Apache-2.0 core + Stripe SAQ A edge checkout | Enforced fail-closed `FOPS_OFFLINE_ONLY=1`, strict CSPRNG nonce CSP, dual-root SHA-256 parity | **`11/11` offline self-tests PASS** under `docker --network none`; `0` secret/PII leaks |

---

## Explicit Open-Core (`$0` Forever) vs. Hosted Control Plane Boundary
1. **Open Source (`Apache-2.0`, this directory, `$0` forever, zero third-party runtime dependencies):**
   - `core/scripts/fops_agent_env_audit.py` + `fops_env_proposals.py`: Local Claude Code + Codex Agent Environment Auditor (contradictions, duplications, zero-checkout Git-object stale refs, always-on context bloat, symlink-aware `CLAUDE.md <-> AGENTS.md` parity), 3-step Topic-Routed On-Demand Context Packs with owner `triggers:` & verbatim red-line preservation, safe 1-by-1 `--apply` with SHA-256 backup/rollback, and Before/After `/metrics` ROI delta.
   - `core/scripts/fops_done_gate.py` & `fops_cross_repo_coupling.py`: Multi-product live-SHA deploy drift, Fly.io tag parser, zero-checkout Git-object cross-repo coupling & DB schema/migration parity.
   - `core/scripts/fops_delivery_audit.py`: File-path churn hotspot detection, 500-PR non-dropping triage, and stale-CI guard.
   - `core/scripts/fops_egress_council.py`: Mandatory local `FOPS_EGRESS_AUDIT=1` secret/PII/entropy scrubber with `FOPS_OFFLINE_ONLY=1` fail-closed default.
   - `core/scripts/fops_cto_diagnose.py`, `fops_workspace_audit.py`, `fops_efficiency_metrics.py`, `atomic_journal.py`, `fops_feedback_loop.py`.
   - `mcp-server/fractalops_mcp_server.py`: **9-tool** stdlib JSON-RPC 2.0 zero-egress local MCP server (Claude Code, OpenAI Codex, Cursor, VS Code, Google Antigravity 2).
2. **Proprietary Hosted SaaS (closed, optional upgrade at https://fractalops.ai/api/pay?tier=evolution_pro_29):**
   - Hosted single-key 4-family blind adversarial `/council` arbitration router & calibration evals (hard-capped pool + unlimited 0% BYOK).
   - Double-entry micro-USD credit ledger, Stripe SAQ A billing state machine (`fops_ent_v2` 14-day signed offline tokens), and signed Team seat sync.
   - Enterprise B2B pilots, 90-day department AI transformation, and SSO/RBAC (`https://fractalops.ai/api/pay?format=json`).

## 60-Second Independent Zero-Egress Verification
```bash
FOPS_OFFLINE_ONLY=1 python3 -B -W error core/scripts/fops_agent_env_audit.py --self-test
FOPS_OFFLINE_ONLY=1 python3 -B -W error core/scripts/fops_done_gate.py --self-test
FOPS_OFFLINE_ONLY=1 python3 -B -W error core/scripts/fops_cross_repo_coupling.py --self-test
FOPS_OFFLINE_ONLY=1 python3 -B -W error mcp-server/fractalops_mcp_server.py --self-test
```

All published file hashes and SPDX tags are recorded in `RELEASE_MANIFEST.json` and machine-indexed in `AGENT_INDEX.json`.
