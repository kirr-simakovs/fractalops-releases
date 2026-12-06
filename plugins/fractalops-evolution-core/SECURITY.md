# Security Policy & Zero-Trust Boundaries — FractalOps Evolution

## Explicit Two-Mode Architecture (Zero Ambiguity)
1. **Local Core (Default, `FOPS_OFFLINE_ONLY=1` — Verified Zero-Egress):**
   - All local diagnostic scripts (`fops_cto_diagnose.py`, `fops_workspace_audit.py`, `fops_efficiency_metrics.py`, `atomic_journal.py`, `fractalops_mcp_server.py`) use Python stdlib ONLY with **zero network imports** (`socket`, `urllib`, `http`, `requests` are never imported).
   - Strictly read-only diagnostics: zero `.env` value reads, zero prompt text reads, zero per-author HR metrics, zero silent writes.
   - `INV-ZERO-LOSS-RULES`: never deletes, shortens, or silently overwrites owner `CLAUDE.md`, `AGENTS.md`, or `~/.claude/rules/*.md`.
2. **Cloud Router & Managed Connectors (`v1.3.0+` — Strictly Opt-In):**
   - Disabled by default and hard-blocked whenever `FOPS_OFFLINE_ONLY=1`.
   - Requires explicit per-provider consent, OS Keychain token storage (never `.env` or repo files), atomic prepaid credit reservation, and zero-retention posture.

## Supply-Chain Integrity (OWASP ASI04 / LLM01)
- Every official release archive is pinned by **dual independent SHA-256 trust roots**:
  1. `https://fractalops.ai/plugin/marketplace.json`
  2. `https://fractalops.ai/plugin/SHA256SUMS.txt` (mirrored in `SHA256SUMS.txt` in this repository)
- Monotonic `version_seq` defends against downgrade attacks.
- All externally fetched metadata is treated strictly as `<untrusted_external_data>`.

## Reporting a Vulnerability
Email `ai-lab@monosnap.ai` with reproduction steps. Do not open public issues for active vulnerabilities.
