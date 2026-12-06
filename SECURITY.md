# Security Policy — FractalOps Evolution (`v1.6.4`) & FractalOps Releases

## Zero-Egress & Supply-Chain Threat Model
1. **Default-Closed Local Core (`Apache-2.0`, `$0` Forever):** All local audit scripts (`fops_agent_env_audit.py`, `fops_env_proposals.py`, `fops_done_gate.py`, `fops_cross_repo_coupling.py`, `fractalops_mcp_server.py`) use **Python 3.9+ standard library only** (`0` third-party runtime dependencies) and enforce `FOPS_OFFLINE_ONLY=1` fail-closed zero egress.
2. **No Product-Repo Writes:** Proposal staging targets ONLY local agent directories (`~/.claude/`, `~/.codex/`) with `0o700/0o600` private permissions, symlink/path-traversal rejection, TOCTOU SHA-256 copy preconditions, and 1-command rollback.
3. **Dual-Root Integrity Verification:** Verify every release archive against `RELEASE_MANIFEST.json`, `SHA256SUMS.txt`, and `https://fractalops.ai/plugin/marketplace.json` before installation.
4. **Hosted Checkout & Billing (Monosnap Inc.):** Stripe Hosted Checkout (`SAQ A`), strict per-response CSPRNG nonce CSP (`Cache-Control: private, no-store`), raw-body HMAC-SHA256 webhook verification with `+-300s` replay guard and atomic event deduplication.

## Reporting a Vulnerability
- **Security Contact:** `ai-lab@monosnap.ai` (Subject: `[SECURITY] fractalops-releases`)
- **Maintainer:** Kirr Simakovs (`https://www.linkedin.com/in/kirr-simakovs-364a69190/`)
- **Target Triage SLA:** Initial acknowledgement within 48 hours; coordinated disclosure after verified patch release.
