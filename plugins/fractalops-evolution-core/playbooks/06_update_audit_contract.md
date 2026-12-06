# Playbook 06 — Audit-Before-Update Trust Contract (Supply-Chain Safety)

- **Validated Practice ID:** `FOPS-P06` | **Status:** Mandatory invariant for all FractalOps plugin releases
- **Why:** Any remote plugin update is third-party code. Your own Claude/Codex MUST be able to inspect every new version before you install it.

## Hard Guarantees
1. **Zero Silent Auto-Updates:** This plugin NEVER auto-downloads or executes updated code behind your back.
2. **Immutable Versioned Archives + Dual-Root SHA-256:** Every release (`1.1.0`, `1.2.0`, ...) is published as a new immutable zip whose SHA-256 is pinned in BOTH `https://fractalops.ai/plugin/marketplace.json` AND GitHub `SHA256SUMS.txt`.
3. **Full Readable Source + Changelog:** Every script inside the plugin is plain readable Python stdlib + Markdown (zero compiled/obfuscated binaries). Your Claude can diff `v1.0.0 -> v1.1.0` line-by-line and give you an honest go/no-go verdict before you approve upgrading.
