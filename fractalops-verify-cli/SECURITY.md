# Security Policy — `fractalops-verify-cli`

## Scope & Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `v1.0.x` (current `main`) | Yes | Minimal template covering `verify.bb` + modeled `Invariants.lean` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

- **Preferred Channel:** Use [GitHub Private Vulnerability Reporting / Security Advisories](https://github.com/kirr-simakovs/fractalops-releases/security/advisories/new) on `kirr-simakovs/fractalops-releases`.
- **Fallback Contact:** Send an encrypted or plain disclosure report to `security@fractalops.ai` (maintainer: Kirr Simakovs).
- **Target Response SLA:** Initial acknowledgement within **72 hours**; triage and remediation plan within **7 business days**.

## Threat Model & Safe Usage Boundaries

1. **No Secrets or Proprietary Policies:** NEVER commit API keys, bearer tokens, customer PII, or confidential production policies into this repository, pull requests, or issue attachments. Use only synthetic `.edn` fixtures (such as `examples/sample_policy.edn`).
2. **Fail-Closed Verification Scope:** `verify.bb` evaluates **extracted `.edn` policy snapshots** against fixed exact-rational boundary vectors, and `Invariants.lean` checks theorems over a **small mathematical model**. Neither artifact parses arbitrary untrusted git diffs, executes user code, or constitutes a formal proof of an entire production deployment.
3. **Zero-Network Execution:** Both `bb verify.bb` and `lean Invariants.lean` run 100% locally offline with zero external network egress.
4. **Dependency Provenance:** Always verify the Lean toolchain pin in `lean-toolchain` and your local Babashka (`bb`) binary checksum from official release signatures before running CI gates in untrusted environments.

---
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (`https://fractalops.ai`). Licensed under Apache-2.0.
