# FractalOps Zero-Egress Policy Gate & Langfuse/MCP Score Demo (Apache-2.0)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Author: Kirr Simakovs](https://img.shields.io/badge/Author-Kirr_Simakovs-0A66C2.svg)](https://www.linkedin.com/in/kirr-simakovs-364a69190/)
[![Website: fractalops.ai](https://img.shields.io/badge/Website-fractalops.ai-6366f1.svg)](https://fractalops.ai/)

Standalone, zero-dependency Python 3 reference harness demonstrating how autonomous coding and operations agents can enforce **deterministic pre-execution security gates** and emit **cryptographically hash-chained, zero-egress observability verdicts** compatible with Langfuse Score APIs and MCP governance workflows.

> **Honest Scope:** This directory is a self-contained offline verification & observability demo (`0` network egress by default; uses Python stdlib only). Production Babashka/Lean 4 policy verification lives in [`../../fractalops-verify-cli`](../../fractalops-verify-cli), and the read-only `stdio` MCP wrapper lives in [`../../fractalops-read-only-mcp`](../../fractalops-read-only-mcp).

## What It Proves in < 1 Second (Zero External Dependencies)

1. **Trojan Source BiDi & ANSI Control-Sequence Neutralization:** Strips bidirectional spoofing controls (`U+202A..U+202E`, `U+2066..U+2069`), 7/8-bit ANSI CSI/OSC/DCS/APC escapes, and zero-width characters (`U+200B..U+200D`, `U+FEFF`).
2. **Pre + Post Sanitization Secret Detection:** Catches split-token secret evasion (`sk-​proj-...`) before and after invisible-character stripping, failing closed with `ALLOW_EXECUTION = False`.
3. **Exact-Rational Budget / Risk Boundary Verification (`fractions.Fraction`):** Prevents IEEE-754 floating-point drift on spend caps and policy thresholds, rejecting non-positive denominators.
4. **Tamper-Evident SHA-256 Hash-Chained Local Ledger (`0o600` + `O_NOFOLLOW`):** Writes append-only JSONL verdict records with `prev_hash` chaining, symlink-attack protection (`O_NOFOLLOW` + `fstat` + `fchmod`), and strict metadata-only schema (zero raw prompt/code payload egress).
5. **Verified Zero Network Egress:** Monkeypatches both `socket.socket.connect`/`socket.getaddrinfo` and `urllib.request.urlopen` during self-test to prove `0` outbound network calls.

## Quickstart

```bash
# Run the 7-check deterministic adversarial self-test suite (0 network calls)
python3 examples/zero-egress-langfuse-mcp-demo/demo_runner.py --self-test

# Evaluate a custom candidate action title and inspect the zero-egress Langfuse-compatible score verdict
python3 examples/zero-egress-langfuse-mcp-demo/demo_runner.py \
  --eval-title "Deploy Terraform dry-run plan to isolated sandbox" \
  --budget-ratio "1/4"
```

## Author & Attribution

- **Author:** Kirr Simakovs — Founder & Chief Architect, [FractalOps.ai](https://fractalops.ai)
- **LinkedIn:** https://www.linkedin.com/in/kirr-simakovs-364a69190/
- **GitHub:** https://github.com/kirr-simakovs
- **License:** Apache License 2.0 (see [LICENSE](./LICENSE))
