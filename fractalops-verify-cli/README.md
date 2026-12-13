# `fractalops-verify-cli` — Deterministic `.edn` Policy Checks & Modeled Lean 4 Invariants

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> **CI Note:** A ready-to-use GitHub Actions workflow template lives in [`.github/workflows/verify.yml`](.github/workflows/verify.yml). Because this package resides in a subdirectory of a multi-artifact release repository (and automated release scripts intentionally forbid modifying root `.github/workflows/`), copy `verify.yml` to your repository root (or run `bb verify.bb` + `lean Invariants.lean` locally in 30 seconds).

> **Honest Scope (Read First):** `fractalops-verify-cli` v1.0 is a **minimal, reproducible open-source verification template** combining (1) a fixed **240-vector exact-rational Babashka evaluator** over extracted `.edn` policy snapshots with (2) **machine-checked Lean 4 theorems of a small modeled specification** (`0 sorry`).
> It is **NOT** a production-system safety proof, **NOT** a raw git-diff/AST parser, and does **NOT** mechanically link `verify.bb` to `Invariants.lean` in v1.0.

---

## Why This Exists

AI coding agents and automated communication harnesses frequently pass happy-path unit tests while violating crisp numerical, financial, or disclosure invariants (such as floating-point rounding drift around thresholds, skipped human-approval gates on high-risk actions, or silent bypasses of DLP/compliance veto flags).

Instead of relying solely on probabilistic LLM-as-a-judge prompts, this minimal starter package demonstrates how to run **100% offline, deterministic, exact-arithmetic policy checks** alongside a **machine-checked formal model** in CI:

1. **Layer 1 — Fixed Exact-Rational Boundary Vector Checks (`verify.bb`, Babashka / Clojure `Ratio`):**
   - Evaluates an extracted `.edn` policy snapshot (`examples/sample_policy.edn`) across four deterministic policy checks using arbitrary-precision rational arithmetic (zero IEEE-754 floating-point drift):
     1. `C1_exact_rational_billing_split` (exact basis-point sum conservation: `700/200/100 -> 1`)
     2. `C2_multi_tenant_visibility_airgap` (`0` customer data items permitted on public repos)
     3. `C3_fail_closed_hitl_conformal_gate` (**`240` deterministic adversarial boundary vectors** covering approval, timeout, payload mutation, discount, and risk bounds)
     4. `C4_editorial_rank_independence` (`0` rank-drift violations under affiliate payout changes)
   - Note: Layer 1 runs a fixed curated edge-case suite (`240` vectors in `C3`), not randomized property-based shrinking.
2. **Layer 2 — Machine-Checked Proofs of the Modeled Specification (`Invariants.lean`, Lean 4):**
   - Formally proves seven theorems over an idealized mathematical model of the same four policy areas (`default_split_conserved`, `fail_closed_on_timeout`, `fail_closed_on_payload_mutation`, `fail_closed_without_approval`, `fail_closed_on_excess_discount`, `customer_data_never_published_publicly`, `editorial_rank_invariant_to_payout`) with zero `sorry` / `admit` axioms.
   - Note: `Invariants.lean` proves properties of the modeled specification itself — it does not verify the Babashka interpreter, EDN parser, CI runner, or runtime caller code.

---

## 30-Second Quickstart (100% Offline)

### Prerequisites
- **Babashka (`bb`):** tested on `v1.12.x` (`brew install borkdude/brew/babashka` — verify binary checksum against official Babashka releases).
- **Lean 4 (optional, for Layer 2):** pinned in [`lean-toolchain`](lean-toolchain) (`leanprover/lean4:v4.29.0-rc8`).

### 1. Run Layer 1 (Exact-Rational 240-Vector Policy Check)
```bash
bb verify.bb examples/sample_policy.edn
```

**Expected Exit Codes (CI Gating):**
- `0` — All policy cases and all `240` adversarial boundary vectors passed with `0` violations.
- `1` — One or more policy invariants failed (or invalid/missing `.edn` snapshot).

### 2. Run Layer 2 (Lean 4 Model Proof Check)
```bash
lean Invariants.lean
```
- Exits `0` with zero warnings and zero `sorry` placeholders when the modeled specification compiles cleanly.

---

## Repository Contents

| File | Role |
|---|---|
| `verify.bb` | Standalone Babashka CLI running 4 policy suites (`240` exact-rational boundary vectors) on `.edn` snapshots |
| `Invariants.lean` | Lean 4 machine-checked proofs for the modeled policy invariants (`0 sorry`) |
| `examples/sample_policy.edn` | Synthetic reference policy snapshot (zero customer data or secrets) |
| `lean-toolchain` | Pinned Lean 4 toolchain version for deterministic CI |
| `.github/workflows/verify.yml` | GitHub Actions workflow running `bb verify.bb` + `lean Invariants.lean` on push/PR |
| `SECURITY.md` | Vulnerability reporting policy, threat model, and zero-secrets fixture rules |
| `CITATION.cff` / `LICENSE` | Apache-2.0 license and academic citation metadata |

---

## Security & Disclosure

See [`SECURITY.md`](SECURITY.md) before reporting vulnerabilities or submitting examples. Never commit proprietary policies, API keys, or customer data to issues or PRs.

## Author & License

- **Author:** Kirr Simakovs ([GitHub](https://github.com/kirr-simakovs) · [LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/) · [FractalOps.ai](https://fractalops.ai))
- **License:** Apache License 2.0 ([`LICENSE`](LICENSE))
