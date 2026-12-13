# fractalops-verify-cli

**Deterministic Babashka (`Ratio`) + Lean 4 Policy Verification Harness for AI-Generated Pull Requests.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://img.shields.io/badge/Verify-Babashka_%2B_Lean_4_Model-emerald.svg)](Invariants.lean)

> Run deterministic exact-rational counterexample checks (`verify.bb`, ~15ms on the sample policy) alongside Lean 4 kernel proofs (`Invariants.lean`, `0 sorry`) locally before an LLM or human reviews an AI-generated PR.

---

## Why This Exists

When AI coding agents (Claude Code, Cursor, Codex, Antigravity) generate diffs at high speed, subtle policy/boundary regressions (basis-point rounding conservation, fail-open approval timeouts, public vs private artifact leaks) often slip past stylistic LLM reviewers. Meanwhile, zero-egress engineering teams cannot upload proprietary code to third-party review SaaS.

**`fractalops-verify-cli`** provides a minimal, vendor-neutral **Dual-Quantifier Policy Verification** template:
- **Layer 1 (`verify.bb` · Existential `∃` Counterexample Search):** Clojure/Babashka exact rational arithmetic (`Ratio`) testing `240` adversarial edge vectors on EDN policy configs (~15ms on the included sample).
- **Layer 2 (`Invariants.lean` · Universal `∀` Constructive Proof):** Lean 4 proofs (`0 sorry`, `0 admit`) establishing fail-closed properties for the **modeled state machine and policy predicates**.

---

## 30-Second Quickstart

Prerequisites: [Babashka (`bb`)](https://babashka.org/) and [Lean 4](https://lean-lang.org/) (`lean-toolchain` pinned to `leanprover/lean4:v4.36.0`).

```bash
# 1. Run exact-rational counterexample checks on the sample policy (~15ms):
bb verify.bb examples/sample_policy.edn

# 2. Compile Lean 4 model proofs with zero sorry / admit (exit 0):
lean Invariants.lean
```

A ready-to-use GitHub Actions workflow is included at `.github/workflows/verify.yml`.

---

## 4 Runnable Anonymized Policy Cases Included in v1.0 (`C1`–`C4`)

1. **`C1` — Exact-Rational Basis-Point Split Conservation (`verify.bb` + `splitConserved`):**
   Catches IEEE-754 floating-point drift in multi-party splits by enforcing exact rational conservation (`sum = 1N` over non-negative basis points; production code must additionally assert cent-level rounding conservation `sum(rounded) == total`).
2. **`C2` — Multi-Tenant Public vs Private Artifact Air-Gap (`verify.bb` + `customer_data_never_published_publicly`):**
   Checks staged artifact manifests against an explicit `public-allowlist-repos` invariant so private customer artifacts cannot target public release repos under the modeled allowlist predicate.
3. **`C3` — Fail-Closed Outbound HITL & Risk Gate (`verify.bb` `240` vectors + 4 Lean 4 theorems):**
   Models an outbound approval state machine where timeout (`fail_closed_on_timeout`), post-approval payload mutation (`fail_closed_on_payload_mutation`), missing human approval (`fail_closed_without_approval`), or discount >15% (`fail_closed_on_excess_discount`) MUST evaluate to `false` (abort).
4. **`C4` — Type-Level Editorial Ranking Neutrality Model (`verify.bb` + `editorial_rank_invariant_to_payout`):**
   Type-level signature model (`rfl`) demonstrating that the modeled ranking function accepts no payout input (does not by itself verify deployed production ranking code; pair with runtime property tests).

---

## Honest Scope & Limitations (Read Before Adopting)

- **Proofs cover the modeled specification, NOT whole-system runtime implementation safety.** Conformance between deployed code, parsers, filesystem symlinks, CI runners, and the policy model relies on executable integration/property tests.
- Lean 4 proofs pay off primarily on **narrow, high-leverage state machines and numeric policies** (billing rules, RBAC boundaries, approval gates) — not full UI codebases.
- Local execution avoids sending policy files to third-party review SaaS, provided your own workstation/CI runner and toolchain binaries (`bb`, `lean`) are trusted and pinned.

---

## Author & License

- **Author:** Kirr Simakovs ([GitHub](https://github.com/kirr-simakovs) · [LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/))
- **License:** Apache-2.0 (see [LICENSE](LICENSE) and [CITATION.cff](CITATION.cff))
- **Security / Bug Reports:** `ai-lab@monosnap.ai`
