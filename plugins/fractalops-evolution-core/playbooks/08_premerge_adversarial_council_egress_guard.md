# Playbook 08 — Pre-Merge Adversarial `/council` & Mandatory `FOPS_EGRESS_AUDIT=1` Scrubber (`v1.3.0`)

## Why Single-Model Self-Review Fails
Asking the same model family that wrote a PR to review its own diff suffers from correlated blind spots and sycophancy. Running a blind 4-family adversarial check before merge catches race conditions, edge-case regressions, and spec-gaming in under 90 seconds.

## Zero-Trust Egress Contract
1. **Fail-Closed Offline Default:** `FOPS_OFFLINE_ONLY=1` is active by default. No bytes leave the workstation until you explicitly inspect the redacted egress manifest and run with `FOPS_OFFLINE_ONLY=0 --allow-egress`.
2. **Mandatory Local Scrubber (`FOPS_EGRESS_AUDIT=1`):** `core/scripts/fops_egress_council.py` deterministically redacts PEM keys, AWS/Stripe/GitHub/LLM tokens, Bearer/JWT secrets, DB URIs, emails, IPv4 addresses, OS home usernames, and high-entropy tokens locally BEFORE printing `egress_bytes` and `sha256_redacted_payload`.
3. **Context-Budget Protection (`<=600` Tokens):** Returned verdicts are compressed into a concise consensus/dissent receipt with `evidence_span` citations so your primary IDE agent context stays clean and prompt-cache prefixes remain intact.

## Commands
- **Step 1 (Always Free, Zero-Egress Local Preview):**
  ```bash
  python3 core/scripts/fops_egress_council.py --repo .
  ```
- **Step 2 (Explicit Opt-In Hosted or BYOK 4-Family Review):**
  ```bash
  FOPS_OFFLINE_ONLY=0 python3 core/scripts/fops_egress_council.py --repo . --allow-egress
  ```
