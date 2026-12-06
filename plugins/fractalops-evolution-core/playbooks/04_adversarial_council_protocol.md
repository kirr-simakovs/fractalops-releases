# Playbook 04 — Non-Sycophantic Adversarial Council (Claude × Codex × 2nd Vendor)

- **Validated Practice ID:** `FOPS-P04` | **Status:** Used before every major architectural & product launch
- **When to use:** Before shipping pricing, security architecture, migrations, or new agent workflows where one model might agree too eagerly.

## Structured Anti-Sycophancy Prompt Contract
When asking a second model (e.g., Codex reviewing Claude's plan, or Claude reviewing Codex's patch), force 4 concrete sections:
1. **Unverified Premises (0–3 items):** Which assumptions in this plan have zero verified evidence?
2. **Top 3 Concrete Failure Modes:** Exact `file:line` or runtime failure path (not vague warnings).
3. **Blast Radius & Rollback:** What breaks if this goes wrong, and how to revert in 1 command?
4. **Keep vs. Cut:** What is the smallest high-leverage slice to ship first?

> **Rule:** Never ask *"is this good?"* — ask *"assume this failed in production 7 days from now; list the exact 3 reasons why."*
