---
description: On-demand reference list of bundled R&D playbooks (only when explicitly requested; for actionable CTO fixes run /fractalops-evolution:advise).
---

# FractalOps Reference Playbooks Catalog (v1.5.0 — On-Demand Only)

NOTE: Only show this catalog when the user explicitly invokes `/fractalops-evolution:catalog`. For direct recommendations without menu fatigue, use `/fractalops-evolution:advise`.

1. **Atomic Multi-Agent Journal** (`playbooks/01_atomic_multiagent_journal.md` + `scripts/atomic_journal.py`) — Local non-synced POSIX `flock` + file/dir `fsync` + atomic rename (iCloud/Dropbox safe).
2. **Zero-Loss Compaction Sidecar** (`playbooks/02_zero_loss_compaction_memory.md`) — Additive task-state sidecar surviving compaction while preserving 100% of long `CLAUDE.md`/`AGENTS.md`.
3. **PreToolUse Zero-Trust Guards** (`playbooks/03_pretooluse_zero_trust_guards.md`) — Deterministic OWASP LLM01/ASI04 guardrails for external feeds, `.env`, and destructive commands.
4. **Adversarial Council Protocol** (`playbooks/04_adversarial_council_protocol.md`) — Non-sycophantic 2nd-opinion review contract (Claude x Codex).
5. **Token Cascade & Silence FinOps** (`playbooks/05_token_cascade_finops.md`) — `$0`-idle silence pollers, deterministic pre-checks, slice-first reads.
6. **Audit-Before-Update Contract** (`playbooks/06_update_audit_contract.md`) — Dual-root SHA-256 verification before any plugin upgrade.
