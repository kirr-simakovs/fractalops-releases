---
description: Strictly read-only security & Context Tax audit (zero file edits; never shortens owner CLAUDE.md/AGENTS.md).
---

# FractalOps Read-Only Security & Sync Diagnostic (v1.5.2 — Local Zero-Egress)

STRICT MODE: **DO NOT MODIFY ANY FILE. DO NOT SHORTEN OR DELETE EXISTING OWNER RULES.**

1. Run `FOPS_OFFLINE_ONLY=1 python3 scripts/fops_workspace_audit.py --path .`.
2. Report objective findings in <= 8 lines:
   - Security findings (`OWASP LLM01` hidden Unicode, unignored `.env`).
   - Cross-IDE parity and full Context Tax (`repo + .claude/rules + ~/.claude/rules`, existing rules preserved intact).
3. Close with 1 line: **Run `/fractalops-evolution:advise` for 0-3 evidence-backed CTO recommendations.**
