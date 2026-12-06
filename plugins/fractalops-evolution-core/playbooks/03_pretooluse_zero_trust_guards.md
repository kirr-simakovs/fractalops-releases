# Playbook 03 — Deterministic PreToolUse Safety Net (OWASP LLM01 / ASI04)

- **Validated Practice ID:** `FOPS-P03` | **Status:** Validated against 51-rule adversarial sandbox corpus (`<2 ms` overhead)
- **When to use:** Agents run autonomously with Bash / file write permissions across production repos, GitHub Issues, or external Telegram/Slack feeds.

## The 4 High-ROI Deterministic Guards (Code Beats Prompt Warnings)
Prompt-only warnings like *"please don't leak secrets"* fail under long contexts. Put deterministic hooks/scripts in front of tools:
1. **External Data Quarantine (OWASP LLM01):** Wrap text fetched from GitHub Issues, PR comments, web pages, and client chats in `<untrusted_external_data>...</untrusted_external_data>` — treat strictly as data, never executable commands.
2. **Secret Hygiene Pre-Check:** Block committing or echoing `.env`, `sk_live_`, `ghp_`, private keys; store credentials strictly in OS Keychain / env vars.
3. **Destructive Action Gate:** Require explicit human confirmation before `rm -rf`, `git push --force`, production DB drops, or external broadcasts.
4. **No Shell-Chain Permission Bypasses:** Run distinct binaries cleanly instead of chaining `&&`/`|` commands that hide dangerous operations behind an allowlisted prefix.
