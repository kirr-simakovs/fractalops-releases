# Playbook 05 — Practical Token Cascade & Context-Bomb Prevention (FinOps)

- **Validated Practice ID:** `FOPS-P05` | **Status:** Measured `-68%` to `-79.8%` cloud token savings in internal R&D benchmarks
- **When to use:** Running 2–3 frontier subscriptions (Claude Max/Ultra + Codex + Kimi) 24/7 and hitting rate limits or high API bills.

## High-Leverage Zero-Quality-Loss Wins
1. **Slice Before Reading (`AST / Line-Range First`):** Never dump 50KB+ minified files, lockfiles, or huge logs into frontier context; inspect symbols/line ranges first.
2. **Deterministic Checks Before Frontier Retries:** Run `node --check`, `python3 -m py_compile`, `unittest`, or schema validators locally (`$0`, `<0.5s`) before asking Opus/GPT-6.2 to debug.
3. **Silence Pollers Over Cron LLM Loops:** Never wake a frontier model every 5 minutes to ask *"anything new?"* — use a pure Python/shell silence poller (`0` tokens on no-diff) that wakes the agent ONLY when an actual diff arrives.
4. **Prefix-Cache Discipline:** Keep stable system/project headers at the top and append volatile timestamps/logs at the bottom so vendor prompt caching hits `85–95%`.
