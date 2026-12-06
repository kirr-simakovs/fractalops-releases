# Playbook 01 — Atomic Multi-Agent Journal (Zero Sync Collisions)

- **Validated Practice ID:** `FOPS-P01` | **Status:** Battle-tested in 8-subagent parallel runs
- **When to use:** You run 2–8 parallel subagents (Claude Code / Codex / Swarm) that log progress to a shared team journal and hit *"sync error / write conflict / lost journal entry"*.
- **When NOT to use:** Single-agent sequential workflows with no shared status file.

## Root Cause
When parallel agents edit one shared `JOURNAL.md` or `state.json` directly, two agents read version `N` and overwrite each other (`lost update` or lock collision).

## Drop-In Solution (Included in This Plugin!)
Use the bundled zero-dependency stdlib tool `scripts/atomic_journal.py`:
1. Each subagent appends its own immutable event file (atomic temp-file + `fsync` + `os.replace`):
   ```bash
   python3 scripts/atomic_journal.py append --dir .journal --agent subagent-1 --status done --summary "Built dashboard panel"
   ```
2. Any reader or periodic hook compacts events into `.journal/JOURNAL.md` under an exclusive `fcntl.flock` lock:
   ```bash
   python3 scripts/atomic_journal.py compact --dir .journal
   ```

## Zero-Loss Adoption Variant
- **Variant A (Leave current logs untouched):** Run `atomic_journal.py` only for new parallel subagent tasks.
- **Variant B (Full migration):** Keep existing journal as archive and point subagent prompts to `atomic_journal.py append`.
