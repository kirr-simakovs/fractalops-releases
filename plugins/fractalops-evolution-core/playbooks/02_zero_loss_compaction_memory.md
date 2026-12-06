# Playbook 02 — Zero-Loss Compaction Defense (Keep 100% of Your Long Rules!)

- **Validated Practice ID:** `FOPS-P02` | **Status:** Battle-tested across 300+ step long-running sessions
- **Core Principle (`INV-ZERO-LOSS-RULES`):** **NEVER delete, shorten, or summarize away an owner's carefully crafted `CLAUDE.md` / `AGENTS.md` decisions.** Long rules exist for a reason.
- **When to use:** Long chats hit context compaction / prefix clearance and the agent forgets current sprint state, file paths, or recent decisions.

## Pattern: Additive Sidecar Memory (`.brain/STATE.md` + `DECISIONS.md`)
Instead of trimming `CLAUDE.md`, add two small **sidecar** files that track *live volatile state*:
1. `.brain/STATE.md` (updated at milestone ends): active branch, live URLs/endpoints, verified test counts, open blockers.
2. `.brain/DECISIONS.md` (append-only): dated ADRs (*"2026-12-06: Chose X over Y because Z"*).

## Optional Variant for Very Large Rulebooks (Zero Rules Deleted!)
If you later *want* lower per-turn token cost without losing a single sentence of your rules:
- Keep your full rules verbatim, and optionally split domain-only sections (e.g., video editing vs. billing vs. infra) into `@`-imported or task-loaded files (`rules/video.md`, `rules/billing.md`) so 100% of decisions stay intact while each task pulls only its relevant domain shard.
- **If your Claude prefers keeping everything in one root file, leave it untouched!**
