---
description: Create/refresh ~/FractalOps with a clean 00_START_HERE.md executive cockpit, hidden .internal/ plumbing, pinned repos.txt, and Prescriptive CTO Mode.
---

# FractalOps Dedicated Sidebar Hub (`~/FractalOps` — v1.6.6)

1. Confirm with the user before creating `~/FractalOps` (never modifies any existing work repository).
2. Create clean human-facing layout (hiding all raw scripts/telemetry inside `.internal/`):
   - `mkdir -p ~/FractalOps/.internal/scripts ~/FractalOps/.internal/playbooks ~/FractalOps/.internal/metrics ~/FractalOps/.internal/backups`
   - Copy bundled `scripts/` and `playbooks/` into `~/FractalOps/.internal/`.
   - Create `~/FractalOps/repos.txt` with a `# Add 1 local repository path per line` header so flagship projects are always scanned first.
   - Write **`~/FractalOps/00_START_HERE.md`** — a single human-readable executive cockpit showing:
     - Current privacy boundary: **Local Core (Zero-Egress, `FOPS_OFFLINE_ONLY=1`)** vs **Cloud Router (Opt-In Only)**
     - Quick commands: `/fractalops-evolution:advise` (0-3 CTO fixes), `/fractalops-evolution:metrics` (Before/After KPIs), `/fractalops-evolution:sync` (Audit-Before-Update check)
     - Last scan summary & rollback location (`~/FractalOps/.internal/backups/`)
   - Write `~/FractalOps/CLAUDE.md` (and symlink `~/FractalOps/AGENTS.md -> CLAUDE.md`) defaulting immediately to `/fractalops-evolution:advise` (Prescriptive CTO Mode, zero filler, zero `1..6` menu fatigue).
3. Reply in 2 lines: **`~/FractalOps` is ready (`00_START_HERE.md`). Pin your main repos in `repos.txt` and run `/fractalops-evolution:advise`!**
