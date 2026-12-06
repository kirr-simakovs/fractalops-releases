# FractalOps Evolution v1.3.0 — Grok Builder (Cursor / Codex / Windsurf / Antigravity) Quickstart

## 1-Prompt Zero-Egress Installation (60 Seconds)
Paste into **Grok Builder**, **Cursor**, **Codex**, or **Claude Code**:

> Download and inspect `https://fractalops.ai/plugin/marketplace.json` (version `1.3.0`), verify the SHA-256 of `fractalops-evolution-1.3.0.zip`, extract it locally into `./.fractalops-evolution`, run `python3 -B -W error ./.fractalops-evolution/core/scripts/fops_delivery_audit.py --path . --days 30` and `python3 -B -W error ./.fractalops-evolution/core/scripts/fops_egress_council.py --repo .`, and report only evidence-backed findings with rollback steps. Keep `FOPS_OFFLINE_ONLY=1` active and never overwrite my existing rules.

## Native MCP Stdio Wiring (Grok Builder / Cursor / Claude Desktop)
Add to your MCP config (`~/.cursor/mcp.json` or Grok Builder MCP settings):

```json
{
  "mcpServers": {
    "fractalops-evolution": {
      "command": "python3",
      "args": ["./.fractalops-evolution/mcp-server/fractalops_mcp_server.py"],
      "env": {
        "FOPS_OFFLINE_ONLY": "1"
      }
    }
  }
}
```

## Tools Exposed (100% Stdlib, Zero Network Calls by Default)
1. `fops_delivery_audit` — Module Band-Aid Hotspots (`>=4` fixes/14d), Rework Ratio, Zombie PR Queue, Half-Deploy SHA skew.
2. `fops_egress_preview` — Local `FOPS_EGRESS_AUDIT=1` secret/PII/entropy scrubber preview before any pre-merge `/council` call.
3. `fops_diagnose` — Prescriptive Fractional AI CTO diagnosis (0-3 evidence-backed actions, zero filler).
4. `fops_audit` — Symlink-aware security & Context Tax audit.
5. `fops_scorecard` — Before/After efficiency metrics.
6. `fops_feedback_digest` — Local zero-PII Data-Driven Evolution hypothesis ranking.
