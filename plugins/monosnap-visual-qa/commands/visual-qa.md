# `/visual-qa` — Monosnap Visual QA & Pre-Upload Screenshot DLP

Run the zero-egress local auditor before attaching screenshots, slide exports, or recordings to GitHub or external chats:

```bash
FOPS_OFFLINE_ONLY=1 python3 -B "${CLAUDE_PLUGIN_ROOT}/scripts/monosnap_visual_qa_audit.py" --path "$ARGUMENTS"
```

- Pass `--strip-metadata` on a PNG file to atomically remove `eXIf`/`tEXt`/`iTXt`/`zTXt` chunks.
- Pass `--bug-pack` to generate a compact Markdown Visual Bug Context Pack for Claude Code / OpenAI Codex.
