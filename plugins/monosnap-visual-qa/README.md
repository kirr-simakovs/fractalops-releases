# Monosnap Visual QA & Zero-Trust Screenshot DLP (`v2.30.1`, Apache-2.0)

<!-- Official MCP Registry ownership verification marker -->
`mcp-name: io.github.kirr-simakovs/monosnap-visual-qa`

> **Native Claude Code Marketplace Install (`$0` Forever, Python 3.9+ Stdlib Only, Zero Network Egress):**
> ```text
> /plugin marketplace add kirr-simakovs/fractalops-releases
> /plugin install monosnap-visual-qa@fractalops
> ```
> **60-Second Local Self-Test:**
> ```bash
> FOPS_OFFLINE_ONLY=1 python3 -B -W error scripts/monosnap_visual_qa_mcp.py --self-test
> ```

## What It Solves Locally (Zero Cloud Uploads)
1. **Pre-Upload PNG Metadata Scrubber (`--strip-metadata`):** Detects and atomically strips PNG `eXIf`, `tEXt`, `iTXt`, and `zTXt` chunks (usernames, local paths, camera/GPS, software tags) before posting screenshots to GitHub Issues or PRs.
2. **Zero-Trust Secret & Local-Path DLP (`monosnap_audit_visual_artifact`):** Flags Stripe live keys, GitHub tokens, AWS keys, JWTs, private keys, and local `/Users/.../` paths in SVG/HTML/JSON/screenshot artifacts.
3. **Token-Optimized AI Bug Context Packs (`monosnap_build_ai_bug_pack`):** Turns Monosnap desktop captures into compact Markdown metadata tables for Claude Code & OpenAI Codex without bloating context windows with raw base64 images.

- **Ecosystem:** [Monosnap.ai](https://monosnap.ai) · [FractalOps.ai](https://fractalops.ai) · [FractalOps Evolution Plugin](../fractalops-evolution-core/README.md) · [Optional Hosted Pro/Team (`$29/mo`, 7d `$0` Trial)](https://fractalops.ai/api/pay?tier=evolution_pro_29&ref=monosnap_thanks)
- **Author:** Kirr Simakovs ([LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/) · `ai-lab@monosnap.ai`)
