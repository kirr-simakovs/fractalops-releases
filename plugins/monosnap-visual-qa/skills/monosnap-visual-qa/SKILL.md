---
name: monosnap-visual-qa
description: Audit screenshots, recordings, and HTML/SVG exports for PNG metadata leaks, exposed API tokens/PII, and layout sanity locally ($0 Apache-2.0, zero network egress), and emit token-optimized Visual Bug Context Packs.
---

# Monosnap Visual QA & Zero-Trust DLP (`v2.30.1`)

1. Run `monosnap_audit_visual_artifact` before attaching any screenshot or slide to GitHub Issues/PRs.
2. Run `monosnap_strip_png_metadata` on any PNG with `metadata_chunks_count > 0`.
3. Run `monosnap_build_ai_bug_pack` to share concise visual QA diagnostics with coding agents without pasting raw base64 payloads into always-on context.
