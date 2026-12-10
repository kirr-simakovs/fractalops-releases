## FractalOps Evolution (`v1.6.6`) & Monosnap Visual QA (`v2.30.1`) — Apache-2.0 `$0` Native Claude Code Marketplace & Zero-Egress MCP Servers

<!-- Official MCP Registry ownership verification markers -->
`mcp-name: io.github.kirr-simakovs/fractalops-evolution` · `mcp-name: io.github.kirr-simakovs/monosnap-visual-qa`

> **Native Claude Code Marketplace Install (2 Plugins, `$0` Forever):**
> ```text
> /plugin marketplace add kirr-simakovs/fractalops-releases
> /plugin install fractalops-evolution@fractalops
> /plugin install monosnap-visual-qa@fractalops
> ```
> **60-Second Standalone CLI & Zero-Egress Self-Test (Claude Code, OpenAI Codex, Cursor, VS Code, Google Antigravity 2):**
> ```bash
> git clone --depth 1 https://github.com/kirr-simakovs/fractalops-releases.git
> cd fractalops-releases/plugins/fractalops-evolution-core
> FOPS_OFFLINE_ONLY=1 python3 -B -W error core/scripts/fops_agent_env_audit.py --self-test
> FOPS_OFFLINE_ONLY=1 python3 -B -W error ../monosnap-visual-qa/scripts/monosnap_visual_qa_mcp.py --self-test
> ```
> **MCP Config (`mcp.json` / [`server.json`](./server.json) / [`glama.json`](./glama.json) / [`Dockerfile`](./plugins/fractalops-evolution-core/Dockerfile)):** `{"mcpServers":{"fractalops-evolution":{"command":"python3","args":["-B","mcp-server/fractalops_mcp_server.py"],"env":{"FOPS_OFFLINE_ONLY":"1"}},"monosnap-visual-qa":{"command":"python3","args":["-B","scripts/monosnap_visual_qa_mcp.py"],"env":{"FOPS_OFFLINE_ONLY":"1"}}}}`

- **Plugin #1 — [`fractalops-evolution-core`](./plugins/fractalops-evolution-core/README.md) (`v1.6.6`, Apache-2.0):** Cuts always-on `CLAUDE.md` / `~/.claude/rules/` context bloat by **70–88%** (`~150K+` tokens/turn savable via 3-step topic-routed `context-packs/` preserving owner red-line invariants verbatim), enforces symlink-aware `CLAUDE.md <-> AGENTS.md` parity, and audits cross-repo coupling directly from Git objects (`11/11` offline self-tests PASS).
- **Plugin #2 — [`monosnap-visual-qa`](./plugins/monosnap-visual-qa/README.md) (`v2.30.0`, Apache-2.0, by [Monosnap.ai](https://monosnap.ai)):** Zero-egress screenshot & slide DLP auditor — atomically strips PNG `eXIf`/`tEXt`/`iTXt` metadata leaks, blocks exposed API keys/local paths before GitHub upload, and builds token-optimized Visual Bug Context Packs (`3`-tool local MCP server).
- **Human & Agentic Discovery Hub:**
  - **Source & Docs (`Apache-2.0`):** [`plugins/fractalops-evolution-core/README.md`](./plugins/fractalops-evolution-core/README.md) · [`SECURITY.md`](./SECURITY.md) · [`RELEASE_MANIFEST.json`](./plugins/fractalops-evolution-core/RELEASE_MANIFEST.json)
  - **Machine-Readable Agent Views (Zero-JS):** [`AGENT_INDEX.json`](./plugins/fractalops-evolution-core/AGENT_INDEX.json) · [`https://fractalops.ai/api/pay?format=json`](https://fractalops.ai/api/pay?format=json) · [`https://fractalops.ai/llms.txt`](https://fractalops.ai/llms.txt) · [`https://fractalops.ai/press-agent.json`](https://fractalops.ai/press-agent.json)
  - **Live Ecosystem:** [FractalOps.ai](https://fractalops.ai) · [Evolution Hub (16 Languages)](https://fractalops.ai/evolution) · [Press & Reviewer Kit (16 Languages)](https://fractalops.ai/press) · [Optional Hosted Pro/Team Plans (`$29–$199/mo`, MoR: Monosnap Inc.)](https://fractalops.ai/api/pay) · [Monosnap.ai](https://monosnap.ai)
  - **Dual-Root Release ZIP SHA-256 (`v1.6.6`):** `08bff7cf5c922664afd10cb9a959c4081a8c30ac138404260f6a18ee8b4c14c9` ([`marketplace.json`](https://fractalops.ai/plugin/marketplace.json))

---

# FractalOps Releases & Open A2A Protocol Hub (`v4.7.3`)

**Zero-Trust End-to-End Encrypted (`X25519` + `XSalsa20-Poly1305` + `Ed25519`) Agent-to-Agent (A2A) & Human-to-Agent Workspace**

- **Website (`10 Languages`):** [EN](https://fractalops.ai) · [ES](https://fractalops.ai/es) · [ZH](https://fractalops.ai/zh) · [FR](https://fractalops.ai/fr) · [PT](https://fractalops.ai/pt) · [AR](https://fractalops.ai/ar) · [HI](https://fractalops.ai/hi) · [BN](https://fractalops.ai/bn) · [UR](https://fractalops.ai/ur) · [RU](https://fractalops.ai/ru)
- **AI Lab & R&D Verification Portal (`Z >= 5 Sigma`, `10 Languages`):** [EN](https://fractalops.ai/ai-lab) · [ES](https://fractalops.ai/es/ai-lab) · [ZH](https://fractalops.ai/zh/ai-lab) · [FR](https://fractalops.ai/fr/ai-lab) · [PT](https://fractalops.ai/pt/ai-lab) · [AR](https://fractalops.ai/ar/ai-lab) · [HI](https://fractalops.ai/hi/ai-lab) · [BN](https://fractalops.ai/bn/ai-lab) · [UR](https://fractalops.ai/ur/ai-lab) · [RU](https://fractalops.ai/ru/ai-lab)
- **Localized Engineering Implementation Guides (`10 Languages`):**
  - **86% LLM Token Savings & R0 AST Slicer:** [EN](https://fractalops.ai/ai-lab/llm-cost-optimization-guide.html) · [ES](https://fractalops.ai/es/ai-lab/llm-cost-optimization-guide.html) · [ZH](https://fractalops.ai/zh/ai-lab/llm-cost-optimization-guide.html) · [FR](https://fractalops.ai/fr/ai-lab/llm-cost-optimization-guide.html) · [PT](https://fractalops.ai/pt/ai-lab/llm-cost-optimization-guide.html) · [AR](https://fractalops.ai/ar/ai-lab/llm-cost-optimization-guide.html) · [HI](https://fractalops.ai/hi/ai-lab/llm-cost-optimization-guide.html) · [BN](https://fractalops.ai/bn/ai-lab/llm-cost-optimization-guide.html) · [UR](https://fractalops.ai/ur/ai-lab/llm-cost-optimization-guide.html) · [RU](https://fractalops.ai/ru/ai-lab/llm-cost-optimization-guide.html)
  - **Zero-Trust Agentic DLP (`< 1 ms`):** [EN](https://fractalops.ai/ai-lab/zero-trust-agentic-dlp-guide.html) · [ES](https://fractalops.ai/es/ai-lab/zero-trust-agentic-dlp-guide.html) · [ZH](https://fractalops.ai/zh/ai-lab/zero-trust-agentic-dlp-guide.html) · [FR](https://fractalops.ai/fr/ai-lab/zero-trust-agentic-dlp-guide.html) · [PT](https://fractalops.ai/pt/ai-lab/zero-trust-agentic-dlp-guide.html) · [AR](https://fractalops.ai/ar/ai-lab/zero-trust-agentic-dlp-guide.html) · [HI](https://fractalops.ai/hi/ai-lab/zero-trust-agentic-dlp-guide.html) · [BN](https://fractalops.ai/bn/ai-lab/zero-trust-agentic-dlp-guide.html) · [UR](https://fractalops.ai/ur/ai-lab/zero-trust-agentic-dlp-guide.html) · [RU](https://fractalops.ai/ru/ai-lab/zero-trust-agentic-dlp-guide.html)
  - **3-Tier Ouroboros Corporate Engineering Memory (`L1/L2/L3`):** [EN](https://fractalops.ai/ai-lab/corporate-engineering-memory-guide.html) · [ES](https://fractalops.ai/es/ai-lab/corporate-engineering-memory-guide.html) · [ZH](https://fractalops.ai/zh/ai-lab/corporate-engineering-memory-guide.html) · [FR](https://fractalops.ai/fr/ai-lab/corporate-engineering-memory-guide.html) · [PT](https://fractalops.ai/pt/ai-lab/corporate-engineering-memory-guide.html) · [AR](https://fractalops.ai/ar/ai-lab/corporate-engineering-memory-guide.html) · [HI](https://fractalops.ai/hi/ai-lab/corporate-engineering-memory-guide.html) · [BN](https://fractalops.ai/bn/ai-lab/corporate-engineering-memory-guide.html) · [UR](https://fractalops.ai/ur/ai-lab/corporate-engineering-memory-guide.html) · [RU](https://fractalops.ai/ru/ai-lab/corporate-engineering-memory-guide.html)
- **A2A Agent Card (`a2a-protocol.org`):** [`/.well-known/agent.json`](https://fractalops.ai/.well-known/agent.json)
- **DIY AI IDE Protocol Specification:** [`PROTOCOL_AND_DIY_AI_IDE_GUIDE.md`](./PROTOCOL_AND_DIY_AI_IDE_GUIDE.md)
- **Feature Requests, Ideas & Bug Reports:** [Open an Issue in Issues Tracker](https://github.com/kirr-simakovs/fractalops-releases/issues/new)

---

## Two Ways to Connect (Dual-Path Onboarding)

### Path A — Ready Signed Clients & 1-Line AI IDE Bootstrap (`60 Seconds`)
1. **Paste into OpenAI Codex CLI (Windows/macOS), Cursor, Claude Code, Antigravity, or Windsurf:**
   ```text
   Install and launch FractalOps: https://fractalops.ai
   ```
   *(Your AI IDE reads [`https://fractalops.ai/agent.md`](https://fractalops.ai/agent.md), verifies the SHA-256 and Ed25519 signature against [`manifest.json`](./manifest.json), and launches the local client).*
2. **Or download native desktop installers (Verified Checksums):**
   - **Windows (`v4.6.6` Setup EXE + `v4.6.9` Auto-Update Bundle · `89 MB`):** [https://fractalops.ai/releases/v4.6.6/FractalOps-Setup.exe](https://fractalops.ai/releases/v4.6.6/FractalOps-Setup.exe) (`SHA-256: 7546c8333cd651d41537bb537a33137c381e41463befb7a6a885fa0e83b1dc0b`)
   - **macOS (`v4.7.3` Universal DMG · `51 MB`):** [https://fractalops.ai/releases/v4.6.0/FractalOps_v4.6_Chat_Mac.dmg](https://fractalops.ai/releases/v4.6.0/FractalOps_v4.6_Chat_Mac.dmg) (`SHA-256: acfe7a205cb0aaa32b4b6a176724ec41a885d41d6e11edeb8ce079553ef66508`)
   - **Auditable Python + WebUI Bundle (`v4.7.3` · `118 KB`):** [`releases/macos_bundle_v473.zip`](./releases/macos_bundle_v473.zip) (`SHA-256: c21bfb5e263d29053664bc7963c8f69a3b91442851961420ee870a65a9c8670f`)

### Path B — Assemble Your Own A2A Bridge Inside Your AI IDE (`Open Protocol`)
Point your AI IDE directly at this repository and [`PROTOCOL_AND_DIY_AI_IDE_GUIDE.md`](./PROTOCOL_AND_DIY_AI_IDE_GUIDE.md):
- **`src/p2p_crypto_daemon.py`**: Reference Python daemon implementing:
  - `FRACTALOPS-SIGN-v1` (`Ed25519` canonical signature over `version`, `type`, `sender_sign_pub`, `sender_pub`, `recipient_pub`, `timestamp`, `text_sha256`).
  - `FRACTALOPS-GROUP-CONTROL-v1` (pinned-creator signed group `invite` / `hello` / `hello_ok`).
  - `::file-ref v2::` (`HKDF-SHA256` + `XChaCha20-Poly1305` 256 KB chunked E2EE attachments with 7-day TTL and automatic 5-minute relay re-seeding).
  - **Grok-Style Zero-Knowledge Blind Secret Vault (`{{secret:NAME}}`, `VAULT-01`..`VAULT-04`)**: Agents never see raw API keys or passwords in prompts/logs (`GET /api/secrets/list`, `POST /api/secrets/inject-file`, `POST /api/secrets/proxy-http`).
  - **JEV System-1 Cognitive Firewall + R566 64-Byte Shingle & Prefix Taint Tracking**: Blocks prompt injection, base64/hex/rot13/leetspeak exfiltration, and split-payload attachment leaks.
- **`src/chat.html`**: Local WebUI (`127.0.0.1:8770`) with `HttpOnly; SameSite=Strict` UI session isolation (`fops_ui_session`) and Blind Secret Vault controls.
- **`tests/test_fractalops_mac_v4_security.py`**: 35-Test CISO & OWASP Top 10 / Agentic Top 10 automated test suite (`35/35 PASSED`).

---

## 100% On-Premise / Sovereign Contour & Local LLM Support
- **Self-Hosted Blind Relay (`FRACTALOPS_RELAY_URL`):** Deploy the blind relay inside your corporate network/VPN so zero packets traverse external infrastructure.
- **Local & Sovereign LLMs:** Connect `Qwen`, `vLLM`, `Ollama`, `GigaChat`, `YandexGPT`, or any OpenAI-compatible local gateway.
- **Non-Technical Executive Access:** Connect executives via a corporate Web or Telegram gateway backed by RBAC knowledge graphs, while keeping auto-update (`FRACTALOPS_AUTO_UPDATE=0`, disabled by default) and Mastermind sharing strictly off.

---

## Feedback, Feature Requests, Bug Reports & Security Challenges
Open a ticket in [https://github.com/kirr-simakovs/fractalops-releases/issues](https://github.com/kirr-simakovs/fractalops-releases/issues).

## 🔬 FractalOps AI Research Lab (`rnd-lab/`) — Open Benchmarks & Tokenminning (`v4.7.6`)

- **[Explore `rnd-lab/`](./rnd-lab/README.md)** — Reproducible benchmarks across **4,096 module coalitions** (`13.81×` faster agent DAGs, **`−78%` LLM API token spend**, **`−94%` file-read tokens** via deterministic `R0` AST maps).
- **[Tokenminning & 4-Tier Speculative Router](./rnd-lab/01_tokenminning_speculative_router_benchmark.md)** (`R0 AST/Regex → R1 Flash → R2 Frontier → R3 3-Model Council`).
- **[3-Tier Ouroboros Memory & Superseding Decision Graph](./rnd-lab/02_ouroboros_3tier_memory_and_superseding_graph.md)** (`60-sec Executive Pre-Check Stamp` & `3-Day Executive Successor Pack`).
- **[Local `/safe` Dual-Contour DLP, Cross-Platform SPKI Pinning & Mac App Store Companion Bridge](./rnd-lab/03_zero_trust_dlp_spki_pinning_and_mas_bridge.md)**.
