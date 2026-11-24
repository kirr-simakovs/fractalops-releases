# Module 14 (`MCP-DIET-AST-14` · Releases `R165 v2.1` / `R166` / `M159`)

**MCP Tool-Descriptor Diet (`-48.90%` description chars), AST Anti-Mutation & `O_NOFOLLOW` File Guard, Scoped-Token Blast-Radius Reduction, and `12/12` On-Device Vision OCR Layout QA.**

> **Document Scope & Trust Boundary (`read-only engineering brief`):** Published by **FractalOps.ai** (`https://fractalops.ai/ai-lab`) · Author: **Kirr Simakovs** ([LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/) · [GitHub](https://github.com/kirr-simakovs)). Zero downloads required; zero private telemetry, zero customer data, zero local filesystem paths.  
> **Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.**

---

## 1. Executive Summary & Engineering Bottleneck

Modern multi-IDE agent teams (Cursor, Claude Code, Codex, Windsurf, Antigravity) accumulate token overhead and security exposure across four compounding engineering failure modes:

1. **Verbose MCP Tool Descriptors:** Unbounded `MCP_TOOLS` tool descriptions inflate every agent turn across cross-IDE bridges and risk hitting hard bridge wire budgets.
2. **Regex Firewall & Symlink Race Gaps:** Naive regex filters miss Python AST secondary mutations (`AugAssign`, `.append`/`.extend`, `globals()`, `setattr`, subscript/attribute mutations), non-canonical loopback host encodings (`0177.0.0.1`, `2130706433`, `::ffff:127.0.0.1`, trailing-dot `localhost.`), Unicode NFKC ligature case-folding (`"ﬁ" -> "fi"`), and symlink swaps (`TOCTOU`).
3. **Over-Scoped Static Cloud Keys:** Broad multi-tenant org credentials maximize session blast radius (`100/100` internal scope-surface score) if a single autonomous agent session is prompt-injected.
4. **Silent Visual & Document Defects:** Agent-generated investor decks, prepress PDFs, and web layouts pass text-only unit tests while shipping clipped containers, low-contrast text, or raw LaTeX tokens (`\frac`, `$...$`).

**`MCP-DIET-AST-14`** addresses all four bottlenecks with deterministic local checks at `$0` marginal cloud inference cost.

---

## 2. Verified Engineering Metrics (November 2026 · `R165 v2.1` & `R166`)

| Capability Pillar | Measured Baseline | Measured Target (`R165 v2.1 / R166`) | Verification Scope & Caveats |
| :--- | :--- | :--- | :--- |
| **Live `MCP_TOOLS` Descriptor Diet** | `589` chars / tool description | **`301` chars / tool description** (`3,177 B <= 3,500 B` full manifest cap) | **`-48.90%` tool-description characters** per descriptor while preserving monotonic fencing and schema validity |
| **AST Anti-Mutation & `O_NOFOLLOW` File Guard** | Regex string filters | **AST policy guard** + shell-token CLI guard + `O_NOFOLLOW` / `S_ISREG` / `lstat` vs `fstat` inode parity | **`100%` of adversarial corpus cases blocked** in `<2 ms` (continuous migration toward default-deny AST allowlists) |
| **Canonical Loopback Proxy Guard (`LOOPBACK-MITM-13 v2.1`)** | Substring host checks | **Fail-closed `ipaddress` parsing** (explicit `.ipv4_mapped` unwrap) + NFKC lowercase (`"ﬁ" -> "fi"`) + `6.0s` fail-closed cold-Keychain timeout | **Rejects `0177.0.0.1`, `2130706433`, `::ffff:127.0.0.1`, `localhost.`, `127.0.0.1.evil.com`** (`21/21` security regression cases) |
| **Scoped-Token Blast-Radius Firewall** | Broad static multi-tenant tokens (`100/100` scope score) | **Per-entity ephemeral scoped tokens** (`AWS STS` live probe `18.2 ms`) | **`-79%` internal scope-surface score** (`21/100` vs `100/100`); limits cross-account pivot within token TTL |
| **On-Device Vision OCR & Layout Oracle** | Manual visual QA | **DOM clipping gate (`scrollHeight <= clientHeight`) + macOS Vision framework OCR & raster contrast audit** | **`12/12` PDF/slide test suite pass** · sampled **`WCAG AAA` `8.79–15.27`** · `$0` cloud API cost |
| **Rule-to-Hook Compiler & Public Preprint RAG** | Prose-only markdown rules | **`151/151` `yaml.safe_load`-validated skill manifests** compiled into `PreToolUse` AST hooks + `10.24 ms` public preprint cosine RAG (`3,321` arXiv preprints / `69,722` bridges / `244/244` Lean 4.35.0 proofs) | **Deterministic hook enforcement** · zero private corpus upload (public embedding calls carry only public preprint metadata) |

---

## 3. Architecture & Black-Box Invariants

1. **Deterministic Manifest Byte Cap (`<= 3,500 B`):** Every cross-IDE MCP manifest is asserted against a hard `3,500 B` total wire cap (`3,177 B` live) by compacting verbose per-tool prose (`589 -> 301` chars, `-48.90%`).
2. **Layered Static, OS & Network Defenses:**
   - **Code & Shell Layer:** Static Python AST inspection blocks disallowed mutation/reflection primitives (`AugAssign`, `.append`, `.extend`, `globals()`, `setattr`, dynamic imports/evals), while a separate CLI invocation guard enforces `shell=False` and rejects chained shell operators (`&&`, `||`, `;`, `|`).
   - **Filesystem Layer:** Untrusted or shared cross-IDE artifacts are opened with `O_NOFOLLOW` (and `O_NONBLOCK`), asserting `S_ISREG` and matching `(st_dev, st_ino)` between pre-open `os.lstat(path)` and post-open `os.fstat(fd)` to close symlink swap races.
   - **Network & Proxy Layer (`LOOPBACK-MITM-13 v2.1`):** Applies Unicode NFKC + lowercase canonicalization (`"ﬁ" -> "fi"`), strict RFC 3986 host extraction, and fail-closed `ipaddress` parsing (including explicit `.ipv4_mapped` unwrapping so parse errors or `6.0s` cold-Keychain timeouts always deny rather than fall back).
3. **Zero-Egress On-Device Visual QA (`12/12` Suite):** Separates browser-DOM overflow validation (`scrollHeight <= clientHeight`) from local PDF-to-PNG rasterization verified via macOS Vision framework OCR, zero raw-LaTeX checks, and sampled `WCAG AAA` foreground/background contrast (`8.79–15.27`) — zero screenshots leave the workstation.
4. **Strict Public-vs-Private Retrieval Boundary:** Private tenant repositories remain 100% on-device (`AIRGAP-QUARTET-11`). External public embedding calls (`10.24 ms` cosine retrieval) are restricted strictly to public scientific preprints (`3,321` arXiv records, `69,722` graph bridges, `244/244` Lean 4.35.0 constructive proofs) with zero private code or query egress.

---

## 4. US / EU Build-vs-Buy Economics & Modeled Annual Value

Building equivalent MCP manifest governance, layered AST/CLI + `O_NOFOLLOW` security gates, fail-closed canonical loopback proxy guards, `PreToolUse` hook compilation, and on-device Vision OCR visual CI pipelines in-house requires **1 Senior Security/Compiler Engineer + 0.5 Staff Platform Engineer for 5–7 months**:

- **US / EU In-House Build CapEx:** **`$175,000 – $330,000`** (plus `$48,000+/yr` ongoing maintenance).
- **Commercial Subscription Alternative:** Included inside **FractalOps ADE / Enterprise** (`$49/seat/mo` self-serve or `$1,490` team pilot), avoiding in-house build CapEx.
- **Explicit Modeling Assumptions (Modeled, Not Guaranteed):** Direct MCP descriptor token savings assume `~750` saved prompt tokens/turn × `100` turns/engineer-day × `240` working days/yr at standard frontier list rates (`~$50–$90/engineer/yr` direct API savings before prompt caching); the primary economic driver is **modeled prevented security/visual-QA rework** (`~4 hours/engineer/month` at `$100/hr` blended engineering cost = `$4,800/engineer/yr`).

| Engineering Team Size | Modeled Direct MCP Prompt Savings (Annualized) | Modeled Prevented Security / Visual Rework (Annualized) | Total Modeled Annualized Ops Value | Payback vs `$49/seat/mo` Buy Tier |
| :--- | :--- | :--- | :--- | :--- |
| **5 Engineers** | `$300 – $450 / yr` | `$24,000 / yr` | **`~$24,350 / yr`** | `< 2 months` (vs `$2,940/yr` Buy) |
| **15 Engineers** | `$900 – $1,350 / yr` | `$72,000 / yr` | **`~$73,100 / yr`** | `< 2 months` (vs `$8,820/yr` Buy) |
| **50 Engineers** | `$3,000 – $4,500 / yr` | `$240,000 / yr` | **`~$243,750 / yr`** | `< 2 months` (vs `$29,400/yr` Buy) |
| **200 Engineers** | `$12,000 – $18,000 / yr` | `$960,000 / yr` | **`~$975,000 / yr`** | `< 2 months` (vs `$117,600/yr` Buy) |

---

## 5. Related Modules & Verification Links

- **Interactive Web Hub & ROI Calculator:** [`https://fractalops.ai/ai-lab`](https://fractalops.ai/ai-lab)
- **Machine-Readable Agent Spec:** [`https://fractalops.ai/ai-lab.md`](https://fractalops.ai/ai-lab.md)
- **Related Briefs:** [`03_zero_trust_dlp_spki_pinning_and_mas_bridge.md`](./03_zero_trust_dlp_spki_pinning_and_mas_bridge.md) · [`04_cross_ide_a2a_federation_and_visual_spec_compiler.md`](./04_cross_ide_a2a_federation_and_visual_spec_compiler.md) · [`06_autonomous_ci_triage_and_self_healing_build_loops.md`](./06_autonomous_ci_triage_and_self_healing_build_loops.md)
