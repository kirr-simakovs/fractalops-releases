# `fractalops-read-only-mcp` (Apache-2.0 · v0.1.0)

Zero-dependency, **pure `stdio`-only** read-only Model Context Protocol (MCP) wrapper over public, static `GET`-only JSON catalogs on `fractalops.ai` (`search_roles`, `search_grants`, `search_partnerships`).

> **Honest Pre-Release Scope (Council v61 Hardened):**
> - **Pure `stdio` transport ONLY** (`node src/cli.mjs`) — opens **zero listening network sockets**, eliminating local HTTP DNS-rebinding attack surfaces by design.
> - Exposes **ONLY 3 read-only tools** (`search_roles`, `search_grants`, `search_partnerships`) with zero mutating capabilities, zero telemetry, zero API keys, and zero signup.
> - **Publication Prerequisites:** Before running `mcp-publisher publish`, (1) reconcile single copyright/npm package ownership (`MONOSTORAGE CORP` vs Individual), (2) publish `@kirr-simakovs/fractalops-read-only-mcp` with matching `"mcpName"` via npm Trusted Publishing OIDC, and (3) pass `mcp-publisher validate` in the gated `mcp-release` GitHub Environment.

## Built-In Security Invariants
1. **Strict Lifecycle & JSON-RPC 2.0 Conformance:** Enforces `initialize` protocol version negotiation (`2025-03-26` / `2024-11-05`) before tool calls (`-32002`) and guarantees zero responses on notifications (messages without `id`).
2. **Bounded Memory & Pagination (`1..50`):** Caps upstream fetches at `2 MiB` / `5,000` records, precomputes lowercase search text at cache-fill time, enforces a fixed output-key allowlist, and clamps page sizes to `<= 50` rows.
3. **Universal Tag-Breakout Escaping:** Escapes every `<` and `>` inside serialized catalog JSON to `\u003c` / `\u003e`, strips ASCII control characters, and fences every tool response in `<untrusted_external_catalog_data>` (noting that fencing is defense-in-depth, never a substitute for host-side privilege separation).

## Quick Local Run & Verification
```bash
node test/verify_mcp_wrapper.mjs
node src/cli.mjs
```

## License & Attribution
Apache License 2.0 — Copyright (c) 2026 Kirr Simakovs / MONOSTORAGE CORP (reconcile final single copyright holder prior to public npm/registry publish).
