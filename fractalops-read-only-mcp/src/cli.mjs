#!/usr/bin/env node
// Copyright (c) 2026 Kirr Simakovs / MONOSTORAGE CORP d/b/a FractalOps.ai (https://fractalops.ai). All Rights Reserved.
// Apache-2.0 — Pure stdio-only JSON-RPC 2.0 runner for fractalops-read-only-mcp (zero listening network sockets).

import readline from "node:readline";
import { createMcpHandler } from "./server.mjs";

const handler = createMcpHandler();
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    process.stdout.write(
      JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n"
    );
    return;
  }
  const resp = await handler.handleJsonRpc(parsed);
  if (resp !== null) {
    process.stdout.write(JSON.stringify(resp) + "\n");
  }
});
