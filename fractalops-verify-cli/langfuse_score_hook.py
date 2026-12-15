#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / MONOSTORAGE CORP d/b/a FractalOps.ai (https://fractalops.ai).
# SPDX-License-Identifier: Apache-2.0
"""Minimal Zero-Egress Langfuse Score Hook for fractalops-verify-cli.

Logs ONLY deterministic Babashka/Lean 4 gate verdicts (BOOLEAN / CATEGORICAL) plus the
SHA-256 hash of the verified artifact to Langfuse `POST /api/public/scores` — NEVER
uploading source code, diffs, prompts, or secrets off-box.

Usage:
  python3 langfuse_score_hook.py --trace-id tr_123 --gate lean4_invariants \
      --verdict pass --artifact Invariants.lean --dry-run

Environment variables (for live POST, omit with --dry-run):
  LANGFUSE_HOST         e.g. https://cloud.langfuse.com or http://localhost:3000
  LANGFUSE_PUBLIC_KEY   pk-lf-...
  LANGFUSE_SECRET_KEY   sk-lf-...
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import urllib.request
from pathlib import Path

ALLOWED_VERDICTS = {"pass": 1, "fail": 0, "timeout": 0}
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
SECRET_LEAK_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|pk-lf-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|"
    r"AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|@gmail\.com)",
    re.I,
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_zero_egress_payload(
    *,
    trace_id: str,
    gate_name: str,
    verdict: str,
    artifact_path: Path,
    observation_id: str = "",
) -> dict:
    if not SAFE_ID_RE.match(trace_id):
        raise ValueError("Invalid trace_id format")
    if not SAFE_ID_RE.match(gate_name):
        raise ValueError("Invalid gate_name format")
    v_norm = verdict.strip().lower()
    if v_norm not in ALLOWED_VERDICTS:
        raise ValueError(f"Unsupported verdict: {verdict} (expected pass|fail|timeout)")
    if not artifact_path.is_file():
        raise FileNotFoundError(f"Artifact not found: {artifact_path}")

    digest = sha256_file(artifact_path)
    payload = {
        "traceId": trace_id,
        "name": f"fractalops.gate.{gate_name}",
        "dataType": "CATEGORICAL" if v_norm == "timeout" else "BOOLEAN",
        "value": v_norm if v_norm == "timeout" else ALLOWED_VERDICTS[v_norm],
        "comment": f"Zero-egress deterministic gate verdict ({v_norm}); no source code exported.",
        "metadata": {
            "artifact_basename": artifact_path.name,
            "artifact_sha256": digest,
            "verdict_categorical": v_norm,
            "zero_egress_mode": True,
            "capture_input": False,
            "capture_output": False,
        },
    }
    if observation_id:
        if not SAFE_ID_RE.match(observation_id):
            raise ValueError("Invalid observation_id format")
        payload["observationId"] = observation_id

    serialized = json.dumps(payload, sort_keys=True)
    if SECRET_LEAK_RE.search(serialized):
        raise RuntimeError("Fail-closed DLP block: payload contains forbidden secret/PII pattern")
    return payload


def post_score(payload: dict) -> dict:
    host = os.environ.get("LANGFUSE_HOST", "").rstrip("/")
    pub = os.environ.get("LANGFUSE_PUBLIC_KEY", "")
    sec = os.environ.get("LANGFUSE_SECRET_KEY", "")
    if not (host and pub and sec):
        raise RuntimeError("Missing LANGFUSE_HOST / LANGFUSE_PUBLIC_KEY / LANGFUSE_SECRET_KEY")
    if not (host.startswith("https://") or host.startswith("http://127.0.0.1") or host.startswith("http://localhost")):
        raise ValueError("Fail-closed transport guard: use https:// or loopback http://localhost")
    auth = base64.b64encode(f"{pub}:{sec}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        f"{host}/api/public/scores",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
            "User-Agent": "fractalops-verify-cli/1.1",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return {"http_status": resp.status, "body": json.loads(resp.read().decode("utf-8"))}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-Egress Langfuse Score Hook for fractalops-verify-cli")
    ap.add_argument("--trace-id", required=True)
    ap.add_argument("--gate", required=True)
    ap.add_argument("--verdict", required=True, choices=["pass", "fail", "timeout"])
    ap.add_argument("--artifact", required=True)
    ap.add_argument("--observation-id", default="")
    ap.add_argument("--dry-run", action="store_true", help="Validate and print payload without network POST")
    args = ap.parse_args(argv)

    payload = build_zero_egress_payload(
        trace_id=args.trace_id,
        gate_name=args.gate,
        verdict=args.verdict,
        artifact_path=Path(args.artifact),
        observation_id=args.observation_id,
    )
    if args.dry_run:
        print(json.dumps({"ok": True, "mode": "dry_run", "payload": payload}, indent=2))
        return 0

    res = post_score(payload)
    print(json.dumps({"ok": True, "mode": "live", "response": res}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
