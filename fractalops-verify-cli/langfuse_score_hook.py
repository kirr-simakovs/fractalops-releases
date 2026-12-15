#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / MONOSTORAGE CORP d/b/a FractalOps.ai (https://fractalops.ai).
# SPDX-License-Identifier: Apache-2.0
"""Minimal Zero-Egress Langfuse Score Hook for fractalops-verify-cli (v1.2 Council v68 Hardened).

Logs ONLY deterministic Babashka/Lean 4 gate verdicts (BOOLEAN / CATEGORICAL) plus the
SHA-256 hash of the verified artifact to Langfuse `POST /api/public/scores` — NEVER
uploading source code, diffs, prompts, or secrets off-box.

Security Controls (Council v68 Hardened):
- Strict URL hostname parsing (`urlparse`): HTTPS with non-empty hostname, OR cleartext HTTP
  ONLY when `u.hostname in {"localhost", "127.0.0.1", "::1"}` (blocks `http://localhost.evil.com`).
- Fail-closed no-redirect opener (blocks 3xx HTTPS->HTTP credential leakage).
- Fail-closed DLP scan on serialized payload before any network I/O.
- Safe handling of 204 No Content / non-JSON responses.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

ALLOWED_VERDICTS = {"pass": 1, "fail": 0, "timeout": 0}
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
SECRET_LEAK_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|pk-lf-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|"
    r"AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|@gmail\.com)",
    re.I,
)
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise RuntimeError(f"Fail-closed redirect guard blocked HTTP {code} redirect")


def validate_langfuse_host(host: str) -> str:
    clean = host.strip().rstrip("/")
    u = urllib.parse.urlparse(clean)
    hostname = (u.hostname or "").lower()
    if not hostname:
        raise ValueError("Fail-closed transport guard: missing hostname")
    if u.username or u.password:
        raise ValueError("Fail-closed transport guard: embedded URL credentials forbidden")
    if u.scheme == "https":
        return clean
    if u.scheme == "http" and hostname in LOOPBACK_HOSTS:
        return clean
    raise ValueError("Fail-closed transport guard: require https:// or exact loopback (localhost/127.0.0.1/::1)")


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
    host = validate_langfuse_host(os.environ.get("LANGFUSE_HOST", ""))
    pub = os.environ.get("LANGFUSE_PUBLIC_KEY", "")
    sec = os.environ.get("LANGFUSE_SECRET_KEY", "")
    if not (pub and sec):
        raise RuntimeError("Missing LANGFUSE_PUBLIC_KEY / LANGFUSE_SECRET_KEY")
    auth = base64.b64encode(f"{pub}:{sec}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        f"{host}/api/public/scores",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
            "User-Agent": "fractalops-verify-cli/1.2",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=15) as resp:
        raw = resp.read().decode("utf-8", errors="replace").strip()
        body = json.loads(raw) if raw.startswith(("{", "[")) else {"raw": raw[:200]}
        return {"http_status": resp.status, "body": body}


def run_self_test() -> int:
    # 1. Host transport bypass negatives (Council v68 P0)
    for bad_host in ("http://localhost.evil.com", "http://127.0.0.1.nip.io", "http://example.com", "https://user:pass@cloud.langfuse.com"):
        try:
            validate_langfuse_host(bad_host)
            raise AssertionError(f"Failed to block unsafe host: {bad_host}")
        except ValueError:
            pass
    for good_host in ("https://cloud.langfuse.com", "http://localhost:3000", "http://127.0.0.1:3000"):
        assert validate_langfuse_host(good_host) == good_host

    # 2. DLP + dry-run payload verification
    with tempfile.NamedTemporaryFile("w", suffix=".lean", delete=False) as tf:
        tf.write("theorem t : 1 + 1 = 2 := rfl\n")
        tmp = Path(tf.name)
    try:
        p = build_zero_egress_payload(trace_id="tr_ci_test", gate_name="lean4", verdict="pass", artifact_path=tmp)
        assert p["dataType"] == "BOOLEAN" and p["value"] == 1
        assert p["metadata"]["zero_egress_mode"] is True and p["metadata"]["capture_input"] is False
        try:
            build_zero_egress_payload(trace_id="sk-proj-secret12345678", gate_name="lean4", verdict="pass", artifact_path=tmp)
            raise AssertionError("Failed to block secret-like trace_id")
        except RuntimeError:
            pass
    finally:
        tmp.unlink(missing_ok=True)
    print(json.dumps({"ok": True, "self_test": "PASSED", "checks": ["transport_guard", "loopback_exact", "dlp_secret_block", "zero_egress_payload"]}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-Egress Langfuse Score Hook for fractalops-verify-cli")
    ap.add_argument("--self-test", action="store_true", help="Run fail-closed transport and DLP unit tests")
    ap.add_argument("--trace-id", default="")
    ap.add_argument("--gate", default="")
    ap.add_argument("--verdict", default="pass", choices=["pass", "fail", "timeout"])
    ap.add_argument("--artifact", default="")
    ap.add_argument("--observation-id", default="")
    ap.add_argument("--dry-run", action="store_true", help="Validate and print payload without network POST")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if not (args.trace_id and args.gate and args.artifact):
        ap.error("--trace-id, --gate, and --artifact are required unless --self-test is set")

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
