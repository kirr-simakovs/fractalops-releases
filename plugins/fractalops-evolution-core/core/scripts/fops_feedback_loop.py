#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
# Canonical Author: Kirr Simakovs | https://www.linkedin.com/in/kirr-simakovs-364a69190/ | https://github.com/kirr-simakovs | ai-lab@monosnap.ai
"""
FractalOps Evolution v1.3.0 — Data-Driven Evolution & A2A CustDev Feedback Loop (`fops_feedback_loop.py`).

Strictly local, zero-PII append-only JSONL telemetry ledger stored outside cloud-synced folders
(OS app support dir or `FOPS_DATA_DIR`). Runs every ingested friction signal (from A2A CustDev,
delivery audits, or IDE sessions) through `fops_egress_council.scrub_payload()` BEFORE persisting,
then synthesizes prioritized Data-Driven Evolution hypotheses ranked by frequency x severity.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fops_egress_council import scrub_payload

VERSION = "1.3.2"
SEVERITY_WEIGHT = {"CRITICAL": 4.0, "HIGH": 3.0, "MEDIUM": 2.0, "LOW": 1.0, "INFO": 0.5}


def default_ledger_path() -> Path:
    override = os.environ.get("FOPS_DATA_DIR", "").strip()
    if override:
        return Path(override).expanduser() / "evolution_feedback.jsonl"
    sys_name = platform.system()
    if sys_name == "Darwin":
        return Path.home() / "Library" / "Application Support" / "FractalOps" / "evolution_feedback.jsonl"
    if sys_name == "Windows":
        base = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        return Path(base) / "FractalOps" / "evolution_feedback.jsonl"
    return Path.home() / ".local" / "share" / "fractalops" / "evolution_feedback.jsonl"


def _fsync_append(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (line + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def ingest_signal(
    *,
    category: str,
    severity: str,
    summary: str,
    source: str = "a2a_custdev",
    ide: str = "multi",
    ledger_path: Path | None = None,
) -> dict[str, Any]:
    target = ledger_path or default_ledger_path()
    sev = severity.upper() if severity.upper() in SEVERITY_WEIGHT else "MEDIUM"
    cat = "".join(c for c in category.upper() if c.isalnum() or c in ("_", "-"))[:48] or "GENERAL_FRICTION"
    scrub = scrub_payload(summary, max_chars=600)
    clean_summary = scrub["scrubbed_text"].strip()
    fingerprint = hashlib.sha256(f"{cat}|{sev}|{clean_summary.lower()}".encode("utf-8")).hexdigest()[:16]

    record = {
        "schema": "fops_evolution_signal_v1",
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "fingerprint": fingerprint,
        "source": source[:32],
        "ide": ide[:24],
        "category": cat,
        "severity": sev,
        "redactions_applied": scrub["redactions_total"],
        "summary": clean_summary,
    }
    _fsync_append(target, json.dumps(record, ensure_ascii=False))
    return record


def build_evolution_digest(ledger_path: Path | None = None) -> dict[str, Any]:
    target = ledger_path or default_ledger_path()
    if not target.is_file():
        return {"version": VERSION, "total_signals": 0, "unique_signals": 0, "prioritized_hypotheses": []}

    seen_fp: set[str] = set()
    by_cat: dict[str, dict[str, Any]] = defaultdict(lambda: {"count": 0, "score": 0.0, "samples": [], "ides": set()})
    total = 0

    for raw in target.read_text(encoding="utf-8").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        total += 1
        fp = str(rec.get("fingerprint", ""))
        is_new = fp not in seen_fp
        if fp:
            seen_fp.add(fp)
        cat = str(rec.get("category", "GENERAL_FRICTION"))
        sev = str(rec.get("severity", "MEDIUM")).upper()
        bucket = by_cat[cat]
        bucket["count"] += 1
        bucket["score"] += SEVERITY_WEIGHT.get(sev, 1.5) * (1.0 if is_new else 0.5)
        bucket["ides"].add(str(rec.get("ide", "multi")))
        if len(bucket["samples"]) < 3 and rec.get("summary"):
            bucket["samples"].append(str(rec["summary"])[:120])

    ranked = [
        {
            "category": cat,
            "priority_score": round(info["score"], 2),
            "signal_count": info["count"],
            "ides_affected": sorted(info["ides"]),
            "sample_evidence": info["samples"],
        }
        for cat, info in sorted(by_cat.items(), key=lambda kv: kv[1]["score"], reverse=True)
    ]

    return {
        "version": VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "zero_pii_sanitized": True,
        "total_signals": total,
        "unique_signals": len(seen_fp),
        "prioritized_hypotheses": ranked[:10],
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="fops_feedback_test_") as tmp:
        ledger = Path(tmp) / "evolution_feedback.jsonl"
        r1 = ingest_signal(
            category="ZOMBIE_PR_QUEUE",
            severity="CRITICAL",
            summary="User alice@client.com hit 25 open PRs on /Users/alice/app billing module",
            source="a2a_custdev",
            ide="claude-code",
            ledger_path=ledger,
        )
        r2 = ingest_signal(
            category="HALF_DEPLOY_DRIFT",
            severity="HIGH",
            summary="Web deployed without worker rebuild causing silent schema mismatch",
            source="delivery_audit",
            ide="grok-builder",
            ledger_path=ledger,
        )
        assert r1["redactions_applied"] >= 2, "PII not scrubbed before local persistence!"
        assert "alice@client.com" not in r1["summary"] and "/Users/alice" not in r1["summary"]
        dig = build_evolution_digest(ledger)
        assert dig["total_signals"] == 2 and dig["prioritized_hypotheses"][0]["category"] == "ZOMBIE_PR_QUEUE"
        assert r2["category"] == "HALF_DEPLOY_DRIFT"
        print(json.dumps({
            "self_test": "PASS",
            "version": VERSION,
            "total_signals": dig["total_signals"],
            "top_hypothesis": dig["prioritized_hypotheses"][0]["category"],
            "pii_redactions_applied": r1["redactions_applied"],
        }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Data-Driven Evolution Feedback Loop (v{VERSION})")
    parser.add_argument("--ingest", action="store_true", help="Ingest a single scrubbed signal")
    parser.add_argument("--category", default="GENERAL_FRICTION")
    parser.add_argument("--severity", default="MEDIUM")
    parser.add_argument("--summary", default="")
    parser.add_argument("--source", default="a2a_custdev")
    parser.add_argument("--ide", default="multi")
    parser.add_argument("--digest", action="store_true", help="Output ranked evolution backlog")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic offline self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.ingest and args.summary:
        rec = ingest_signal(category=args.category, severity=args.severity, summary=args.summary, source=args.source, ide=args.ide)
        print(json.dumps(rec, indent=2, ensure_ascii=False))
        return 0
    print(json.dumps(build_evolution_digest(), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
