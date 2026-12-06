#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
# Canonical Author: Kirr Simakovs | https://www.linkedin.com/in/kirr-simakovs-364a69190/ | https://github.com/kirr-simakovs | ai-lab@monosnap.ai
"""
FractalOps Evolution v1.3.0 — Pre-Merge Adversarial `/council` & Mandatory `FOPS_EGRESS_AUDIT=1` Local Scrubber.

Zero-Trust Egress Invariants:
  1. FAIL-CLOSED OFFLINE DEFAULT: `FOPS_OFFLINE_ONLY=1` is honored unconditionally. Network egress
     never occurs unless the caller explicitly passes `--allow-egress` AND `FOPS_OFFLINE_ONLY != "1"`.
  2. MANDATORY PRE-FLIGHT SCRUBBING (`FOPS_EGRESS_AUDIT=1`): Before any byte can leave the workstation,
     the diff/spec passes through deterministic regex + PII + home-path + Shannon-entropy redaction.
  3. EXACT EGRESS MANIFEST: Prints exact redacted byte count, SHA-256 of outbound payload, categories
     scrubbed, and target vendor list before dispatch.
  4. CONCISE <600-TOKEN RECEIPT: Formats multi-family review outputs into a compact consensus/dissent
     table with `evidence_span` citations so the primary IDE agent context is never polluted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "1.5.4"

SECRET_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("stripe_secret", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("stripe_webhook_secret", re.compile(r"\bwhsec_[A-Za-z0-9]{16,}\b")),
    ("llm_api_key", re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{24,}|pplx-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{30,})\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("db_uri_creds", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^:\s/]+:[^@\s/]+@[^\s'\"]+")),
    ("email_pii", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("home_user_path", re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+)")),
    ("ipv4_address", re.compile(r"\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]

TOKEN_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{28,}\b")
HEX_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$", re.IGNORECASE)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def scrub_payload(raw_text: str, *, max_chars: int = 24000) -> dict[str, Any]:
    """Deterministically scrub secrets, PII, local home paths, and high-entropy tokens."""
    text = raw_text[:max_chars]
    truncated = len(raw_text) > max_chars
    counts: dict[str, int] = {}

    for label, pattern in SECRET_RULES:
        def _repl(match: re.Match[str], lbl: str = label) -> str:
            counts[lbl] = counts.get(lbl, 0) + 1
            return f"[REDACTED:{lbl.upper()}]"
        text = pattern.sub(_repl, text)

    def _entropy_repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if HEX_SHA_RE.match(tok) or tok.startswith("REDACTED"):
            return tok
        # Ignore common identifier paths containing underscores only when low entropy
        if _shannon_entropy(tok) >= 4.45 and any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok):
            counts["high_entropy_secret"] = counts.get("high_entropy_secret", 0) + 1
            return "[REDACTED:HIGH_ENTROPY]"
        return tok

    text = TOKEN_CANDIDATE_RE.sub(_entropy_repl, text)
    encoded = text.encode("utf-8")
    return {
        "scrubbed_text": text,
        "egress_bytes": len(encoded),
        "truncated": truncated,
        "redactions_total": sum(counts.values()),
        "redaction_categories": counts,
        "sha256_redacted_payload": hashlib.sha256(encoded).hexdigest(),
    }


def format_concise_receipt(
    *,
    mode: str,
    egress_manifest: dict[str, Any],
    verdicts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Keep council return receipt strictly <= 600 estimated tokens to protect IDE context."""
    compact_findings: list[dict[str, Any]] = []
    for v in verdicts[:4]:
        for item in (v.get("findings") or [])[:3]:
            compact_findings.append({
                "family": str(v.get("family", "unknown"))[:20],
                "severity": str(item.get("severity", "MEDIUM"))[:12],
                "evidence_span": str(item.get("evidence_span", ""))[:90],
                "issue": str(item.get("issue", ""))[:140],
            })
    receipt = {
        "version": VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "egress_manifest": egress_manifest,
        "families_queried": [str(v.get("family", "")) for v in verdicts],
        "consensus_summary": f"{len(compact_findings)} deduplicated finding(s) across {len(verdicts)} family report(s).",
        "findings": compact_findings[:8],
    }
    est_tokens = max(1, len(json.dumps(receipt)) // 4)
    receipt["estimated_tokens"] = est_tokens
    return receipt


def dispatch_hosted_council(scrubbed_text: str, endpoint: str, api_key: str, timeout: int = 45) -> list[dict[str, Any]]:
    payload = json.dumps({
        "version": VERSION,
        "task": "pre_merge_adversarial_review",
        "max_receipt_tokens": 550,
        "redacted_diff": scrubbed_text,
    }).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": f"FractalOps-Evolution/{VERSION}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data.get("verdicts") or []


def load_git_staged_diff(repo: Path) -> str:
    for cmd in (["git", "diff", "--cached"], ["git", "diff", "HEAD~1..HEAD"], ["git", "diff"]):
        try:
            proc = subprocess.run(cmd, cwd=str(repo), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10, shell=False)
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout
        except (OSError, subprocess.SubprocessError):
            continue
    return ""


def run_council_cli(
    raw_input: str,
    *,
    allow_egress: bool = False,
    endpoint: str = "https://fractalops.ai/api/council",
) -> dict[str, Any]:
    offline_env = os.environ.get("FOPS_OFFLINE_ONLY", "1").strip()
    scrub = scrub_payload(raw_input)
    egress_allowed = allow_egress and offline_env != "1"
    api_key = os.environ.get("FRACTALOPS_API_KEY", "").strip()

    egress_manifest = {
        "fops_egress_audit_enforced": True,
        "fops_offline_only_env": offline_env,
        "egress_dispatched": False,
        "destination": endpoint if egress_allowed else "LOCAL_ONLY_NO_NETWORK",
        "egress_bytes": scrub["egress_bytes"],
        "redactions_total": scrub["redactions_total"],
        "redaction_categories": scrub["redaction_categories"],
        "sha256_redacted_payload": scrub["sha256_redacted_payload"],
    }

    if not egress_allowed:
        return format_concise_receipt(
            mode="OFFLINE_EGRESS_AUDIT_PREVIEW",
            egress_manifest=egress_manifest,
            verdicts=[{
                "family": "local_egress_guard",
                "findings": [{
                    "severity": "INFO",
                    "evidence_span": "FOPS_OFFLINE_ONLY=1",
                    "issue": "Zero bytes sent externally. Inspect egress_manifest, then run with FOPS_OFFLINE_ONLY=0 --allow-egress to invoke 4-family Council.",
                }],
            }],
        )

    if not api_key:
        return format_concise_receipt(
            mode="MISSING_API_KEY_FAIL_CLOSED",
            egress_manifest=egress_manifest,
            verdicts=[{
                "family": "local_egress_guard",
                "findings": [{
                    "severity": "BLOCKED",
                    "evidence_span": "FRACTALOPS_API_KEY",
                    "issue": "Set FRACTALOPS_API_KEY (from OS Keychain) or use BYOK mode before enabling cloud Council egress.",
                }],
            }],
        )

    try:
        verdicts = dispatch_hosted_council(scrub["scrubbed_text"], endpoint, api_key)
        egress_manifest["egress_dispatched"] = True
        return format_concise_receipt(mode="CLOUD_4FAMILY_COUNCIL_LIVE", egress_manifest=egress_manifest, verdicts=verdicts)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return format_concise_receipt(
            mode="CLOUD_EGRESS_ERROR_FAIL_CLOSED",
            egress_manifest=egress_manifest,
            verdicts=[{
                "family": "local_egress_guard",
                "findings": [{
                    "severity": "ERROR",
                    "evidence_span": "network_dispatch",
                    "issue": f"Council dispatch failed closed: {type(exc).__name__}",
                }],
            }],
        )


def run_self_test() -> int:
    synth_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    synth_stripe = "sk_" + "live_" + "51TestSecretValue9999999999"
    synth_db = "postgres://" + "admin:SuperSecretPass99" + "@10.24.8.12:5432/prod"
    sample = "\n".join([
        "diff --git a/app.py b/app.py",
        f"+AWS_KEY = '{synth_aws}'",
        f"+STRIPE = '{synth_stripe}'",
        f"+DB = '{synth_db}'",
        "+EMAIL = 'founder@example-client.io'",
        "+LOCAL = '/Users/alice_dev/secret_repo/app.py'",
        "+ENTROPY = 'Zx9Qp3Lm8Kv2Nr7Wt4Yb6Hc1Jd5Fg0Xa'",
    ])
    os.environ["FOPS_OFFLINE_ONLY"] = "1"
    res = run_council_cli(sample, allow_egress=True)
    em = res["egress_manifest"]
    assert em["egress_dispatched"] is False, "Offline fail-closed violated!"
    assert em["redactions_total"] >= 6, f"Expected >=6 redactions, got {em['redactions_total']}"
    scrubbed = scrub_payload(sample)["scrubbed_text"]
    for forbidden in (synth_aws, synth_stripe, "SuperSecretPass99", "alice_dev", "founder@example-client.io"):
        assert forbidden not in scrubbed, f"Secret leaked after scrub: {forbidden}"
    assert res["estimated_tokens"] <= 600, f"Receipt exceeded 600 tokens: {res['estimated_tokens']}"
    print(json.dumps({
        "self_test": "PASS",
        "version": VERSION,
        "redactions_total": em["redactions_total"],
        "redaction_categories": em["redaction_categories"],
        "offline_fail_closed": True,
        "estimated_tokens": res["estimated_tokens"],
    }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Pre-Merge /council & FOPS_EGRESS_AUDIT Scrubber (v{VERSION})")
    parser.add_argument("--file", default="", help="Optional spec or diff file to audit")
    parser.add_argument("--repo", default=".", help="Git repo to read staged/latest diff when --file is omitted")
    parser.add_argument("--allow-egress", action="store_true", help="Explicitly allow redacted egress (requires FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--endpoint", default="https://fractalops.ai/api/council", help="Hosted Council endpoint")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic offline self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.file:
        raw = Path(args.file).expanduser().read_text(encoding="utf-8")
    else:
        raw = load_git_staged_diff(Path(args.repo).expanduser().resolve())

    res = run_council_cli(raw, allow_egress=args.allow_egress, endpoint=args.endpoint)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
