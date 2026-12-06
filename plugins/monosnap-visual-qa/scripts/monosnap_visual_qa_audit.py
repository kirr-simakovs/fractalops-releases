#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / Monosnap.ai (https://monosnap.ai) & FractalOps.ai (https://fractalops.ai). All Rights Reserved.
"""
Monosnap Visual QA & Zero-Trust Screenshot DLP Auditor (`monosnap_visual_qa_audit.py`).
- Python 3.9+ standard library ONLY (zero third-party runtime dependencies, zero network egress).
- Audits PNG/JPEG screenshots, SVGs, HTML decks, or capture folders BEFORE attaching to GitHub Issues/PRs or cloud agents:
  1. Detects & atomically strips PNG `eXIf`/`tEXt`/`iTXt`/`zTXt` metadata leaks (usernames, local paths, GPS/camera/software tags).
  2. Detects exposed API secrets, bearer tokens, private keys, JWTs, and local home-directory paths in SVG/HTML/text artifacts.
  3. Parses PNG `IHDR` dimensions purely in stdlib `struct` (Retina 2x / aspect-ratio / file-size budget checks).
  4. Emits a token-optimized Visual Bug Context Pack (`--bug-pack`) for Claude Code / OpenAI Codex without raw base64 bloat.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any

VERSION = "2.30.1"
PNG_SIG = b"\x89PNG\r\n\x1a\n"
# Strict allowlist of critical/safe display chunks (drops eXIf, tEXt, zTXt, iTXt, tIME, pHYs, iCCP & private chunks)
SAFE_PNG_CHUNKS = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"sRGB"}
MAX_PNG_BYTES = 25 * 1024 * 1024  # 25 MB DoS cap
TEXT_EXTS = {".svg", ".html", ".htm", ".css", ".json", ".md", ".txt", ".log", ".xml"}
IMAGE_EXTS = {".png", ".jpg", ".jpeg"}

SECRET_PATTERNS = [
    ("STRIPE_LIVE_KEY", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{12,}\b")),
    ("STRIPE_WEBHOOK_SECRET", re.compile(r"\bwhsec_[A-Za-z0-9]{12,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b")),
    ("LOCAL_USER_HOME_PATH", re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|C:\\\\Users\\\\[A-Za-z0-9._-]+\\\\)")),
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def inspect_png(path: Path) -> dict[str, Any]:
    if path.stat().st_size > MAX_PNG_BYTES:
        return {"valid_png": False, "error": "file_exceeds_25mb_cap", "safe_to_upload": False}
    raw = path.read_bytes()
    if not raw.startswith(PNG_SIG) or len(raw) < 33:
        return {"valid_png": False, "error": "invalid_png_signature", "safe_to_upload": False}
    width = 0
    height = 0
    pos = 8
    meta_chunks: list[dict[str, Any]] = []
    secret_hits: list[str] = []
    seen_iend = False
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos:pos + 4])[0]
        if length > len(raw) - pos - 12:
            return {"valid_png": False, "error": "truncated_or_oversized_chunk_length", "safe_to_upload": False}
        ctype = raw[pos + 4:pos + 8]
        data = raw[pos + 8:pos + 8 + length]
        stored_crc = struct.unpack(">I", raw[pos + 8 + length:pos + 12 + length])[0]
        calc_crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        if stored_crc != calc_crc:
            return {"valid_png": False, "error": "png_chunk_crc_mismatch", "safe_to_upload": False}
        pos += 12 + length
        if ctype == b"IHDR" and len(data) >= 8:
            width, height = struct.unpack(">II", data[:8])
        elif ctype == b"IEND":
            seen_iend = True
            break
        elif ctype not in SAFE_PNG_CHUNKS:
            txt = data.decode("latin1", errors="ignore")
            meta_chunks.append({"chunk": ctype.decode("ascii", errors="ignore"), "bytes": len(data)})
            for label, pat in SECRET_PATTERNS:
                if pat.search(txt) and label not in secret_hits:
                    secret_hits.append(label)
    if not seen_iend:
        return {"valid_png": False, "error": "missing_iend_chunk", "safe_to_upload": False}
    size_kb = round(len(raw) / 1024.0, 1)
    aspect = round(width / height, 3) if height else 0.0
    warnings = []
    if meta_chunks:
        warnings.append("PNG_METADATA_CHUNKS_PRESENT")
    if size_kb > 2048.0:
        warnings.append("FILE_SIZE_OVER_2MB_BUDGET")
    if width > 0 and width < 800:
        warnings.append("LOW_RES_BELOW_800PX")
    return {
        "valid_png": True,
        "width": width,
        "height": height,
        "aspect_ratio": aspect,
        "retina_likely": width >= 1920,
        "size_kb": size_kb,
        "sha256": _sha256_bytes(raw),
        "metadata_chunks_count": len(meta_chunks),
        "metadata_chunks": meta_chunks,
        "secret_pattern_hits": secret_hits,
        "warnings": warnings,
        "safe_to_upload": len(meta_chunks) == 0 and len(secret_hits) == 0,
    }


def strip_png_metadata(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        return {"ok": False, "error": "refusing_symlink_or_missing_file"}
    if path.stat().st_size > MAX_PNG_BYTES:
        return {"ok": False, "error": "file_exceeds_25mb_cap"}
    raw = path.read_bytes()
    if not raw.startswith(PNG_SIG):
        return {"ok": False, "error": "not_a_png"}
    pos = 8
    out = bytearray(PNG_SIG)
    removed = 0
    seen_iend = False
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos:pos + 4])[0]
        if length > len(raw) - pos - 12:
            return {"ok": False, "error": "truncated_or_oversized_chunk_length"}
        ctype = raw[pos + 4:pos + 8]
        data = raw[pos + 8:pos + 8 + length]
        stored_crc = struct.unpack(">I", raw[pos + 8 + length:pos + 12 + length])[0]
        if stored_crc != (zlib.crc32(ctype + data) & 0xFFFFFFFF):
            return {"ok": False, "error": "png_chunk_crc_mismatch"}
        chunk_end = pos + 12 + length
        if ctype in SAFE_PNG_CHUNKS:
            out.extend(raw[pos:chunk_end])
        else:
            removed += 1
        pos = chunk_end
        if ctype == b"IEND":
            seen_iend = True
            break
    if not seen_iend:
        return {"ok": False, "error": "missing_iend_chunk"}
    if removed == 0:
        return {"ok": True, "path": str(path), "chunks_removed": 0, "bytes_saved": 0, "sha256": _sha256_bytes(raw)}
    fd, tmp_name = tempfile.mkstemp(prefix=".ms_vqa_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(out)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return {
        "ok": True,
        "path": str(path),
        "chunks_removed": removed,
        "bytes_saved": len(raw) - len(out),
        "sha256": _sha256_bytes(bytes(out)),
    }


def audit_text_visual_artifact(path: Path) -> dict[str, Any]:
    txt = path.read_text(encoding="utf-8", errors="replace")
    hits = []
    for label, pat in SECRET_PATTERNS:
        found = pat.findall(txt)
        if found:
            hits.append({"type": label, "count": len(found)})
    overflow_hints = len(re.findall(r"overflow\s*:\s*hidden", txt, re.IGNORECASE))
    return {
        "kind": "text_visual_artifact",
        "ext": path.suffix.lower(),
        "bytes": path.stat().st_size,
        "sha256": _sha256_bytes(txt.encode("utf-8")),
        "secret_hits": hits,
        "overflow_hidden_rules": overflow_hints,
        "safe_to_upload": len(hits) == 0,
    }


def audit_target(target: Path, *, max_files: int = 50) -> dict[str, Any]:
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*")
        if p.is_file() and not p.is_symlink() and p.suffix.lower() in (IMAGE_EXTS | TEXT_EXTS)
    )[:max_files]
    results = []
    unsafe = 0
    for p in files:
        ext = p.suffix.lower()
        if ext == ".png":
            info = inspect_png(p)
        elif ext in (".jpg", ".jpeg"):
            raw = p.read_bytes()
            has_exif = b"Exif\x00\x00" in raw[:65536]
            info = {"kind": "jpeg", "size_kb": round(len(raw) / 1024.0, 1), "exif_detected": has_exif, "safe_to_upload": not has_exif}
        else:
            info = audit_text_visual_artifact(p)
        if not info.get("safe_to_upload", False):
            unsafe += 1
        results.append({"file": p.name, "path": str(p), **info})
    return {
        "schema_version": "monosnap_visual_qa_v2.30",
        "version": VERSION,
        "offline_only": True,
        "files_audited": len(results),
        "unsafe_files_count": unsafe,
        "all_safe_to_upload": unsafe == 0,
        "artifacts": results,
    }


def build_ai_bug_pack(target: Path, title: str = "Visual QA Bug Pack") -> dict[str, Any]:
    rep = audit_target(target)
    lines = [
        f"# {title} (Token-Optimized Monosnap Visual QA Pack)",
        f"- **Artifacts Audited:** `{rep['files_audited']}` | **Safe To Upload:** `{rep['all_safe_to_upload']}`",
        "- **Rule:** Never paste raw base64 image payloads into always-on context; reference verified local paths below.",
        "",
        "| File | Type / Dimensions | Size (KB) | Metadata / DLP Status | SHA-256 (12) |",
        "|---|---|---:|---|---|",
    ]
    for a in rep["artifacts"]:
        dim = f"{a.get('width', '?')}x{a.get('height', '?')}" if a.get("valid_png") else a.get("kind", a.get("ext", "?"))
        size_kb = a.get("size_kb", round(float(a.get("bytes", 0)) / 1024.0, 1))
        status = "CLEAN" if a.get("safe_to_upload") else "BLOCKED_DLP_OR_METADATA"
        sha12 = str(a.get("sha256", ""))[:12]
        lines.append(f"| `{a['file']}` | `{dim}` | `{size_kb}` | `{status}` | `{sha12}` |")
    return {
        "ok": True,
        "all_safe_to_upload": rep["all_safe_to_upload"],
        "estimated_tokens": max(1, len("\n".join(lines)) // 4),
        "markdown_bug_pack": "\n".join(lines) + "\n",
        "audit": rep,
    }


def _make_test_png(with_text_chunk: bool = True) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)
    ihdr = struct.pack(">IIBBBBB", 1920, 1080, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00" + b"\x00" * (1920 * 3))
    parts = [PNG_SIG, chunk(b"IHDR", ihdr)]
    if with_text_chunk:
        parts.append(chunk(b"tEXt", b"Author\x00/Users/alice/dev/secret_repo"))
    parts.extend([chunk(b"IDAT", idat), chunk(b"IEND", b"")])
    return b"".join(parts)


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="ms_vqa_test_") as td:
        root = Path(td)
        dirty_png = root / "capture_dirty.png"
        dirty_png.write_bytes(_make_test_png(with_text_chunk=True))
        dirty_html = root / "leaky_slide.html"
        synthetic_tok = "sk_" + "live_" + "TEST1234567890ABCD"
        dirty_html.write_text(f"<html><body>Token: {synthetic_tok}</body></html>", encoding="utf-8")

        rep1 = audit_target(root)
        assert rep1["files_audited"] == 2 and rep1["unsafe_files_count"] == 2 and not rep1["all_safe_to_upload"]
        png_res = next(a for a in rep1["artifacts"] if a["file"] == "capture_dirty.png")
        assert png_res["width"] == 1920 and png_res["height"] == 1080 and "LOCAL_USER_HOME_PATH" in png_res["secret_pattern_hits"]

        scrub = strip_png_metadata(dirty_png)
        assert scrub["ok"] and scrub["chunks_removed"] == 1 and scrub["bytes_saved"] > 0
        after_png = inspect_png(dirty_png)
        assert after_png["valid_png"] and after_png["safe_to_upload"] and after_png["metadata_chunks_count"] == 0

        pack = build_ai_bug_pack(dirty_png, title="Retina QA Check")
        assert pack["ok"] and pack["all_safe_to_upload"] and "1920x1080" in pack["markdown_bug_pack"]
        # Fuzz edge: malformed/truncated chunk length MUST fail closed
        bad_png = root / "malformed.png"
        bad_png.write_bytes(PNG_SIG + struct.pack(">I", 9999999) + b"IHDR" + b"\x00" * 24)
        bad_res = inspect_png(bad_png)
        assert not bad_res["valid_png"] and bad_res["error"] == "truncated_or_oversized_chunk_length"
        print(json.dumps({
            "self_test": "PASS",
            "version": VERSION,
            "offline_only": True,
            "strict_chunk_allowlist_crc_and_fuzz_verified": True,
            "png_metadata_scrub_verified": True,
            "secret_dlp_verified": True,
            "bug_pack_verified": True,
        }))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=f"Monosnap Visual QA & Zero-Trust Screenshot DLP Auditor (v{VERSION})")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--path", default="", help="PNG/JPEG/HTML/SVG file or capture directory to audit")
    ap.add_argument("--strip-metadata", action="store_true", help="Atomically strip PNG EXIF/tEXt/iTXt/zTXt chunks")
    ap.add_argument("--bug-pack", action="store_true", help="Emit a token-optimized Markdown Bug Context Pack")
    args = ap.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.path:
        ap.error("Provide --path <file_or_dir> or --self-test")
    target = Path(args.path).expanduser()
    if args.strip_metadata:
        print(json.dumps(strip_png_metadata(target), indent=2))
        return 0
    if args.bug_pack:
        print(json.dumps(build_ai_bug_pack(target), indent=2))
        return 0
    print(json.dumps(audit_target(target), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
