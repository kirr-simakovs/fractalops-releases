#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Atomic Multi-Agent Journal (`atomic_journal.py` v1.2.3 — Local Non-Synced Storage + File/Dir fsync).
Solves concurrent subagent journal write collisions AND iCloud/Dropbox sync races:
- Defaults storage to a local-only non-synced OS directory:
  macOS: `~/Library/Application Support/FractalOps/journals`
  Linux/Other: `~/.local/state/fractalops/journals`
- Uses POSIX `fcntl.flock` + temporary file `os.fsync` + `os.replace` + parent directory `os.fsync`.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import platform
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path


def default_local_journal_dir() -> Path:
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Application Support" / "FractalOps" / "journals"
    return Path.home() / ".local" / "state" / "fractalops" / "journals"


def _fsync_dir(dir_path: Path) -> None:
    try:
        fd = os.open(str(dir_path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def append_event(journal_dir: Path, agent: str, summary: str, status: str = "ok") -> Path:
    journal_dir.mkdir(parents=True, exist_ok=True)
    events_dir = journal_dir / "events"
    events_dir.mkdir(parents=True, exist_ok=True)
    lock_path = journal_dir / ".journal.lock"
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    ev_id = uuid.uuid4().hex[:8]
    event = {
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "event_id": ev_id,
        "agent": agent,
        "status": status,
        "summary": summary,
    }
    target = events_dir / f"{ts}_{agent}_{ev_id}.json"
    tmp = events_dir / f".tmp_{ev_id}.json"

    with lock_path.open("a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            raw = (json.dumps(event, indent=2) + "\n").encode("utf-8")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, raw)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, target)
            _fsync_dir(events_dir)
            rebuild_markdown_locked(journal_dir)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return target


def rebuild_markdown_locked(journal_dir: Path) -> Path:
    events_dir = journal_dir / "events"
    rows = []
    for p in sorted(events_dir.glob("*.json")):
        try:
            rows.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    lines = ["# FractalOps Atomic Team Journal (Local Non-Synced Store)", ""]
    for r in rows[-200:]:
        lines.append(f"- `{r.get('ts_utc', '')}` **[{r.get('agent', 'agent')}]** ({r.get('status', 'ok')}): {r.get('summary', '')}")
    md_tmp = journal_dir / ".journal.md.tmp"
    md_out = journal_dir / "JOURNAL.md"
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    fd = os.open(str(md_tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(md_tmp, md_out)
    _fsync_dir(journal_dir)
    return md_out


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        jdir = Path(td) / "local_journal"
        errs = []

        def worker(idx: int) -> None:
            try:
                append_event(jdir, f"agent_{idx}", f"Verified atomic write #{idx}", "ok")
            except Exception as exc:
                errs.append(str(exc))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errs, errs
        ev_files = list((jdir / "events").glob("*.json"))
        assert len(ev_files) == 8, len(ev_files)
        md_text = (jdir / "JOURNAL.md").read_text(encoding="utf-8")
        assert md_text.count("Verified atomic write #") == 8
    print(json.dumps({"self_test": "PASS", "events_verified": 8, "mode": "LOCAL_NON_SYNCED_FLOCK_FSYNC_ATOMIC_REPLACE"}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FractalOps Atomic Multi-Agent Journal (v1.2.3)")
    parser.add_argument("--dir", default="", help="Journal directory (defaults to local non-synced OS app support dir)")
    parser.add_argument("--agent", default="primary")
    parser.add_argument("--summary", default="")
    parser.add_argument("--status", default="ok")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.summary:
        raise SystemExit("--summary is required unless --self-test is passed")
    jdir = Path(args.dir).expanduser() if args.dir else default_local_journal_dir()
    out = append_event(jdir, args.agent, args.summary, args.status)
    print(json.dumps({"status": "APPENDED", "event_file": str(out), "journal_md": str(jdir / "JOURNAL.md")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
