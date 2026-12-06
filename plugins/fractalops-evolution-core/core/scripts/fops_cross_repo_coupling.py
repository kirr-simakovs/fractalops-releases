#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Evolution v1.5.4 — Option B: Zero-Checkout Pure Git-Object Tree Cross-Repo Coupling, Shared DB Migration Parity & Deploy Order Engine
(`fops_cross_repo_coupling.py`, Python 3.9+ stdlib only, 100% local read-only, ZERO network egress by default).

High-signal multi-agent architecture (zero checkout mutations, zero worktree noise, zero false cycles, zero false consumer alarms):
1. Pure Git-Object Tree Scanning (`git ls-tree -r -l -z <ref>` + batched `git cat-file --batch`):
   - Audits authoritative refs (`origin/<branch>` / `live` / explicit SHA) directly from immutable Git objects without ever touching or reading local working trees (immune to stale/detached parallel-agent checkouts and untracked `.claude/worktrees/`).
   - Emits `products_refs`, `worktree_warnings`, and a 1-line reassuring `summary.worktree_audit_note`.
2. Role-Aware Shared DB Migrations & Schema Parity (`migrations_mode`: `"owner"` | `"mirror"` | `"co_owner"` | `"consumer"` or `schema_check_only: true`):
   - Reads schemas and migrations up to 8 MiB (with explicit `skipped_too_large` transparency) and compares byte-for-byte / normalized parity cleanly.
3. Authoritative Pre-Merge Deploy Order (`depends_on` + `shared_db_owner` > heuristics):
   - Explicit `depends_on` and `shared_db_owner` edges are authoritative; inferred edges NEVER reverse or create cycles against authoritative edges.
4. Declared Shared Code Mirrors (`shared_code_mirrors: [{name, from, to, from_ref, to_ref, mode, paths}]`):
   - Supports `"mode": "full" | "subset"` and symmetric `"from_ref"` / `"to_ref"` (`"live"`, `"origin/main"`, or any SHA) with instant Git blob OID equality.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

VERSION = "1.5.4"

SKIP_DIRS = {
    ".git", ".claude", ".cursor", ".codex", ".worktrees", "worktrees",
    "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".next", ".nuxt", ".turbo", ".cache", "coverage", ".pytest_cache", "target",
    ".mypy_cache", "vendor", ".idea", ".vscode",
}

SKIP_PATH_SEGMENTS = ("/.claude/", "/.worktrees/", "/worktrees/", "/node_modules/", "/dist/", "/build/", "/__pycache__/")

CODE_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sql",
    ".prisma", ".graphql", ".gql", ".proto", ".yaml", ".yml",
}

GENERIC_BASENAMES = {
    "index.ts", "index.tsx", "index.js", "index.mjs", "main.py", "app.py",
    "__init__.py", "utils.py", "utils.ts", "helpers.py", "helpers.ts",
    "config.py", "config.ts", "types.ts", "constants.ts", "constants.py",
    "settings.py", "layout.tsx", "page.tsx", "route.ts", "ci.yml", "deploy.yml",
    "docker-compose.yml", "package.json", "tsconfig.json", "middleware.ts",
    "globals.css", "env.ts", "db.ts", "client.ts", "server.ts", "error.tsx",
}

MIGRATION_DIR_HINTS = (
    "migrations/",
    "migrate/",
    "alembic/versions/",
    "prisma/migrations/",
    "supabase/migrations/",
    "drizzle/",
)

SCHEMA_FILENAMES = {"schema.prisma", "schema.sql", "schema.graphql"}

MAX_SCHEMA_OR_MIGRATION_BYTES = 8 * 1024 * 1024  # 8 MiB for large schema.prisma / SQL migrations
MAX_MIRROR_BYTES = 4 * 1024 * 1024               # 4 MiB for declared mirror files
MAX_HEURISTIC_CODE_BYTES = 512 * 1024            # 512 KiB for undeclared heuristic scans
SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/@~^-]{1,120}$")
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")


def _run_ro(cmd: list[str], cwd: Path, timeout: int = 10) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, check=False, shell=False)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def _git_show_bytes(repo_path: Path, ref: str, rel_path: str) -> tuple[bool, bytes]:
    if not SAFE_GIT_REF_RE.match(ref):
        return False, b""
    try:
        p = subprocess.run(
            ["git", "show", f"{ref}:{rel_path}"],
            cwd=str(repo_path),
            capture_output=True,
            timeout=10,
            check=False,
            shell=False,
        )
        if p.returncode == 0:
            return True, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    return False, b""


def _git_ls_tree_paths(repo_path: Path, ref: str, prefix: str = "") -> list[str]:
    if not SAFE_GIT_REF_RE.match(ref):
        return []
    cmd = ["git", "ls-tree", "-r", "-z", "--name-only", ref]
    if prefix:
        cmd.append(prefix.rstrip("/"))
    try:
        p = subprocess.run(cmd, cwd=str(repo_path), capture_output=True, timeout=10, check=False, shell=False)
        if p.returncode == 0 and p.stdout:
            return sorted(x.decode("utf-8", errors="ignore") for x in p.stdout.split(b"\x00") if x)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return []


def _git_ls_tree_entries(repo_path: Path, ref: str) -> list[dict[str, Any]]:
    """Read (path, oid, size) directly from Git object tree at `ref` — zero working-tree reads or checkouts."""
    if not SAFE_GIT_REF_RE.match(ref):
        return []
    try:
        p = subprocess.run(
            ["git", "ls-tree", "-r", "-l", "-z", ref],
            cwd=str(repo_path),
            capture_output=True,
            timeout=15,
            check=False,
            shell=False,
        )
        if p.returncode != 0 or not p.stdout:
            return []
    except (OSError, subprocess.TimeoutExpired):
        return []

    entries: list[dict[str, Any]] = []
    for raw in p.stdout.split(b"\x00"):
        if not raw or b"\t" not in raw:
            continue
        meta_b, path_b = raw.split(b"\t", 1)
        meta_parts = meta_b.decode("ascii", errors="ignore").split()
        if len(meta_parts) < 4 or meta_parts[1] != "blob":
            continue
        rel = path_b.decode("utf-8", errors="ignore")
        padded = "/" + rel
        if any(seg in padded for seg in SKIP_PATH_SEGMENTS):
            continue
        oid = meta_parts[2]
        size = int(meta_parts[3]) if meta_parts[3].isdigit() else 0
        entries.append({"rel_path": rel, "oid": oid, "bytes": size})
    return entries


def _git_cat_blobs_batch(repo_path: Path, oids: list[str]) -> dict[str, bytes]:
    """Read many Git blobs in ONE fast read-only `git cat-file --batch` call (zero working-tree access)."""
    uniq = sorted({o for o in oids if re.match(r"^[0-9a-f]{40}$", o)})
    if not uniq:
        return {}
    try:
        p = subprocess.run(
            ["git", "cat-file", "--batch"],
            cwd=str(repo_path),
            input=("\n".join(uniq) + "\n").encode("ascii"),
            capture_output=True,
            timeout=30,
            check=False,
            shell=False,
        )
        if p.returncode != 0:
            return {}
    except (OSError, subprocess.TimeoutExpired):
        return {}

    buf = p.stdout
    pos = 0
    total = len(buf)
    out: dict[str, bytes] = {}
    while pos < total:
        nl = buf.find(b"\n", pos)
        if nl < 0:
            break
        header = buf[pos:nl].decode("ascii", errors="ignore").strip()
        pos = nl + 1
        parts = header.split()
        if len(parts) >= 3 and parts[1] == "blob" and parts[2].isdigit():
            oid = parts[0]
            sz = int(parts[2])
            out[oid] = buf[pos : pos + sz]
            pos += sz + 1  # trailing LF after blob
        else:
            # e.g. "<oid> missing"
            continue
    return out


def _resolve_audit_ref(
    repo_path: Path,
    branch: str = "main",
    requested_ref: str = "",
    live_sha: str = "",
    allow_fetch: bool = False,
) -> dict[str, Any]:
    """Resolve authoritative commit ref (`origin/<branch>` or `live` or `<ref>`) + inspect working-tree skew."""
    fetched = False
    offline = os.environ.get("FOPS_OFFLINE_ONLY", "1").strip() == "1"
    if allow_fetch and not offline and SAFE_GIT_REF_RE.match(branch):
        rc_f, _ = _run_ro(["git", "fetch", "--quiet", "origin", branch], cwd=repo_path, timeout=20)
        fetched = rc_f == 0

    candidates: list[str] = []
    req = requested_ref.strip()
    if req.lower() == "live":
        if live_sha and SAFE_GIT_REF_RE.match(live_sha):
            candidates.append(live_sha)
    elif req and SAFE_GIT_REF_RE.match(req):
        candidates.append(req)

    # Default authoritative ref precedence matches fops_done_gate: origin/<branch> -> <branch> -> HEAD
    candidates.extend([f"origin/{branch}", branch, "HEAD"])

    ref_used = ""
    sha_used = ""
    for cand in candidates:
        rc, out = _run_ro(["git", "rev-parse", "--verify", f"{cand}^{{commit}}"], cwd=repo_path, timeout=8)
        s = out.strip()
        if rc == 0 and re.match(r"^[0-9a-f]{7,40}$", s, re.I):
            ref_used = f"live:{s[:12]}" if (req.lower() == "live" and cand == live_sha) else cand
            sha_used = s
            break

    # Check working-tree state strictly for transparent warning (NEVER read files from working tree!)
    rc_h, out_h = _run_ro(["git", "rev-parse", "--verify", "HEAD"], cwd=repo_path, timeout=6)
    wt_sha = out_h.strip() if rc_h == 0 else ""
    rc_b, out_b = _run_ro(["git", "symbolic-ref", "--short", "HEAD"], cwd=repo_path, timeout=6)
    wt_branch = out_b.strip() if rc_b == 0 else "DETACHED_HEAD"
    behind = 0
    if wt_sha and sha_used and wt_sha != sha_used:
        rc_c, out_c = _run_ro(["git", "rev-list", "--count", f"{wt_sha}..{sha_used}"], cwd=repo_path, timeout=8)
        if rc_c == 0 and out_c.strip().isdigit():
            behind = int(out_c.strip())

    warning = ""
    if wt_sha and sha_used and wt_sha != sha_used:
        warning = (
            f"working tree ({wt_branch} @ {wt_sha[:12]}) differs from audited ref {ref_used} ({sha_used[:12]})"
            + (f" — {behind} commit(s) behind" if behind > 0 else "")
            + "; audited cleanly from Git object tree without touching working tree"
        )
    elif wt_branch == "DETACHED_HEAD" and sha_used:
        warning = f"working tree is in DETACHED_HEAD ({wt_sha[:12]}); audited cleanly from Git object tree {ref_used}"

    return {
        "ok": bool(sha_used),
        "ref_used": ref_used,
        "sha_used": sha_used,
        "fetched_origin": fetched,
        "worktree_branch": wt_branch,
        "worktree_head_sha": wt_sha[:12],
        "worktree_behind_commits": behind,
        "worktree_warning": warning,
    }


def _git_last_commit_ts(repo_path: Path, rel_path: str, ref: str = "HEAD") -> int:
    target_ref = ref if (ref and SAFE_GIT_REF_RE.match(ref)) else "HEAD"
    rc, out = _run_ro(["git", "log", "-1", "--format=%ct", target_ref, "--", rel_path], cwd=repo_path, timeout=6)
    if rc == 0 and out.strip().isdigit():
        return int(out.strip())
    return 0


def _git_changed_files(repo_path: Path, base_ref: str = "HEAD~1") -> list[str]:
    files: set[str] = set()
    rc_w, out_w = _run_ro(["git", "status", "--porcelain"], cwd=repo_path, timeout=6)
    if rc_w == 0:
        for ln in out_w.splitlines():
            if len(ln) > 3:
                files.add(ln[3:].strip().split(" -> ")[-1])
    if not files:
        rc_d, out_d = _run_ro(["git", "diff", "--name-only", f"{base_ref}..HEAD"], cwd=repo_path, timeout=6)
        if rc_d == 0:
            for ln in out_d.splitlines():
                if ln.strip():
                    files.add(ln.strip())
    return sorted(files)


def _list_repo_files(repo_path: Path) -> tuple[list[str], str]:
    """Return relative POSIX paths using `git ls-files -z` (ignores worktrees/untracked/.gitignore) with safe fallback."""
    try:
        p = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=str(repo_path),
            capture_output=True,
            timeout=10,
            check=False,
            shell=False,
        )
        if p.returncode == 0 and p.stdout:
            rels = []
            for raw in p.stdout.split(b"\x00"):
                if not raw:
                    continue
                rel = raw.decode("utf-8", errors="ignore")
                padded = "/" + rel
                if any(seg in padded for seg in SKIP_PATH_SEGMENTS):
                    continue
                rels.append(rel)
            return sorted(rels), "git_ls_files"
    except (OSError, subprocess.TimeoutExpired):
        pass

    rels = []
    for dirpath, dirnames, filenames in os.walk(repo_path, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
        for fname in sorted(filenames):
            fp = Path(dirpath) / fname
            if fp.is_symlink():
                continue
            rel = fp.relative_to(repo_path).as_posix()
            padded = "/" + rel
            if any(seg in padded for seg in SKIP_PATH_SEGMENTS):
                continue
            rels.append(rel)
    return sorted(rels), "os_walk_fallback"


def _is_migration_file(rel_posix: str) -> bool:
    low = rel_posix.lower()
    fname = low.rsplit("/", 1)[-1]
    if fname in SCHEMA_FILENAMES:
        return False
    if any(h in low for h in MIGRATION_DIR_HINTS):
        return low.endswith((".sql", ".py", ".ts", ".js"))
    return False


def _is_schema_file(rel_posix: str) -> bool:
    fname = rel_posix.lower().rsplit("/", 1)[-1]
    return fname in SCHEMA_FILENAMES


def _is_test_file(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return any(tok in low for tok in ("/__tests__/", "/tests/", "/test/", ".test.", ".spec.", "_test.py"))


def _normalize_text(raw: str) -> str:
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith(("#", "//", "--"))]
    return "\n".join(lines)


def _jaccard_tokens(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


def scan_repo_artifacts(
    repo_id: str,
    repo_path: Path,
    *,
    need_heuristics: bool = True,
    branch: str = "main",
    requested_ref: str = "",
    live_sha: str = "",
    allow_fetch: bool = False,
) -> dict[str, Any]:
    migrations: dict[str, dict[str, Any]] = {}
    schemas: dict[str, dict[str, Any]] = {}
    all_files_map: dict[str, dict[str, Any]] = {}
    code_files: list[dict[str, Any]] = []
    skipped_too_large: list[dict[str, Any]] = []

    if not repo_path.is_dir():
        return {
            "id": repo_id, "ok": False, "error": f"repo_not_found:{repo_path}",
            "scan_method": "missing", "ref_info": {"ok": False}, "migrations": {}, "schemas": {},
            "all_files": {}, "code_files": [], "skipped_too_large": [],
        }

    ref_info = _resolve_audit_ref(
        repo_path, branch=branch, requested_ref=requested_ref, live_sha=live_sha, allow_fetch=allow_fetch
    )
    if not ref_info.get("ok"):
        return {
            "id": repo_id, "ok": False, "error": f"git_ref_unresolved:{branch}",
            "scan_method": "git_error", "ref_info": ref_info, "migrations": {}, "schemas": {},
            "all_files": {}, "code_files": [], "skipped_too_large": [],
        }

    audit_sha = ref_info["sha_used"]
    tree_entries = _git_ls_tree_entries(repo_path, audit_sha)

    # First pass: index ALL blobs by Git OID (fast, zero disk read) & collect OIDs we must fetch for hashing/schema/migration/heuristic inspection
    oids_to_read: list[str] = []
    schema_or_mig_entries: list[tuple[dict[str, Any], bool]] = []
    heuristic_entries: list[dict[str, Any]] = []

    for ent in tree_entries:
        rel = ent["rel_path"]
        sz = ent["bytes"]
        oid = ent["oid"]
        if sz == 0:
            continue
        fname = rel.rsplit("/", 1)[-1]
        ext = Path(fname).suffix.lower()
        is_schema = _is_schema_file(rel)
        is_mig = _is_migration_file(rel)

        if is_schema or is_mig:
            if sz > MAX_SCHEMA_OR_MIGRATION_BYTES:
                skipped_too_large.append({
                    "repo": repo_id, "path": rel, "kind": "schema" if is_schema else "migration",
                    "bytes": sz, "limit_bytes": MAX_SCHEMA_OR_MIGRATION_BYTES,
                })
                continue
            all_files_map[rel] = {"rel_path": rel, "oid": oid, "bytes": sz}
            schema_or_mig_entries.append((ent, is_schema))
            oids_to_read.append(oid)
            continue

        if sz > MAX_MIRROR_BYTES:
            if ext in CODE_EXTS:
                skipped_too_large.append({
                    "repo": repo_id, "path": rel, "kind": "code",
                    "bytes": sz, "limit_bytes": MAX_MIRROR_BYTES,
                })
            continue

        # Store Git OID for instant zero-disk mirror comparison (identical Git blob OID == byte-for-byte identical!)
        all_files_map[rel] = {"rel_path": rel, "oid": oid, "bytes": sz}

        if need_heuristics and ext in CODE_EXTS and not _is_test_file(rel):
            if sz > MAX_HEURISTIC_CODE_BYTES:
                skipped_too_large.append({
                    "repo": repo_id, "path": rel, "kind": "heuristic_code",
                    "bytes": sz, "limit_bytes": MAX_HEURISTIC_CODE_BYTES,
                })
                continue
            heuristic_entries.append(ent)
            oids_to_read.append(oid)

    blobs = _git_cat_blobs_batch(repo_path, oids_to_read)

    for ent, is_schema in schema_or_mig_entries:
        rel = ent["rel_path"]
        oid = ent["oid"]
        raw_bytes = blobs.get(oid, b"")
        sha = hashlib.sha256(raw_bytes).hexdigest()
        all_files_map[rel]["sha256"] = sha
        text = raw_bytes.decode("utf-8", errors="ignore")
        norm = _normalize_text(text)
        norm_sha = hashlib.sha256(norm.encode("utf-8")).hexdigest() if norm else sha
        fname = rel.rsplit("/", 1)[-1]
        if is_schema:
            schemas[fname.lower()] = {
                "rel_path": rel, "oid": oid, "sha256": sha, "norm_sha256": norm_sha, "bytes": len(raw_bytes),
            }
        else:
            parts = rel.split("/")
            m_key = f"{parts[-2]}/{parts[-1]}" if len(parts) >= 2 and fname == "migration.sql" else fname
            migrations[m_key] = {
                "rel_path": rel, "oid": oid, "sha256": sha, "norm_sha256": norm_sha, "bytes": len(raw_bytes),
            }

    for ent in heuristic_entries:
        rel = ent["rel_path"]
        oid = ent["oid"]
        raw_bytes = blobs.get(oid, b"")
        sha = hashlib.sha256(raw_bytes).hexdigest()
        all_files_map[rel]["sha256"] = sha
        text = raw_bytes.decode("utf-8", errors="ignore")
        norm = _normalize_text(text)
        norm_sha = hashlib.sha256(norm.encode("utf-8")).hexdigest() if norm else sha
        lines_count = len(norm.splitlines())
        tokens = set(TOKEN_RE.findall(norm))
        if lines_count >= 10 and len(tokens) >= 15:
            code_files.append({
                "repo": repo_id,
                "rel_path": rel,
                "basename": rel.rsplit("/", 1)[-1],
                "sha256": sha,
                "norm_sha256": norm_sha,
                "bytes": len(raw_bytes),
                "tokens": tokens,
            })

    return {
        "id": repo_id,
        "repo_path": str(repo_path),
        "ok": True,
        "scan_method": "git_object_tree",
        "ref_info": ref_info,
        "migrations": migrations,
        "schemas": schemas,
        "all_files": all_files_map,
        "code_files": code_files,
        "skipped_too_large": skipped_too_large,
    }


def _reachable(edges: dict[str, set[str]], start: str, goal: str) -> bool:
    if start == goal:
        return True
    seen: set[str] = {start}
    q = deque([start])
    while q:
        cur = q.popleft()
        for nxt in edges.get(cur, set()):
            if nxt == goal:
                return True
            if nxt not in seen:
                seen.add(nxt)
                q.append(nxt)
    return False


def _add_heuristic_edge_safe(
    edges: dict[str, set[str]],
    reasons: dict[tuple[str, str], list[str]],
    u: str,
    v: str,
    reason: str,
) -> bool:
    """Only add an inferred edge u -> v if it does NOT create a cycle against existing authoritative edges."""
    if u == v or _reachable(edges, v, u):
        return False
    edges[u].add(v)
    reasons[(u, v)].append(reason)
    return True


def compute_deploy_order(
    product_ids: list[str],
    edges: dict[str, set[str]],
    reasons: dict[tuple[str, str], list[str]],
) -> dict[str, Any]:
    indeg = {p: 0 for p in product_ids}
    adj: dict[str, list[str]] = {p: [] for p in product_ids}
    for u, targets in edges.items():
        if u not in indeg:
            continue
        for v in sorted(targets):
            if v in indeg and u != v:
                adj[u].append(v)
                indeg[v] += 1

    q = deque(sorted(p for p, d in indeg.items() if d == 0))
    order: list[str] = []
    while q:
        cur = q.popleft()
        order.append(cur)
        for nxt in adj[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)

    has_cycle = len(order) < len(product_ids)
    cycle_nodes = sorted(set(product_ids) - set(order)) if has_cycle else []

    steps = []
    for idx, pid in enumerate(order, 1):
        upstream = [u for u in product_ids if pid in edges.get(u, set())]
        why = []
        for u in upstream:
            why.extend(reasons.get((u, pid), [f"depends on {u}"]))
        steps.append({
            "step": idx,
            "product": pid,
            "after": sorted(upstream),
            "rationale": "; ".join(sorted(set(why))) if why else "independent / upstream owner",
        })

    return {
        "has_cycle": has_cycle,
        "cycle_products": cycle_nodes,
        "ordered_products": order,
        "steps": steps,
    }


def _resolve_mirror_side(
    repo_id: str,
    raw_ref: str,
    scanned: dict[str, dict[str, Any]],
    repo_paths: dict[str, Path],
    live_shas: dict[str, str],
) -> tuple[str, str, dict[str, dict[str, Any]]]:
    """Return (resolved_sha, ref_note, rel_path -> {oid, bytes}) strictly from Git object tree (zero working-tree reads)."""
    sc = scanned[repo_id]
    default_sha = str((sc.get("ref_info") or {}).get("sha_used") or "")
    default_ref_label = str((sc.get("ref_info") or {}).get("ref_used") or "HEAD")

    req = raw_ref.strip()
    target_sha = default_sha
    ref_note = f"{default_ref_label}@{default_sha[:12]}" if default_sha else default_ref_label

    if req.lower() == "live":
        if live_shas.get(repo_id):
            rc, out = _run_ro(["git", "rev-parse", "--verify", f"{live_shas[repo_id]}^{{commit}}"], cwd=repo_paths[repo_id], timeout=8)
            if rc == 0 and out.strip():
                target_sha = out.strip()
                ref_note = f"live@{target_sha[:12]}"
        else:
            ref_note = f"fallback_{default_ref_label}@{default_sha[:12]}_no_live_sha"
    elif req and SAFE_GIT_REF_RE.match(req):
        rc, out = _run_ro(["git", "rev-parse", "--verify", f"{req}^{{commit}}"], cwd=repo_paths[repo_id], timeout=8)
        if rc == 0 and out.strip():
            target_sha = out.strip()
            ref_note = f"{req}@{target_sha[:12]}"

    if target_sha == default_sha:
        return target_sha, ref_note, sc["all_files"]

    tree_map = {e["rel_path"]: e for e in _git_ls_tree_entries(repo_paths[repo_id], target_sha)}
    return target_sha, ref_note, tree_map


def _evaluate_declared_mirrors(
    mirrors_cfg: list[dict[str, Any]],
    scanned: dict[str, dict[str, Any]],
    repo_paths: dict[str, Path],
    live_shas: dict[str, str],
) -> tuple[list[dict[str, Any]], int, int, list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    mirror_meta: list[dict[str, Any]] = []
    in_sync_count = 0
    checked_pairs = 0

    for m in mirrors_cfg:
        if not isinstance(m, dict):
            continue
        name = str(m.get("name") or f"{m.get('from')}->{m.get('to')}").strip()
        src_id = str(m.get("from") or "").strip()
        dst_id = str(m.get("to") or "").strip()
        if src_id not in scanned or dst_id not in scanned:
            continue

        mode = str(m.get("mode") or "full").strip().lower()
        if mode not in ("full", "subset"):
            mode = "full"

        src_sha_ref, src_note, src_tree = _resolve_mirror_side(src_id, str(m.get("from_ref") or ""), scanned, repo_paths, live_shas)
        dst_sha_ref, dst_note, dst_tree = _resolve_mirror_side(dst_id, str(m.get("to_ref") or ""), scanned, repo_paths, live_shas)

        raw_paths = m.get("paths") or []
        if not isinstance(raw_paths, list):
            continue

        m_checked = 0
        m_synced = 0
        m_drifts = 0
        m_missing = 0

        for entry in raw_paths:
            if isinstance(entry, dict):
                src_p = str(entry.get("from_path") or entry.get("from") or "").strip().lstrip("./")
                dst_p = str(entry.get("to_path") or entry.get("to") or src_p).strip().lstrip("./")
                if not src_p:
                    continue
                pairs = [(src_p, dst_p)]
            else:
                pat = str(entry).strip().lstrip("./")
                if not pat:
                    continue
                is_dir_pat = (
                    pat.endswith("/")
                    or any(k.startswith(pat + "/") for k in dst_tree)
                    or any(k.startswith(pat + "/") for k in src_tree)
                )
                if is_dir_pat:
                    pref = pat.rstrip("/") + "/"
                    dst_matched = sorted(k for k in dst_tree if k.startswith(pref))
                    if mode == "subset":
                        pairs = [(k, k) for k in dst_matched]
                    else:
                        src_matched = sorted(k for k in src_tree if k.startswith(pref))
                        pairs = [(k, k) for k in sorted(set(src_matched) | set(dst_matched))]
                else:
                    pairs = [] if (mode == "subset" and pat not in dst_tree) else [(pat, pat)]

            for sp, dp in pairs:
                checked_pairs += 1
                m_checked += 1
                s_info = src_tree.get(sp)
                d_info = dst_tree.get(dp)
                s_oid = s_info["oid"] if s_info else None
                d_oid = d_info["oid"] if d_info else None

                if s_oid and not d_oid:
                    m_missing += 1
                    findings.append({
                        "severity": "HIGH",
                        "kind": "MIRROR_FILE_MISSING",
                        "mirror": name,
                        "mode": mode,
                        "from_ref": src_note,
                        "to_ref": dst_note,
                        "from": f"{src_id}:{sp}",
                        "to": f"{dst_id}:{dp}",
                        "action": f"Sync missing mirrored file {sp} from {src_id} ({src_note}) to {dst_id}:{dp} ({dst_note}).",
                    })
                elif d_oid and not s_oid:
                    findings.append({
                        "severity": "MEDIUM",
                        "kind": "MIRROR_ORPHAN_IN_TARGET" if mode == "subset" else "MIRROR_EXTRA_FILE_IN_TARGET",
                        "mirror": name,
                        "mode": mode,
                        "from_ref": src_note,
                        "to_ref": dst_note,
                        "from": f"{src_id}:{sp}",
                        "to": f"{dst_id}:{dp}",
                        "action": f"Target file {dst_id}:{dp} ({dst_note}) does not exist in {src_id} ({src_note}); remove or verify.",
                    })
                elif s_oid and d_oid:
                    # Git blob OID is cryptographic content hash (identical OID === byte-for-byte identical, zero disk I/O!)
                    if s_oid == d_oid:
                        in_sync_count += 1
                        m_synced += 1
                    else:
                        m_drifts += 1
                        ts_s = _git_last_commit_ts(repo_paths[src_id], sp, ref=src_sha_ref)
                        ts_d = _git_last_commit_ts(repo_paths[dst_id], dp, ref=dst_sha_ref)
                        newer = src_id if ts_s >= ts_d else dst_id
                        findings.append({
                            "severity": "HIGH",
                            "kind": "MIRROR_DRIFT",
                            "mirror": name,
                            "mode": mode,
                            "from_ref": src_note,
                            "to_ref": dst_note,
                            "newer_repo": newer,
                            "files": [
                                {"repo": src_id, "path": sp, "blob_oid": s_oid[:12], "ref": src_note},
                                {"repo": dst_id, "path": dp, "blob_oid": d_oid[:12], "ref": dst_note},
                            ],
                            "action": f"Re-sync declared mirror '{name}' ({mode}): {src_id}:{sp} ({src_note}) != {dst_id}:{dp} ({dst_note}).",
                        })

        mirror_meta.append({
            "name": name, "from": src_id, "to": dst_id, "mode": mode,
            "from_ref": src_note, "to_ref": dst_note, "checked": m_checked, "in_sync": m_synced,
            "drifts": m_drifts, "missing": m_missing,
        })

    return findings, in_sync_count, checked_pairs, mirror_meta


def extract_live_shas_from_done_gate(done_gate_report: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in (done_gate_report.get("products") or []):
        if not isinstance(p, dict):
            continue
        pid = str(p.get("product") or "").strip()
        svcs = p.get("services") or {}
        if not pid or not isinstance(svcs, dict):
            continue
        valid = [str(v).strip() for v in svcs.values() if re.match(r"^[0-9a-fA-F]{7,40}$", str(v).strip())]
        if valid:
            out[pid] = valid[0]
    return out


def analyze_cross_repo_coupling(
    products_cfg: dict[str, Any],
    *,
    target_product: str = "",
    similarity_threshold: float = 0.72,
    scan_undeclared_clones: bool = False,
    live_shas: dict[str, str] | None = None,
    allow_fetch: bool = False,
    default_ref: str = "",
) -> dict[str, Any]:
    raw_products = products_cfg.get("products") if isinstance(products_cfg, dict) else []
    products = [p for p in raw_products if isinstance(p, dict)]
    declared_mirrors = products_cfg.get("shared_code_mirrors") if isinstance(products_cfg, dict) else []
    if not isinstance(declared_mirrors, list):
        declared_mirrors = []

    run_heuristics = (len(declared_mirrors) == 0) or scan_undeclared_clones

    scanned: dict[str, dict[str, Any]] = {}
    repo_paths: dict[str, Path] = {}
    db_groups: dict[str, list[str]] = defaultdict(list)
    db_owners: dict[str, str] = {}
    mig_modes: dict[str, str] = {}
    check_schema_override: dict[str, bool] = {}
    explicit_depends: dict[str, list[str]] = {}
    effective_live_shas: dict[str, str] = dict(live_shas or {})
    all_skipped_large: list[dict[str, Any]] = []

    for p in products:
        pid = str(p.get("id") or p.get("name") or "").strip()
        if not pid:
            continue
        if p.get("live_sha") and pid not in effective_live_shas:
            effective_live_shas[pid] = str(p["live_sha"]).strip()
        rp = Path(str(p.get("repo_path") or ".")).expanduser().resolve()
        repo_paths[pid] = rp
        branch = str(p.get("branch") or "main").strip()
        req_ref = str(p.get("ref") or p.get("coupling_ref") or default_ref or "").strip()
        sc = scan_repo_artifacts(
            pid,
            rp,
            need_heuristics=run_heuristics,
            branch=branch,
            requested_ref=req_ref,
            live_sha=effective_live_shas.get(pid, ""),
            allow_fetch=allow_fetch or bool(p.get("fetch_origin")),
        )
        scanned[pid] = sc
        all_skipped_large.extend(sc.get("skipped_too_large") or [])

        raw_mode = str(p.get("migrations_mode") or p.get("migrations") or "").strip().lower()
        if p.get("schema_check_only") is True or raw_mode in ("consumer", "schema_only", "schema_check_only", "none"):
            mig_modes[pid] = "consumer"
        elif raw_mode in ("co_owner", "co-owner", "coowner"):
            mig_modes[pid] = "co_owner"
        elif p.get("shared_db_owner") is True or raw_mode == "owner":
            mig_modes[pid] = "owner"
        elif raw_mode == "mirror":
            mig_modes[pid] = "mirror"
        else:
            mig_modes[pid] = "auto"

        if "check_schema_parity" in p:
            check_schema_override[pid] = bool(p["check_schema_parity"])

        if p.get("shared_db_group"):
            grp = str(p["shared_db_group"]).strip()
            db_groups[grp].append(pid)
            if mig_modes[pid] == "owner":
                db_owners[grp] = pid

        if isinstance(p.get("depends_on"), list):
            explicit_depends[pid] = [str(x).strip() for x in p["depends_on"] if str(x).strip()]

    product_ids = list(scanned.keys())

    # 1. Build AUTHORITATIVE dependency DAG FIRST (explicit depends_on + shared_db_owner)
    edges: dict[str, set[str]] = defaultdict(set)
    edge_reasons: dict[tuple[str, str], list[str]] = defaultdict(list)

    for pid, deps in explicit_depends.items():
        for dep in deps:
            if dep in scanned and dep != pid:
                edges[dep].add(pid)
                edge_reasons[(dep, pid)].append(f"{pid} depends_on {dep}")

    for grp_name, grp_pids in sorted(db_groups.items()):
        owner_pid = db_owners.get(grp_name, "")
        if owner_pid:
            for peer in grp_pids:
                if peer != owner_pid:
                    edges[owner_pid].add(peer)
                    edge_reasons[(owner_pid, peer)].append(f"shared DB owner ({grp_name})")

    # 2. Shared DB Migrations & Schema Parity (role-aware: owner vs mirror vs consumer!)
    if not db_groups:
        mig_index: dict[str, list[str]] = defaultdict(list)
        for pid, sc in scanned.items():
            if mig_modes[pid] == "consumer":
                continue
            for m_key in sc["migrations"]:
                mig_index[m_key].append(pid)
        auto_peers: set[str] = set()
        for owners in mig_index.values():
            if len(owners) >= 2:
                auto_peers.update(owners)
        if len(auto_peers) >= 2:
            db_groups["auto_shared_migrations"] = sorted(auto_peers)

    migration_findings: list[dict[str, Any]] = []
    schema_findings: list[dict[str, Any]] = []
    schemas_in_sync = 0

    for grp_name, grp_pids in sorted(db_groups.items()):
        if len(grp_pids) < 2:
            continue
        owner_pid = db_owners.get(grp_name, "")
        if not owner_pid:
            non_consumers = [x for x in grp_pids if mig_modes[x] != "consumer"]
            if non_consumers:
                ranked = sorted(non_consumers, key=lambda x: (-len(scanned[x]["migrations"]), x))
                if len(scanned[ranked[0]]["migrations"]) > 0:
                    owner_pid = ranked[0]

        # 2a. Migration file parity among non-consumer peers
        mig_peers = [pid for pid in grp_pids if mig_modes[pid] != "consumer"]
        if len(mig_peers) >= 2:
            all_keys: set[str] = set()
            for pid in mig_peers:
                all_keys.update(scanned[pid]["migrations"].keys())

            strict_mirror_peers = [pid for pid in mig_peers if mig_modes[pid] != "co_owner"]

            for m_key in sorted(all_keys):
                present_all = {pid: scanned[pid]["migrations"][m_key] for pid in mig_peers if m_key in scanned[pid]["migrations"]}
                shas_all = {info["sha256"] for info in present_all.values()}

                if len(present_all) >= 2 and len(shas_all) > 1:
                    detail = {}
                    newest_pid = ""
                    newest_ts = -1
                    for pid, info in present_all.items():
                        p_sha = str((scanned[pid].get("ref_info") or {}).get("sha_used") or "HEAD")
                        ts = _git_last_commit_ts(repo_paths[pid], info["rel_path"], ref=p_sha)
                        detail[pid] = {"rel_path": info["rel_path"], "sha256": info["sha256"][:12], "last_modified_ts": ts}
                        if ts > newest_ts:
                            newest_ts = ts
                            newest_pid = pid
                    migration_findings.append({
                        "severity": "CRITICAL",
                        "kind": "MIGRATION_CONTENT_DRIFT",
                        "db_group": grp_name,
                        "migration": m_key,
                        "newest_repo": newest_pid,
                        "repos": detail,
                        "action": f"Sync same-named migration {m_key} byte-for-byte from {newest_pid} across {', '.join(sorted(present_all))}.",
                    })
                    for peer in present_all:
                        if peer != newest_pid:
                            _add_heuristic_edge_safe(edges, edge_reasons, newest_pid, peer, f"newer migration {m_key}")

                if len(strict_mirror_peers) >= 2:
                    present_strict = [pid for pid in strict_mirror_peers if m_key in scanned[pid]["migrations"]]
                    missing_strict = [pid for pid in strict_mirror_peers if m_key not in scanned[pid]["migrations"]]
                    if present_strict and missing_strict:
                        migration_findings.append({
                            "severity": "HIGH",
                            "kind": "MIGRATION_MISSING_IN_PEER",
                            "db_group": grp_name,
                            "migration": m_key,
                            "present_in": sorted(present_strict),
                            "missing_in": sorted(missing_strict),
                            "action": f"Mirror {m_key} to {', '.join(missing_strict)} (or set migrations_mode='co_owner'/'consumer').",
                        })
                        src_owner = owner_pid if owner_pid in present_strict else sorted(present_strict)[0]
                        for m_pid in missing_strict:
                            _add_heuristic_edge_safe(edges, edge_reasons, src_owner, m_pid, f"introduces DB migration {m_key}")

        # 2b. Schema parity check (`schema.prisma`, `schema.sql`) for owner vs consumers/mirrors (and co_owner if opted in)
        if owner_pid and scanned[owner_pid]["schemas"]:
            for s_name, owner_s in sorted(scanned[owner_pid]["schemas"].items()):
                for peer in grp_pids:
                    if peer == owner_pid:
                        continue
                    should_check_schema = check_schema_override.get(peer, mig_modes[peer] != "co_owner")
                    if not should_check_schema:
                        continue
                    peer_s = scanned[peer]["schemas"].get(s_name)
                    if not peer_s:
                        continue
                    if peer_s["sha256"] == owner_s["sha256"] or peer_s["norm_sha256"] == owner_s["norm_sha256"]:
                        schemas_in_sync += 1
                    else:
                        schema_findings.append({
                            "severity": "CRITICAL",
                            "kind": "SCHEMA_CONTENT_DRIFT",
                            "db_group": grp_name,
                            "schema": s_name,
                            "owner": {"repo": owner_pid, "path": owner_s["rel_path"], "sha256": owner_s["sha256"][:12], "bytes": owner_s["bytes"]},
                            "peer": {"repo": peer, "path": peer_s["rel_path"], "sha256": peer_s["sha256"][:12], "bytes": peer_s["bytes"], "role": mig_modes[peer]},
                            "action": f"Sync {s_name} between owner {owner_pid} and {peer} before deploy.",
                        })

    # 3. Declared Shared Code Mirrors (full or subset; working_tree or from_ref="live")
    mirror_findings, mirrors_in_sync, mirror_pairs_checked, mirror_reports = _evaluate_declared_mirrors(
        declared_mirrors, scanned, repo_paths, effective_live_shas
    )
    for mf in mirror_findings:
        if mf["kind"] == "MIRROR_DRIFT" and mf.get("files"):
            newer = mf.get("newer_repo", "")
            for fobj in mf["files"]:
                other = fobj["repo"]
                if newer and other and other != newer:
                    _add_heuristic_edge_safe(edges, edge_reasons, newer, other, f"mirror drift {mf['mirror']}")

    # 4. Undeclared Heuristic Shared Code Scan (only when NO shared_code_mirrors declared, OR explicitly requested)
    shared_code_findings: list[dict[str, Any]] = []
    if run_heuristics:
        by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_base: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_norm_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for pid in product_ids:
            for cf in scanned[pid]["code_files"]:
                by_rel[cf["rel_path"]].append(cf)
                by_base[cf["basename"]].append(cf)
                by_norm_sha[cf["norm_sha256"]].append(cf)

        seen_pairs: set[tuple[str, str, str, str]] = set()

        def _record_pair(a: dict[str, Any], b: dict[str, Any], sim: float, match_reason: str) -> None:
            key = tuple(sorted([(a["repo"], a["rel_path"]), (b["repo"], b["rel_path"])]))
            flat = (key[0][0], key[0][1], key[1][0], key[1][1])
            if flat in seen_pairs:
                return
            seen_pairs.add(flat)
            if a["sha256"] == b["sha256"]:
                shared_code_findings.append({
                    "severity": "INFO",
                    "kind": "SHARED_CODE_EXACT_CLONE",
                    "match_reason": match_reason,
                    "similarity": 1.0,
                    "files": [
                        {"repo": a["repo"], "path": a["rel_path"], "sha256": a["sha256"][:12]},
                        {"repo": b["repo"], "path": b["rel_path"], "sha256": b["sha256"][:12]},
                    ],
                })
            else:
                ts_a = _git_last_commit_ts(repo_paths[a["repo"]], a["rel_path"])
                ts_b = _git_last_commit_ts(repo_paths[b["repo"]], b["rel_path"])
                newer = a if ts_a >= ts_b else b
                older = b if ts_a >= ts_b else a
                shared_code_findings.append({
                    "severity": "HIGH",
                    "kind": "SHARED_CODE_DRIFT",
                    "match_reason": match_reason,
                    "similarity": round(sim, 3),
                    "newer_repo": newer["repo"],
                    "files": [
                        {"repo": a["repo"], "path": a["rel_path"], "sha256": a["sha256"][:12], "last_modified_ts": ts_a},
                        {"repo": b["repo"], "path": b["rel_path"], "sha256": b["sha256"][:12], "last_modified_ts": ts_b},
                    ],
                    "action": f"Reconcile diverged shared module: {newer['repo']}:{newer['rel_path']} vs {older['repo']}:{older['rel_path']}.",
                })

        for group in by_norm_sha.values():
            if len({g["repo"] for g in group}) >= 2:
                for i in range(len(group)):
                    for j in range(i + 1, len(group)):
                        if group[i]["repo"] != group[j]["repo"]:
                            _record_pair(group[i], group[j], 1.0, "exact_normalized_hash")

        for bucket_name, bucket in (("same_relative_path", by_rel), ("same_basename", by_base)):
            for name_key, group in bucket.items():
                if bucket_name == "same_basename" and name_key in GENERIC_BASENAMES:
                    continue
                if len({g["repo"] for g in group}) < 2:
                    continue
                for i in range(len(group)):
                    for j in range(i + 1, len(group)):
                        if group[i]["repo"] == group[j]["repo"]:
                            continue
                        sim = _jaccard_tokens(group[i]["tokens"], group[j]["tokens"])
                        if sim >= similarity_threshold or (bucket_name == "same_relative_path" and sim >= 0.55):
                            _record_pair(group[i], group[j], sim, bucket_name)

    deploy_order = compute_deploy_order(product_ids, edges, edge_reasons)

    target_impact: dict[str, Any] = {}
    if target_product and target_product in repo_paths:
        changed = _git_changed_files(repo_paths[target_product])
        touched_migs = [f for f in changed if _is_migration_file(f) or _is_schema_file(f)]
        downstream = sorted(edges.get(target_product, set()))
        target_impact = {
            "target_product": target_product,
            "changed_files_count": len(changed),
            "touched_migrations_or_schemas": touched_migs,
            "downstream_products_to_verify": downstream,
            "pre_merge_warning": (
                f"Touches {len(touched_migs)} migration/schema file(s) — deploy {target_product} BEFORE {', '.join(downstream) or 'consumers'}"
                if touched_migs
                else (f"Verify downstream compatibility with {', '.join(downstream)}" if downstream else "No downstream coupling alerts")
            ),
        }

    schema_skipped = [x for x in all_skipped_large if x.get("kind") in ("schema", "migration")]
    critical_issues = (
        sum(1 for f in migration_findings if f["severity"] == "CRITICAL")
        + len(schema_findings)
        + len(schema_skipped)
        + sum(1 for f in mirror_findings if f["kind"] in ("MIRROR_DRIFT", "MIRROR_FILE_MISSING"))
    )
    ok = (critical_issues == 0) and (not deploy_order["has_cycle"])

    products_refs = {}
    worktree_warnings = []
    for pid in product_ids:
        ri = scanned[pid].get("ref_info") or {}
        products_refs[pid] = {
            "ref_used": ri.get("ref_used", ""),
            "sha_used": str(ri.get("sha_used", ""))[:12],
            "fetched_origin": bool(ri.get("fetched_origin", False)),
            "worktree_branch": ri.get("worktree_branch", ""),
            "worktree_head_sha": ri.get("worktree_head_sha", ""),
            "worktree_behind_commits": int(ri.get("worktree_behind_commits", 0) or 0),
            "worktree_warning": ri.get("worktree_warning", ""),
        }
        if ri.get("worktree_warning"):
            worktree_warnings.append({"product": pid, "warning": ri["worktree_warning"]})

    refs_used = sorted({str(v.get("ref_used") or "") for v in products_refs.values() if v.get("ref_used")})
    refs_label = ", ".join(refs_used) if refs_used else "git_objects"
    if worktree_warnings:
        worktree_audit_note = (
            f"INFO: Audited from authoritative Git object trees ({refs_label}); "
            f"{len(worktree_warnings)}/{len(product_ids)} local worktrees are detached or behind — "
            "this does NOT affect audit accuracy and working trees were not modified."
        )
    else:
        worktree_audit_note = (
            f"INFO: Audited from authoritative Git object trees ({refs_label}); "
            "all local worktrees match audited refs."
        )

    return {
        "schema_version": "fractalops_cross_repo_coupling_v1.5.4",
        "version": VERSION,
        "offline_only": os.environ.get("FOPS_OFFLINE_ONLY", "1").strip() == "1",
        "products_scanned": len(product_ids),
        "scan_methods": {pid: scanned[pid]["scan_method"] for pid in product_ids},
        "products_refs": products_refs,
        "worktree_warnings": worktree_warnings,
        "ok": ok,
        "summary": {
            "migration_drifts": sum(1 for f in migration_findings if f["kind"] == "MIGRATION_CONTENT_DRIFT"),
            "migrations_missing_in_peer": sum(1 for f in migration_findings if f["kind"] == "MIGRATION_MISSING_IN_PEER"),
            "schema_drifts": len(schema_findings),
            "schemas_in_sync": schemas_in_sync,
            "mirror_pairs_checked": mirror_pairs_checked,
            "mirrors_in_sync": mirrors_in_sync,
            "mirror_drifts": sum(1 for f in mirror_findings if f["kind"] == "MIRROR_DRIFT"),
            "mirror_files_missing": sum(1 for f in mirror_findings if f["kind"] == "MIRROR_FILE_MISSING"),
            "skipped_too_large_count": len(all_skipped_large),
            "worktree_audit_note": worktree_audit_note,
            "worktree_warnings_count": len(worktree_warnings),
            "undeclared_code_drifts": sum(1 for f in shared_code_findings if f["kind"] == "SHARED_CODE_DRIFT"),
            "undeclared_exact_clones": sum(1 for f in shared_code_findings if f["kind"] == "SHARED_CODE_EXACT_CLONE"),
            "has_dependency_cycle": deploy_order["has_cycle"],
        },
        "deploy_order": deploy_order,
        "mirrors_summary": mirror_reports,
        "skipped_too_large": all_skipped_large[:50],
        "migration_findings": migration_findings[:50],
        "schema_findings": schema_findings[:50],
        "mirror_findings": mirror_findings[:50],
        "shared_code_findings": shared_code_findings[:50],
        "target_impact": target_impact,
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="fops_coupling_v153_test_") as tmp:
        root = Path(tmp)
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }

        def make_repo(name: str, files: dict[str, str], commit_ts: str) -> tuple[Path, str]:
            rp = root / name
            rp.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=rp, check=True, env=git_env)
            for rel, content in files.items():
                p = rp / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            env_ts = {**git_env, "GIT_AUTHOR_DATE": commit_ts, "GIT_COMMITTER_DATE": commit_ts}
            subprocess.run(["git", "add", "."], cwd=rp, check=True, env=env_ts)
            subprocess.run(["git", "commit", "-q", "-m", f"feat: init {name}"], cwd=rp, check=True, env=env_ts)
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=rp, text=True).strip()
            return rp, sha

        large_models = "\n".join(
            f"model Entity_{i:04d} {{\n  id String @id\n  tenantId String\n  payload Json?\n  createdAt DateTime @default(now())\n}}\n"
            for i in range(3600)
        )
        assert len(large_models.encode("utf-8")) > 380_000
        schema_owner_v2 = large_models + "model ExtraOwnerOnly {\n  id String @id\n}\n"

        # 1. Owner repo: commit 1 = old stale worktree; commit 2 = live prod; commit 3 = unshipped main
        #    Then DETACH working tree back to commit 1 (proving zero-checkout Git-object auditing ignores stale working tree!)
        r_owner, owner_stale_sha = make_repo(
            "prod-owner",
            {
                "prisma/schema.prisma": "model AncientStaleWorktree { id String @id }\n",
                "prisma/migrations/001_init/migration.sql": "CREATE TABLE users (id TEXT PRIMARY KEY);\n",
                "src/shared/a.ts": "export const A = 0;\n",
                "src/shared/b.ts": "export const B = 0;\n",
                "src/shared/unimported.ts": "export const UNUSED = 1;\n",
            },
            "2026-12-01T10:00:00Z",
        )
        (r_owner / "prisma/schema.prisma").write_text(schema_owner_v2, encoding="utf-8")
        (r_owner / "src/shared/a.ts").write_text("export const A = 1;\n", encoding="utf-8")
        (r_owner / "src/shared/b.ts").write_text("export const B = 1;\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=r_owner, check=True, env=git_env)
        subprocess.run(["git", "commit", "-q", "-m", "feat: live prod commit"], cwd=r_owner, check=True, env=git_env)
        owner_live_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=r_owner, text=True).strip()

        (r_owner / "src/shared/a.ts").write_text("export const A = 2; // unshipped on main\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=r_owner, check=True, env=git_env)
        subprocess.run(["git", "commit", "-q", "-m", "feat: unshipped main edit"], cwd=r_owner, check=True, env=git_env)
        # Simulate another agent leaving prod-owner working tree detached on ancient commit 1!
        subprocess.run(["git", "checkout", "-q", "--detach", owner_stale_sha], cwd=r_owner, check=True, env=git_env)

        r_coowner, _ = make_repo(
            "prod-coowner",
            {
                "prisma/migrations/001_init/migration.sql": "CREATE TABLE users (id TEXT PRIMARY KEY);\n",
                "prisma/migrations/099_coowner_tables/migration.sql": "CREATE TABLE analytics_x (id TEXT PRIMARY KEY);\n",
            },
            "2026-12-06T11:00:00Z",
        )

        # Consumer repo: commit 1 = live prod; commit 2 = dirty feature branch checked out on disk!
        r_consumer, consumer_live_sha = make_repo(
            "prod-consumer",
            {
                "prisma/schema.prisma": large_models,
                "src/shared/a.ts": "export const A = 1;\n",
                "src/shared/b.ts": "export const B = 0;\n",
            },
            "2026-12-06T10:00:00Z",
        )
        subprocess.run(["git", "checkout", "-q", "-b", "feat/other-agent"], cwd=r_consumer, check=True, env=git_env)
        (r_consumer / "src/shared/a.ts").write_text("export const A = 999; // uncommitted/branch noise\n", encoding="utf-8")

        cfg = {
            "products": [
                {"id": "prod-owner", "repo_path": str(r_owner), "shared_db_group": "pg_main", "shared_db_owner": True},
                {"id": "prod-coowner", "repo_path": str(r_coowner), "shared_db_group": "pg_main", "migrations_mode": "co_owner", "depends_on": ["prod-owner"]},
                {"id": "prod-consumer", "repo_path": str(r_consumer), "shared_db_group": "pg_main", "migrations_mode": "consumer", "depends_on": ["prod-owner"]},
            ],
            "shared_code_mirrors": [
                {
                    "name": "owner-live-to-consumer-live-subset",
                    "from": "prod-owner",
                    "to": "prod-consumer",
                    "mode": "subset",
                    "from_ref": "live",
                    "to_ref": "live",
                    "paths": ["src/shared/"],
                },
            ],
        }

        rep = analyze_cross_repo_coupling(
            cfg,
            live_shas={"prod-owner": owner_live_sha, "prod-consumer": consumer_live_sha},
        )
        s = rep["summary"]
        assert rep["scan_methods"]["prod-owner"] == "git_object_tree"
        assert rep["products_refs"]["prod-owner"]["worktree_behind_commits"] == 2
        assert rep["products_refs"]["prod-owner"]["worktree_warning"] != ""
        assert s["skipped_too_large_count"] == 0
        # Schema compared from owner `main` (411KB) vs consumer `main` (380KB), NOT ancient stale worktree on disk!
        assert s["schema_drifts"] == 1
        assert rep["schema_findings"][0]["owner"]["bytes"] > 380_000
        assert s["migration_drifts"] == 0
        assert s["migrations_missing_in_peer"] == 0
        # Mirror compared from owner LIVE vs consumer LIVE (ignoring consumer dirty working tree edit A=999!)
        assert s["mirror_pairs_checked"] == 2
        assert s["mirrors_in_sync"] == 1
        assert s["mirror_drifts"] == 1
        assert s["mirror_files_missing"] == 0
        assert s["has_dependency_cycle"] is False

        print(json.dumps({
            "self_test": "PASS",
            "version": VERSION,
            "offline_only": True,
            "zero_checkout_git_object_tree": True,
            "stale_worktree_behind_detected": rep["products_refs"]["prod-owner"]["worktree_behind_commits"],
            "large_380kb_schema_from_ref_ok": True,
            "live_to_live_subset_mirror_ok": True,
            "co_owner_zero_false_missing_migrations": True,
            "worktree_audit_note_in_summary": "does NOT affect audit accuracy" in str(rep["summary"].get("worktree_audit_note", "")),
            "has_dependency_cycle": False,
        }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Zero-Checkout Git-Object Cross-Repo Coupling & Shared Migration Detector (v{VERSION})")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--products-file", default="", help="Path to multi-product JSON config (default ~/FractalOps/products.json)")
    parser.add_argument("--repo-paths", default="", help="Comma-separated local repo paths if no products.json")
    parser.add_argument("--target-product", default="", help="Optional product ID to evaluate pre-merge downstream impact")
    parser.add_argument("--fetch", action="store_true", help="Opt-in read-only `git fetch origin <branch>` before reading Git objects (requires FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--default-ref", default="", help="Optional default ref for all products (e.g. 'live' or 'origin/main')")
    parser.add_argument("--live-shas", default="", help="Comma-separated live prod SHAs for from_ref/to_ref=live (e.g. prod-owner=abc1234)")
    parser.add_argument("--done-gate-json", default="", help="Optional JSON output file from fops_done_gate.py to resolve live SHAs")
    parser.add_argument("--resolve-live", action="store_true", help="Opt-in (FOPS_OFFLINE_ONLY=0): query fops_done_gate live endpoints/Fly for live SHAs")
    parser.add_argument("--similarity", type=float, default=0.72, help="Token Jaccard threshold for undeclared shared modules")
    parser.add_argument("--scan-undeclared-clones", action="store_true", help="Also run heuristic clone scan outside declared shared_code_mirrors")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    cfg: dict[str, Any] = {"products": []}
    prod_file = Path(args.products_file).expanduser() if args.products_file else (Path.home() / "FractalOps" / "products.json")
    if prod_file.is_file():
        cfg = json.loads(prod_file.read_text(encoding="utf-8"))
    elif args.repo_paths:
        for raw_p in args.repo_paths.split(","):
            rp = Path(raw_p.strip()).expanduser().resolve()
            if rp.is_dir():
                cfg["products"].append({"id": rp.name, "repo_path": str(rp)})

    if not cfg.get("products"):
        print(json.dumps({"ok": True, "version": VERSION, "note": "No ~/FractalOps/products.json or --repo-paths provided."}))
        return 0

    live_shas: dict[str, str] = {}
    if args.done_gate_json:
        dg_p = Path(args.done_gate_json).expanduser()
        if dg_p.is_file():
            live_shas.update(extract_live_shas_from_done_gate(json.loads(dg_p.read_text(encoding="utf-8"))))

    if args.resolve_live and os.environ.get("FOPS_OFFLINE_ONLY", "1").strip() != "1":
        try:
            from fops_done_gate import audit_products_portfolio  # type: ignore
            dg_rep = audit_products_portfolio(cfg, check_health=True, check_fly=True, check_gh_runs=False, allow_fetch=args.fetch)
            live_shas.update(extract_live_shas_from_done_gate(dg_rep))
        except Exception:
            pass

    if args.live_shas:
        for pair in args.live_shas.split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k.strip() and v.strip():
                    live_shas[k.strip()] = v.strip()

    rep = analyze_cross_repo_coupling(
        cfg,
        target_product=args.target_product.strip(),
        similarity_threshold=args.similarity,
        scan_undeclared_clones=bool(args.scan_undeclared_clones),
        live_shas=live_shas,
        allow_fetch=bool(args.fetch),
        default_ref=args.default_ref.strip(),
    )
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
