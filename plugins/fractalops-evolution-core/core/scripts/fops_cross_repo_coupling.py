#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Evolution v1.5.1 — Option B: Zero-Noise Cross-Repo Coupling, Shared DB Migration Parity & Deploy Order Engine
(`fops_cross_repo_coupling.py`, Python 3.9+ stdlib only, 100% local read-only, ZERO network egress).

High-signal production architecture (zero worktree noise, zero false cycles, zero false consumer alarms):
1. Tracked-Files-Only Scanning (`git ls-files -z`):
   - Automatically skips untracked `.claude/worktrees/`, agent sandboxes, `.gitignore`d outputs, `node_modules/`, `dist/`.
2. Role-Aware Shared DB Migrations & Schema Parity (`migrations_mode`: `"owner"` | `"mirror"` | `"consumer"` or `schema_check_only: true`):
   - Between `"owner"` and `"mirror"` repos: verifies byte-for-byte SHA-256 parity of migration files (`MIGRATION_CONTENT_DRIFT`, `MIGRATION_MISSING_IN_PEER`).
   - For `"consumer"` (`schema_check_only: true`) repos: NEVER demands duplicate SQL migration history; checks `schema.prisma` / `schema.sql` parity directly against the DB owner (`SCHEMA_CONTENT_DRIFT` vs `schema_parity_ok`).
3. Authoritative Pre-Merge Deploy Order (`depends_on` + `shared_db_owner` > heuristics):
   - Explicit `depends_on` and `shared_db_owner` edges are authoritative; inferred edges NEVER reverse or create cycles against authoritative edges (downstream drift is surfaced as a finding, not a fake cycle).
4. Declared Shared Code Mirrors (`shared_code_mirrors: [{name, from, to, paths}]`):
   - Byte-identical files inside declared mirrors are `OK` (`mirrors_in_sync`, zero noise!).
   - Diverged or missing files inside declared mirrors emit high-signal `MIRROR_DRIFT` / `MIRROR_FILE_MISSING` with `newer_repo`.
   - When `shared_code_mirrors` is configured, noisy undeclared heuristic clone scans stay off by default (opt-in via `--scan-undeclared-clones`).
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

VERSION = "1.5.1"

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

MAX_FILE_BYTES = 262144
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")


def _run_ro(cmd: list[str], cwd: Path, timeout: int = 10) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, check=False, shell=False)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def _git_last_commit_ts(repo_path: Path, rel_path: str) -> int:
    rc, out = _run_ro(["git", "log", "-1", "--format=%ct", "--", rel_path], cwd=repo_path, timeout=6)
    if rc == 0 and out.strip().isdigit():
        return int(out.strip())
    try:
        return int((repo_path / rel_path).stat().st_mtime)
    except OSError:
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


def scan_repo_artifacts(repo_id: str, repo_path: Path) -> dict[str, Any]:
    migrations: dict[str, dict[str, Any]] = {}
    schemas: dict[str, dict[str, Any]] = {}
    all_files_map: dict[str, dict[str, Any]] = {}
    code_files: list[dict[str, Any]] = []

    if not repo_path.is_dir():
        return {
            "id": repo_id, "ok": False, "error": f"repo_not_found:{repo_path}",
            "scan_method": "missing", "migrations": {}, "schemas": {}, "all_files": {}, "code_files": [],
        }

    rel_paths, scan_method = _list_repo_files(repo_path)
    for rel in rel_paths:
        fpath = repo_path / rel
        if not fpath.is_file() or fpath.is_symlink():
            continue
        try:
            st = fpath.stat()
        except OSError:
            continue
        if st.st_size == 0 or st.st_size > MAX_FILE_BYTES:
            continue

        ext = fpath.suffix.lower()
        fname = fpath.name
        raw_bytes = fpath.read_bytes()
        sha = hashlib.sha256(raw_bytes).hexdigest()
        all_files_map[rel] = {"rel_path": rel, "sha256": sha, "bytes": len(raw_bytes)}

        if ext not in CODE_EXTS and fname.lower() not in SCHEMA_FILENAMES:
            continue

        text = raw_bytes.decode("utf-8", errors="ignore")
        norm = _normalize_text(text)
        norm_sha = hashlib.sha256(norm.encode("utf-8")).hexdigest() if norm else sha

        if _is_schema_file(rel):
            schemas[fname.lower()] = {
                "rel_path": rel, "sha256": sha, "norm_sha256": norm_sha, "bytes": len(raw_bytes),
            }
        elif _is_migration_file(rel):
            parts = rel.split("/")
            m_key = f"{parts[-2]}/{parts[-1]}" if len(parts) >= 2 and fname == "migration.sql" else fname
            migrations[m_key] = {
                "rel_path": rel, "sha256": sha, "norm_sha256": norm_sha, "bytes": len(raw_bytes),
            }
        elif not _is_test_file(rel):
            lines_count = len(norm.splitlines())
            tokens = set(TOKEN_RE.findall(norm))
            if lines_count >= 10 and len(tokens) >= 15:
                code_files.append({
                    "repo": repo_id,
                    "rel_path": rel,
                    "basename": fname,
                    "sha256": sha,
                    "norm_sha256": norm_sha,
                    "bytes": len(raw_bytes),
                    "tokens": tokens,
                })

    return {
        "id": repo_id,
        "repo_path": str(repo_path),
        "ok": True,
        "scan_method": scan_method,
        "migrations": migrations,
        "schemas": schemas,
        "all_files": all_files_map,
        "code_files": code_files,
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


def _evaluate_declared_mirrors(
    mirrors_cfg: list[dict[str, Any]],
    scanned: dict[str, dict[str, Any]],
    repo_paths: dict[str, Path],
) -> tuple[list[dict[str, Any]], int, int]:
    findings: list[dict[str, Any]] = []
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
        src_files = scanned[src_id]["all_files"]
        dst_files = scanned[dst_id]["all_files"]
        raw_paths = m.get("paths") or []
        if not isinstance(raw_paths, list):
            continue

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
                if pat.endswith("/") or any(k.startswith(pat + "/") for k in src_files):
                    pref = pat.rstrip("/") + "/"
                    matched_src = sorted(k for k in src_files if k.startswith(pref))
                    pairs = [(k, k) for k in matched_src]
                    # Also check extra files present only in dst under same mirror dir
                    for dk in sorted(k for k in dst_files if k.startswith(pref)):
                        if dk not in src_files:
                            pairs.append((dk, dk))
                else:
                    pairs = [(pat, pat)]

            for sp, dp in pairs:
                checked_pairs += 1
                s_info = src_files.get(sp)
                d_info = dst_files.get(dp)
                if s_info and not d_info:
                    findings.append({
                        "severity": "HIGH",
                        "kind": "MIRROR_FILE_MISSING",
                        "mirror": name,
                        "from": f"{src_id}:{sp}",
                        "to": f"{dst_id}:{dp}",
                        "action": f"Sync missing mirrored file {sp} from {src_id} to {dst_id}:{dp}.",
                    })
                elif d_info and not s_info:
                    findings.append({
                        "severity": "MEDIUM",
                        "kind": "MIRROR_EXTRA_FILE_IN_TARGET",
                        "mirror": name,
                        "from": f"{src_id}:{sp}",
                        "to": f"{dst_id}:{dp}",
                        "action": f"Verify extra file {dp} in {dst_id} not present in source {src_id}.",
                    })
                elif s_info and d_info:
                    if s_info["sha256"] == d_info["sha256"]:
                        in_sync_count += 1
                    else:
                        ts_s = _git_last_commit_ts(repo_paths[src_id], sp)
                        ts_d = _git_last_commit_ts(repo_paths[dst_id], dp)
                        newer = src_id if ts_s >= ts_d else dst_id
                        findings.append({
                            "severity": "HIGH",
                            "kind": "MIRROR_DRIFT",
                            "mirror": name,
                            "newer_repo": newer,
                            "files": [
                                {"repo": src_id, "path": sp, "sha256": s_info["sha256"][:12], "last_modified_ts": ts_s},
                                {"repo": dst_id, "path": dp, "sha256": d_info["sha256"][:12], "last_modified_ts": ts_d},
                            ],
                            "action": f"Re-sync declared mirror '{name}': {src_id}:{sp} != {dst_id}:{dp} (newer: {newer}).",
                        })

    return findings, in_sync_count, checked_pairs


def analyze_cross_repo_coupling(
    products_cfg: dict[str, Any],
    *,
    target_product: str = "",
    similarity_threshold: float = 0.72,
    scan_undeclared_clones: bool = False,
) -> dict[str, Any]:
    raw_products = products_cfg.get("products") if isinstance(products_cfg, dict) else []
    products = [p for p in raw_products if isinstance(p, dict)]
    declared_mirrors = products_cfg.get("shared_code_mirrors") if isinstance(products_cfg, dict) else []
    if not isinstance(declared_mirrors, list):
        declared_mirrors = []

    scanned: dict[str, dict[str, Any]] = {}
    repo_paths: dict[str, Path] = {}
    db_groups: dict[str, list[str]] = defaultdict(list)
    db_owners: dict[str, str] = {}
    mig_modes: dict[str, str] = {}
    explicit_depends: dict[str, list[str]] = {}

    for p in products:
        pid = str(p.get("id") or p.get("name") or "").strip()
        if not pid:
            continue
        rp = Path(str(p.get("repo_path") or ".")).expanduser().resolve()
        repo_paths[pid] = rp
        scanned[pid] = scan_repo_artifacts(pid, rp)

        # Resolve migrations role: owner | mirror | consumer
        raw_mode = str(p.get("migrations_mode") or p.get("migrations") or "").strip().lower()
        if p.get("schema_check_only") is True or raw_mode in ("consumer", "schema_only", "schema_check_only", "none"):
            mig_modes[pid] = "consumer"
        elif p.get("shared_db_owner") is True or raw_mode == "owner":
            mig_modes[pid] = "owner"
        elif raw_mode == "mirror":
            mig_modes[pid] = "mirror"
        else:
            mig_modes[pid] = "auto"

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

        # 2a. Migration file parity ONLY among owner + mirror (skip consumer / schema_check_only!)
        mig_peers = [pid for pid in grp_pids if mig_modes[pid] != "consumer"]
        if len(mig_peers) >= 2:
            all_keys: set[str] = set()
            for pid in mig_peers:
                all_keys.update(scanned[pid]["migrations"].keys())

            for m_key in sorted(all_keys):
                present = {pid: scanned[pid]["migrations"][m_key] for pid in mig_peers if m_key in scanned[pid]["migrations"]}
                missing = [pid for pid in mig_peers if pid not in present]
                shas = {info["sha256"] for info in present.values()}

                if len(shas) > 1:
                    detail = {}
                    newest_pid = ""
                    newest_ts = -1
                    for pid, info in present.items():
                        ts = _git_last_commit_ts(repo_paths[pid], info["rel_path"])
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
                        "action": f"Sync {m_key} byte-for-byte from {newest_pid} across {', '.join(sorted(present))} before merge.",
                    })
                    for peer in present:
                        if peer != newest_pid:
                            _add_heuristic_edge_safe(edges, edge_reasons, newest_pid, peer, f"newer migration {m_key}")

                if missing and present:
                    migration_findings.append({
                        "severity": "HIGH",
                        "kind": "MIGRATION_MISSING_IN_PEER",
                        "db_group": grp_name,
                        "migration": m_key,
                        "present_in": sorted(present.keys()),
                        "missing_in": sorted(missing),
                        "action": f"Mirror {m_key} to {', '.join(missing)} (or mark consumer with migrations_mode='consumer').",
                    })
                    src_owner = owner_pid if owner_pid in present else sorted(present.keys())[0]
                    for m_pid in missing:
                        _add_heuristic_edge_safe(edges, edge_reasons, src_owner, m_pid, f"introduces DB migration {m_key}")

        # 2b. Schema parity check (`schema.prisma`, `schema.sql`) for ALL peers including `consumer` vs owner!
        if owner_pid and scanned[owner_pid]["schemas"]:
            for s_name, owner_s in sorted(scanned[owner_pid]["schemas"].items()):
                for peer in grp_pids:
                    if peer == owner_pid:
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
                            "owner": {"repo": owner_pid, "path": owner_s["rel_path"], "sha256": owner_s["sha256"][:12]},
                            "peer": {"repo": peer, "path": peer_s["rel_path"], "sha256": peer_s["sha256"][:12], "role": mig_modes[peer]},
                            "action": f"Sync {s_name} between owner {owner_pid} and {peer} before deploy.",
                        })

    # 3. Declared Shared Code Mirrors (0 noise for in-sync copies!)
    mirror_findings, mirrors_in_sync, mirror_pairs_checked = _evaluate_declared_mirrors(declared_mirrors, scanned, repo_paths)
    for mf in mirror_findings:
        if mf["kind"] == "MIRROR_DRIFT" and mf.get("files"):
            newer = mf.get("newer_repo", "")
            for fobj in mf["files"]:
                other = fobj["repo"]
                if newer and other and other != newer:
                    _add_heuristic_edge_safe(edges, edge_reasons, newer, other, f"mirror drift {mf['mirror']}")

    # 4. Undeclared Heuristic Shared Code Scan (only when NO shared_code_mirrors declared, OR explicitly requested)
    shared_code_findings: list[dict[str, Any]] = []
    run_heuristics = (len(declared_mirrors) == 0) or scan_undeclared_clones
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

    critical_issues = (
        sum(1 for f in migration_findings if f["severity"] == "CRITICAL")
        + len(schema_findings)
        + sum(1 for f in mirror_findings if f["kind"] in ("MIRROR_DRIFT", "MIRROR_FILE_MISSING"))
    )
    ok = (critical_issues == 0) and (not deploy_order["has_cycle"])

    return {
        "schema_version": "fractalops_cross_repo_coupling_v1.5.1",
        "version": VERSION,
        "offline_only": True,
        "products_scanned": len(product_ids),
        "scan_methods": {pid: scanned[pid]["scan_method"] for pid in product_ids},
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
            "undeclared_code_drifts": sum(1 for f in shared_code_findings if f["kind"] == "SHARED_CODE_DRIFT"),
            "undeclared_exact_clones": sum(1 for f in shared_code_findings if f["kind"] == "SHARED_CODE_EXACT_CLONE"),
            "has_dependency_cycle": deploy_order["has_cycle"],
        },
        "deploy_order": deploy_order,
        "migration_findings": migration_findings[:50],
        "schema_findings": schema_findings[:50],
        "mirror_findings": mirror_findings[:50],
        "shared_code_findings": shared_code_findings[:50],
        "target_impact": target_impact,
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="fops_coupling_v151_test_") as tmp:
        root = Path(tmp)
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }

        def make_repo(name: str, files: dict[str, str], commit_ts: str, untracked_files: dict[str, str] | None = None) -> Path:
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
            for rel, content in (untracked_files or {}).items():
                p = rp / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            return rp

        schema_v1 = "model User {\n  id String @id\n  email String @unique\n}\n"
        mig_001 = "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL);\n"
        shared_lib_v1 = (
            "export function normalizeTenantKey(orgId: string, env: string, region: string) {\n"
            "  const cleanOrg = orgId.trim().toLowerCase();\n"
            "  const cleanEnv = env.trim().toLowerCase();\n"
            "  const cleanRegion = region.trim().toLowerCase();\n"
            "  if (!cleanOrg || !cleanEnv || !cleanRegion) {\n"
            "    throw new Error('Missing required tenant coordinates');\n"
            "  }\n"
            "  return `${cleanOrg}:${cleanEnv}:${cleanRegion}`;\n"
            "}\n"
            "export const TENANT_SCHEMA_VERSION = 1;\n"
        )
        shared_lib_v2 = shared_lib_v1.replace("TENANT_SCHEMA_VERSION = 1", "TENANT_SCHEMA_VERSION = 2")

        # 1. Owner repo (has migrations + schema.prisma + untracked .claude/worktrees duplicate that MUST be ignored!)
        r_owner = make_repo(
            "prod-owner",
            {
                "prisma/schema.prisma": schema_v1,
                "prisma/migrations/001_init/migration.sql": mig_001,
                "src/shared/tenant.ts": shared_lib_v2,
                "src/shared/synced.ts": shared_lib_v1,
            },
            "2026-12-06T12:00:00Z",
            untracked_files={
                ".claude/worktrees/agent-1/src/shared/tenant.ts": shared_lib_v1,
                ".claude/worktrees/agent-1/prisma/migrations/001_init/migration.sql": "DRIFTED UNTRACKED",
            },
        )
        # 2. Mirror repo (keeps identical migrations + schema + 1 synced mirror file + 1 drifted mirror file)
        r_mirror = make_repo(
            "prod-mirror",
            {
                "prisma/schema.prisma": schema_v1,
                "prisma/migrations/001_init/migration.sql": mig_001,
                "src/shared/tenant.ts": shared_lib_v1,
                "src/shared/synced.ts": shared_lib_v1,
            },
            "2026-12-06T11:00:00Z",
        )
        # 3. Consumer repo (`migrations_mode: consumer` -> NO migrations folder, ONLY schema.prisma matching owner!)
        r_consumer = make_repo(
            "prod-consumer",
            {
                "prisma/schema.prisma": schema_v1,
            },
            "2026-12-06T10:00:00Z",
        )
        # 4. Independent repo
        r_indep = make_repo("prod-indep", {"src/main.py": "print('ok')\n"}, "2026-12-06T09:00:00Z")

        cfg = {
            "products": [
                {"id": "prod-owner", "repo_path": str(r_owner), "shared_db_group": "pg_main", "shared_db_owner": True},
                {"id": "prod-mirror", "repo_path": str(r_mirror), "shared_db_group": "pg_main", "migrations_mode": "mirror", "depends_on": ["prod-owner"]},
                {"id": "prod-consumer", "repo_path": str(r_consumer), "shared_db_group": "pg_main", "migrations_mode": "consumer", "depends_on": ["prod-owner"]},
                {"id": "prod-indep", "repo_path": str(r_indep)},
            ],
            "shared_code_mirrors": [
                {"name": "owner-to-mirror-shared", "from": "prod-owner", "to": "prod-mirror", "paths": ["src/shared/"]},
            ],
        }

        rep = analyze_cross_repo_coupling(cfg, target_product="prod-owner")
        s = rep["summary"]
        assert rep["scan_methods"]["prod-owner"] == "git_ls_files"
        assert s["migration_drifts"] == 0, f"Expected 0 migration drifts (worktree ignored), got {s}"
        assert s["migrations_missing_in_peer"] == 0, f"Consumer must NOT trigger missing migrations, got {s}"
        assert s["schema_drifts"] == 0 and s["schemas_in_sync"] == 2
        assert s["has_dependency_cycle"] is False, f"False cycle detected: {rep['deploy_order']}"
        assert rep["deploy_order"]["ordered_products"][0] in ("prod-indep", "prod-owner")
        assert rep["deploy_order"]["ordered_products"].index("prod-owner") < rep["deploy_order"]["ordered_products"].index("prod-mirror")
        assert rep["deploy_order"]["ordered_products"].index("prod-owner") < rep["deploy_order"]["ordered_products"].index("prod-consumer")
        assert s["mirrors_in_sync"] == 1
        assert s["mirror_drifts"] == 1
        assert s["undeclared_exact_clones"] == 0

        print(json.dumps({
            "self_test": "PASS",
            "version": VERSION,
            "offline_only": True,
            "git_ls_files_worktree_ignored": True,
            "consumer_zero_false_missing_migrations": True,
            "schemas_in_sync": s["schemas_in_sync"],
            "has_dependency_cycle": s["has_dependency_cycle"],
            "mirrors_in_sync": s["mirrors_in_sync"],
            "mirror_drifts_caught": s["mirror_drifts"],
            "deploy_order": rep["deploy_order"]["ordered_products"],
        }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Zero-Noise Cross-Repo Coupling & Shared Migration Detector (v{VERSION})")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--products-file", default="", help="Path to multi-product JSON config (default ~/FractalOps/products.json)")
    parser.add_argument("--repo-paths", default="", help="Comma-separated local repo paths if no products.json")
    parser.add_argument("--target-product", default="", help="Optional product ID to evaluate pre-merge downstream impact")
    parser.add_argument("--similarity", type=float, default=0.72, help="Token Jaccard threshold for undeclared shared modules (default 0.72)")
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

    rep = analyze_cross_repo_coupling(
        cfg,
        target_product=args.target_product.strip(),
        similarity_threshold=args.similarity,
        scan_undeclared_clones=bool(args.scan_undeclared_clones),
    )
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
