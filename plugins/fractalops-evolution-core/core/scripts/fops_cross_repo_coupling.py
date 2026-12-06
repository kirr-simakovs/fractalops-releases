#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Evolution v1.5.0 — Option B: Cross-Repo Coupling, Shared DB Migration Parity & Deploy Order Engine
(`fops_cross_repo_coupling.py`, Python 3.9+ stdlib only, 100% local read-only, ZERO network egress).

Prevents silent cross-product breakage when multiple repositories share a database or duplicated modules:
1. Shared DB Migrations & Schema Parity:
   - Discovers SQL / Prisma / Alembic / Supabase / Drizzle migration & schema files across every product
     in `~/FractalOps/products.json` (or `--repo-paths`).
   - Detects `MIGRATION_CONTENT_DRIFT` (same migration filename with different SHA-256 across repos) and
     `MIGRATION_MISSING_IN_PEER` (migration present in one repo sharing a DB group, missing in peer).
2. Duplicated Shared Code & Contract Drift:
   - Detects exact clones (`SHARED_CODE_EXACT_CLONE`) and diverged copies (`SHARED_CODE_DRIFT`) across
     repos using normalized relative paths, basenames, and Jaccard line/token similarity (>= 0.65) on
     shared helpers, types, contracts, and schemas.
   - Identifies which repo modified the diverged module most recently via read-only `git log -1`.
3. Pre-Merge Deploy Order Engine (`deploy_order`):
   - Computes topological deploy sequence from explicit `depends_on` / `shared_db_owner` edges plus
     inferred migration ownership and highlights exact rollout order before merge
     (e.g. "Deploy repo-db-owner first, then sync & deploy repo-consumer").
   - Flags circular dependencies (`CIRCULAR_COUPLING_ALERT`).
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

VERSION = "1.5.0"

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".next", ".nuxt", ".turbo", ".cache", "coverage", ".pytest_cache", "target",
    ".mypy_cache", "vendor", ".idea", ".vscode",
}

CODE_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sql",
    ".prisma", ".graphql", ".gql", ".proto", ".yaml", ".yml",
}

GENERIC_BASENAMES = {
    "index.ts", "index.tsx", "index.js", "index.mjs", "main.py", "app.py",
    "__init__.py", "utils.py", "utils.ts", "helpers.py", "helpers.ts",
    "config.py", "config.ts", "types.ts", "constants.ts", "constants.py",
    "settings.py", "layout.tsx", "page.tsx", "route.ts", "ci.yml", "deploy.yml",
    "docker-compose.yml", "package.json", "tsconfig.json",
}

MIGRATION_DIR_HINTS = (
    "migrations/",
    "migrate/",
    "alembic/versions/",
    "prisma/migrations/",
    "supabase/migrations/",
    "drizzle/",
    "db/schema",
)

MAX_FILE_BYTES = 262144  # 256 KB safety cap for fast local scans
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


def _is_migration_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    if any(h in low for h in MIGRATION_DIR_HINTS):
        if low.endswith((".sql", ".py", ".ts", ".js", ".prisma")):
            return True
    if low.endswith("schema.prisma") or low.endswith("schema.sql"):
        return True
    return False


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
    code_files: list[dict[str, Any]] = []
    if not repo_path.is_dir():
        return {"id": repo_id, "ok": False, "error": f"repo_not_found:{repo_path}", "migrations": {}, "code_files": []}

    for dirpath, dirnames, filenames in os.walk(repo_path, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            ext = fpath.suffix.lower()
            if ext not in CODE_EXTS:
                continue
            try:
                st = fpath.stat()
            except OSError:
                continue
            if st.st_size == 0 or st.st_size > MAX_FILE_BYTES:
                continue
            rel = fpath.relative_to(repo_path).as_posix()
            raw_bytes = fpath.read_bytes()
            sha = hashlib.sha256(raw_bytes).hexdigest()
            text = raw_bytes.decode("utf-8", errors="ignore")
            norm = _normalize_text(text)
            norm_sha = hashlib.sha256(norm.encode("utf-8")).hexdigest() if norm else sha

            if _is_migration_path(rel):
                # Key by migration filename (or parent/filename for prisma timestamp folders)
                parts = rel.split("/")
                m_key = f"{parts[-2]}/{parts[-1]}" if len(parts) >= 2 and fname == "migration.sql" else fname
                migrations[m_key] = {
                    "rel_path": rel,
                    "sha256": sha,
                    "norm_sha256": norm_sha,
                    "bytes": len(raw_bytes),
                }
            else:
                tokens = set(TOKEN_RE.findall(norm))
                if len(tokens) < 6:
                    continue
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
        "migrations": migrations,
        "code_files": code_files,
    }


def compute_deploy_order(
    product_ids: list[str],
    edges: dict[str, set[str]],
    reasons: dict[tuple[str, str], list[str]],
) -> dict[str, Any]:
    # Edge u -> v means "deploy u BEFORE v"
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


def analyze_cross_repo_coupling(
    products_cfg: dict[str, Any],
    *,
    target_product: str = "",
    similarity_threshold: float = 0.65,
) -> dict[str, Any]:
    raw_products = products_cfg.get("products") if isinstance(products_cfg, dict) else []
    products = [p for p in raw_products if isinstance(p, dict)]

    scanned: dict[str, dict[str, Any]] = {}
    repo_paths: dict[str, Path] = {}
    db_groups: dict[str, list[str]] = defaultdict(list)
    explicit_depends: dict[str, list[str]] = {}
    explicit_shared_paths: dict[str, list[str]] = {}
    db_owners: dict[str, str] = {}

    for p in products:
        pid = str(p.get("id") or p.get("name") or "").strip()
        if not pid:
            continue
        rp = Path(str(p.get("repo_path") or ".")).expanduser().resolve()
        repo_paths[pid] = rp
        scanned[pid] = scan_repo_artifacts(pid, rp)
        if p.get("shared_db_group"):
            grp = str(p["shared_db_group"]).strip()
            db_groups[grp].append(pid)
            if p.get("shared_db_owner"):
                db_owners[grp] = pid
        if isinstance(p.get("depends_on"), list):
            explicit_depends[pid] = [str(x).strip() for x in p["depends_on"] if str(x).strip()]
        if isinstance(p.get("shared_code_paths"), list):
            explicit_shared_paths[pid] = [str(x).strip() for x in p["shared_code_paths"] if str(x).strip()]

    product_ids = list(scanned.keys())

    # 1. Shared DB Migrations & Schema Parity
    # Auto-group repos that share at least 1 migration filename if no explicit shared_db_group was configured
    mig_index: dict[str, list[str]] = defaultdict(list)
    for pid, sc in scanned.items():
        for m_key in sc["migrations"]:
            mig_index[m_key].append(pid)

    if not db_groups:
        auto_peers: set[str] = set()
        for m_key, owners in mig_index.items():
            if len(owners) >= 2:
                auto_peers.update(owners)
        if len(auto_peers) >= 2:
            db_groups["auto_shared_migrations"] = sorted(auto_peers)

    migration_findings: list[dict[str, Any]] = []
    edges: dict[str, set[str]] = defaultdict(set)
    edge_reasons: dict[tuple[str, str], list[str]] = defaultdict(list)

    for grp_name, grp_pids in sorted(db_groups.items()):
        if len(grp_pids) < 2:
            continue
        all_keys: set[str] = set()
        for pid in grp_pids:
            all_keys.update(scanned[pid]["migrations"].keys())

        owner_pid = db_owners.get(grp_name, "")
        if not owner_pid:
            # Heuristic: repo with the most migrations in this DB group is upstream schema owner
            ranked = sorted(grp_pids, key=lambda x: (-len(scanned[x]["migrations"]), x))
            if len(scanned[ranked[0]]["migrations"]) > len(scanned[ranked[-1]]["migrations"]):
                owner_pid = ranked[0]

        for m_key in sorted(all_keys):
            present = {pid: scanned[pid]["migrations"][m_key] for pid in grp_pids if m_key in scanned[pid]["migrations"]}
            missing = [pid for pid in grp_pids if pid not in present]
            shas = {info["sha256"] for info in present.values()}

            if len(shas) > 1:
                # Same migration filename diverged byte-for-byte!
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
                    "action": f"Sync {m_key} byte-for-byte from {newest_pid} across {', '.join(sorted(present))} before merging/deploying.",
                })
                for peer in present:
                    if peer != newest_pid:
                        edges[newest_pid].add(peer)
                        edge_reasons[(newest_pid, peer)].append(f"owns newer migration {m_key}")

            if missing and present:
                migration_findings.append({
                    "severity": "HIGH",
                    "kind": "MIGRATION_MISSING_IN_PEER",
                    "db_group": grp_name,
                    "migration": m_key,
                    "present_in": sorted(present.keys()),
                    "missing_in": sorted(missing),
                    "action": f"Verify whether {m_key} must be mirrored to {', '.join(missing)} and deploy {sorted(present.keys())[0]} first.",
                })
                src_owner = owner_pid if owner_pid in present else sorted(present.keys())[0]
                for m_pid in missing:
                    edges[src_owner].add(m_pid)
                    edge_reasons[(src_owner, m_pid)].append(f"introduces DB migration {m_key}")

        if owner_pid:
            for peer in grp_pids:
                if peer != owner_pid:
                    edges[owner_pid].add(peer)
                    edge_reasons[(owner_pid, peer)].append(f"shared DB schema owner ({grp_name})")

    # 2. Duplicated Shared Code & Contract Drift across repos
    by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_base: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_norm_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for pid in product_ids:
        for cf in scanned[pid]["code_files"]:
            by_rel[cf["rel_path"]].append(cf)
            by_base[cf["basename"]].append(cf)
            by_norm_sha[cf["norm_sha256"]].append(cf)

    shared_code_findings: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str, str, str]] = set()

    def _record_pair(a: dict[str, Any], b: dict[str, Any], sim: float, match_reason: str) -> None:
        key = tuple(sorted([(a["repo"], a["rel_path"]), (b["repo"], b["rel_path"])]))
        flat_key = (key[0][0], key[0][1], key[1][0], key[1][1])
        if flat_key in seen_pairs:
            return
        seen_pairs.add(flat_key)
        same_bytes = a["sha256"] == b["sha256"]
        if same_bytes:
            shared_code_findings.append({
                "severity": "INFO",
                "kind": "SHARED_CODE_EXACT_CLONE",
                "match_reason": match_reason,
                "similarity": 1.0,
                "files": [
                    {"repo": a["repo"], "path": a["rel_path"], "sha256": a["sha256"][:12]},
                    {"repo": b["repo"], "path": b["rel_path"], "sha256": b["sha256"][:12]},
                ],
                "action": "Identical duplicated module across repos — any future edit must be mirrored to both.",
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
                "action": f"Reconcile diverged shared module: {newer['repo']}:{newer['rel_path']} is newer than {older['repo']}:{older['rel_path']}.",
            })

    # Exact normalized content clones across repos
    for nsha, group in by_norm_sha.items():
        repos_in_grp = {g["repo"] for g in group}
        if len(repos_in_grp) >= 2:
            for i in range(len(group)):
                for j in range(i + 1, len(group)):
                    if group[i]["repo"] != group[j]["repo"]:
                        _record_pair(group[i], group[j], 1.0, "exact_normalized_hash")

    # Diverged files sharing same relative path or non-generic basename with token similarity >= threshold
    for bucket_name, bucket in (("same_relative_path", by_rel), ("same_basename", by_base)):
        for name_key, group in bucket.items():
            if bucket_name == "same_basename" and name_key in GENERIC_BASENAMES:
                continue
            repos_in_grp = {g["repo"] for g in group}
            if len(repos_in_grp) < 2:
                continue
            for i in range(len(group)):
                for j in range(i + 1, len(group)):
                    if group[i]["repo"] == group[j]["repo"]:
                        continue
                    sim = _jaccard_tokens(group[i]["tokens"], group[j]["tokens"])
                    if sim >= similarity_threshold or bucket_name == "same_relative_path" and sim >= 0.45:
                        _record_pair(group[i], group[j], sim, bucket_name)

    # 3. Explicit depends_on edges (if B depends_on A -> deploy A BEFORE B)
    for pid, deps in explicit_depends.items():
        for dep in deps:
            if dep in scanned:
                edges[dep].add(pid)
                edge_reasons[(dep, pid)].append(f"{pid} declares depends_on {dep}")

    deploy_order = compute_deploy_order(product_ids, edges, edge_reasons)

    # 4. Target product pre-merge blast radius (if --target-product given)
    target_impact: dict[str, Any] = {}
    if target_product and target_product in repo_paths:
        changed = _git_changed_files(repo_paths[target_product])
        touched_migs = [f for f in changed if _is_migration_path(f)]
        downstream = sorted(edges.get(target_product, set()))
        target_impact = {
            "target_product": target_product,
            "changed_files_count": len(changed),
            "touched_migrations": touched_migs,
            "downstream_products_to_verify": downstream,
            "pre_merge_warning": (
                f"Touches {len(touched_migs)} migration(s) — deploy {target_product} BEFORE {', '.join(downstream) or 'consumers'}"
                if touched_migs
                else (f"Verify downstream compatibility with {', '.join(downstream)}" if downstream else "No downstream coupling alerts")
            ),
        }

    critical_count = sum(1 for f in migration_findings if f["severity"] == "CRITICAL")
    drift_code_count = sum(1 for f in shared_code_findings if f["kind"] == "SHARED_CODE_DRIFT")
    ok = (critical_count == 0) and (not deploy_order["has_cycle"])

    return {
        "schema_version": "fractalops_cross_repo_coupling_v1.5.0",
        "version": VERSION,
        "offline_only": True,
        "products_scanned": len(product_ids),
        "ok": ok,
        "summary": {
            "migration_drifts": sum(1 for f in migration_findings if f["kind"] == "MIGRATION_CONTENT_DRIFT"),
            "migrations_missing_in_peer": sum(1 for f in migration_findings if f["kind"] == "MIGRATION_MISSING_IN_PEER"),
            "shared_code_drifts": drift_code_count,
            "shared_code_exact_clones": sum(1 for f in shared_code_findings if f["kind"] == "SHARED_CODE_EXACT_CLONE"),
            "has_dependency_cycle": deploy_order["has_cycle"],
        },
        "deploy_order": deploy_order,
        "migration_findings": migration_findings[:50],
        "shared_code_findings": shared_code_findings[:50],
        "target_impact": target_impact,
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="fops_coupling_test_") as tmp:
        root = Path(tmp)
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }

        def make_repo(name: str, files: dict[str, str], commit_ts: str) -> Path:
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
            return rp

        shared_v1 = (
            "def validate_billing_payload(customer_id, plan_tier, seats, cap_usd):\n"
            "    if not customer_id or seats < 1 or cap_usd < 0:\n"
            "        raise ValueError('invalid billing payload')\n"
            "    return {'customer_id': customer_id, 'tier': plan_tier, 'seats': seats, 'cap_usd': cap_usd}\n"
        )
        shared_v2 = shared_v1 + "def compute_overage_guard(used_usd, cap_usd):\n    return max(0.0, cap_usd - used_usd)\n"

        r_core = make_repo("prod-core", {
            "migrations/001_users.sql": "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL);\n",
            "migrations/002_billing_ledger.sql": "CREATE TABLE billing_ledger (id TEXT PRIMARY KEY, micro_usd BIGINT NOT NULL);\n",
            "shared/billing_contract.py": shared_v2,
        }, "2026-12-06T12:00:00Z")

        r_worker = make_repo("prod-worker", {
            "migrations/001_users.sql": "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL, role TEXT);\n",
            "shared/billing_contract.py": shared_v2,
        }, "2026-12-06T11:00:00Z")

        r_web = make_repo("prod-web", {
            "shared/billing_contract.py": shared_v1,
        }, "2026-12-06T10:00:00Z")

        cfg = {
            "products": [
                {"id": "prod-core", "repo_path": str(r_core), "shared_db_group": "main_pg", "shared_db_owner": True},
                {"id": "prod-worker", "repo_path": str(r_worker), "shared_db_group": "main_pg", "depends_on": ["prod-core"]},
                {"id": "prod-web", "repo_path": str(r_web), "depends_on": ["prod-worker"]},
            ]
        }

        rep = analyze_cross_repo_coupling(cfg, target_product="prod-core")
        assert rep["ok"] is False, "Expected CRITICAL migration content drift to set ok=False"
        assert rep["summary"]["migration_drifts"] == 1
        assert rep["summary"]["migrations_missing_in_peer"] == 1
        assert rep["summary"]["shared_code_drifts"] >= 1
        assert rep["summary"]["shared_code_exact_clones"] >= 1
        assert rep["deploy_order"]["has_cycle"] is False
        assert rep["deploy_order"]["ordered_products"] == ["prod-core", "prod-worker", "prod-web"]

        print(json.dumps({
            "self_test": "PASS",
            "version": VERSION,
            "offline_only": True,
            "migration_drifts_caught": rep["summary"]["migration_drifts"],
            "missing_peer_migrations_caught": rep["summary"]["migrations_missing_in_peer"],
            "shared_code_drifts_caught": rep["summary"]["shared_code_drifts"],
            "deploy_order": rep["deploy_order"]["ordered_products"],
        }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Cross-Repo Coupling & Shared Migration Detector (v{VERSION})")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--products-file", default="", help="Path to multi-product JSON config (default ~/FractalOps/products.json)")
    parser.add_argument("--repo-paths", default="", help="Comma-separated local repo paths if no products.json")
    parser.add_argument("--target-product", default="", help="Optional product ID to evaluate pre-merge downstream impact")
    parser.add_argument("--similarity", type=float, default=0.65, help="Token Jaccard threshold for diverged shared modules (default 0.65)")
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

    rep = analyze_cross_repo_coupling(cfg, target_product=args.target_product.strip(), similarity_threshold=args.similarity)
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
