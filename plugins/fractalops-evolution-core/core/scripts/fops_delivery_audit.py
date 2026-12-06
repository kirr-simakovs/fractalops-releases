#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
# Canonical Author: Kirr Simakovs | https://www.linkedin.com/in/kirr-simakovs-364a69190/ | https://github.com/kirr-simakovs | ai-lab@monosnap.ai
"""
FractalOps Evolution v1.3.2 — Delivery, Safe PR Queue & Live Prod-SHA Engine (`fops_delivery_audit.py`).

100% stdlib, strictly read-only, `FOPS_OFFLINE_ONLY=1` zero-egress by default.
v1.3.2 Upgrades (from live 125-PR / 4-repo Claude Code deployment):
  1. FULL PR FILE COVERAGE BY DEFAULT (`--max-file-lookups 0` = check ALL fetched PRs) + explicit
     `files_unchecked_prs` list whenever any PR's files were skipped or errored.
  2. STALE-CI MERGE GUARD (`--stale-ci-days 14`): Open PRs older than 14 days (e.g. 99d old) are
     NEVER marked `merge_ready`; they are routed to `triage` with `STALE_CI_RECHECK (rebase & re-run CI)`.
  3. FULL PR OUTPUT (`--show-all-prs` / default `--max-listed 500`): Zero silent truncation on 125+ PR queues.
  4. FIRST-CLASS `/health` PROD-SHA CONFIG: Supports `--health-map svc=url,...`, `--health-file <json>`,
     and auto-loads `~/FractalOps/health_endpoints.json` when `FOPS_OFFLINE_ONLY=0 --check-health` is passed.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

VERSION = "1.5.2"

FIX_RE = re.compile(r"^(?:fix|hotfix|bugfix|revert)(?:\([^)]+\))?!?:", re.IGNORECASE)
FIX_FALLBACK_RE = re.compile(r"\b(?:hotfix|bugfix|rollback|revert|fixup!|squash!)\b", re.IGNORECASE)
FEAT_RE = re.compile(r"^(?:feat|refactor|perf|build)(?:\([^)]+\))?!?:", re.IGNORECASE)
NOISE_RE = re.compile(r"^(?:docs|chore|style|ci|test)(?:\([^)]+\))?!?:", re.IGNORECASE)
GH_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
DPL_HTML_RE = re.compile(r"\bdpl=([A-Za-z0-9_-]{6,40})\b")
WORD_RE = re.compile(r"[a-z0-9]{3,}", re.IGNORECASE)
SHA_KEYS = ("rev", "sha", "git_sha", "commit", "commit_sha", "version_sha", "gh_sha")


def _run_ro(cmd: list[str], cwd: Path | None = None, timeout: int = 20) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            shell=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout_after_{timeout}s"
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)[:160]


def _module_bucket(rel_path: str) -> str:
    clean = rel_path.strip().lstrip("./")
    if not clean:
        return "(root)"
    parts = [p for p in clean.split("/") if p]
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _classify_commit(subject: str) -> str:
    s = subject.strip()
    if FIX_RE.search(s) or FIX_FALLBACK_RE.search(s):
        return "fix"
    if FEAT_RE.search(s):
        return "feat"
    if NOISE_RE.search(s):
        return "noise"
    return "other"


def _title_tokens(title: str) -> set[str]:
    stop = {"fix", "feat", "chore", "update", "add", "the", "and", "for", "with", "from"}
    return {w.lower() for w in WORD_RE.findall(title) if w.lower() not in stop}


def analyze_git_delivery(repo: Path, days: int = 30) -> dict[str, Any]:
    rc_head, head_out, _ = _run_ro(["git", "rev-parse", "--short=12", "HEAD"], repo)
    if rc_head != 0 or not head_out.strip():
        return {"is_git_repo": False, "repo": str(repo)}

    head_sha = head_out.strip()
    rc_main, main_out, _ = _run_ro(["git", "rev-parse", "--short=12", "origin/main"], repo)
    if rc_main != 0 or not main_out.strip():
        rc_main, main_out, _ = _run_ro(["git", "rev-parse", "--short=12", "main"], repo)
    main_sha = main_out.strip() if rc_main == 0 and main_out.strip() else head_sha

    rc_branch, branch_out, _ = _run_ro(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo)
    branch = branch_out.strip() if rc_branch == 0 else "unknown"

    since_arg = f"--since={max(1, days)}.days.ago"
    rc_log, log_out, _ = _run_ro(
        ["git", "log", since_arg, "--no-merges", "--pretty=format:===COMMIT===%H|%aI|%s", "--numstat"],
        repo,
        timeout=25,
    )

    counts = {"fix": 0, "feat": 0, "noise": 0, "other": 0, "total": 0}
    file_touch_hits: dict[str, int] = defaultdict(int)
    file_fix_hits: dict[str, int] = defaultdict(int)
    file_churn_lines: dict[str, int] = defaultdict(int)
    module_touch_hits: dict[str, int] = defaultdict(int)
    module_samples: dict[str, list[str]] = defaultdict(list)

    cur_kind = "other"
    cur_subj = ""
    cur_files: list[tuple[str, int]] = []

    def _flush() -> None:
        seen_mods: set[str] = set()
        for fpath, churn in cur_files:
            file_touch_hits[fpath] += 1
            file_churn_lines[fpath] += churn
            if cur_kind == "fix":
                file_fix_hits[fpath] += 1
            seen_mods.add(_module_bucket(fpath))
        for mod in seen_mods:
            module_touch_hits[mod] += 1
            if len(module_samples[mod]) < 4 and cur_subj:
                module_samples[mod].append(cur_subj[:85])

    if rc_log == 0 and log_out:
        for line in log_out.splitlines():
            if line.startswith("===COMMIT==="):
                _flush()
                cur_files = []
                payload = line[len("===COMMIT==="):]
                parts = payload.split("|", 2)
                cur_subj = parts[2] if len(parts) == 3 else ""
                cur_kind = _classify_commit(cur_subj)
                counts[cur_kind] += 1
                counts["total"] += 1
            elif "\t" in line:
                cols = line.split("\t")
                if len(cols) >= 3:
                    add_n = int(cols[0]) if cols[0].isdigit() else 0
                    del_n = int(cols[1]) if cols[1].isdigit() else 0
                    fpath = cols[2].strip()
                    if fpath:
                        cur_files.append((fpath, add_n + del_n))
        _flush()

    substantive = counts["fix"] + counts["feat"] + counts["other"]
    rework_ratio = round((counts["fix"] / substantive) * 100.0, 1) if substantive > 0 else 0.0

    path_threshold = 4 if days <= 14 else 6
    file_hotspots = [
        {
            "file_path": fpath,
            "module": _module_bucket(fpath),
            "repeat_touches": touches,
            "fix_labeled_touches": file_fix_hits[fpath],
            "total_churn_lines": file_churn_lines[fpath],
        }
        for fpath, touches in sorted(file_touch_hits.items(), key=lambda kv: (kv[1], file_churn_lines[kv[0]]), reverse=True)
        if touches >= path_threshold
    ][:10]

    module_hotspots = [
        {
            "module": mod,
            "repeat_commits": hits,
            "sample_subjects": module_samples[mod],
        }
        for mod, hits in sorted(module_touch_hits.items(), key=lambda kv: kv[1], reverse=True)
        if hits >= path_threshold
    ][:5]

    return {
        "is_git_repo": True,
        "repo_name": repo.name,
        "branch": branch,
        "head_sha": head_sha,
        "main_sha": main_sha,
        "window_days": days,
        "commits": counts,
        "rework_ratio_pct": rework_ratio,
        "path_churn_threshold": path_threshold,
        "file_path_hotspots": file_hotspots,
        "band_aid_hotspots": module_hotspots,
    }


def _extract_red_check(pr: dict[str, Any]) -> str:
    checks = pr.get("statusCheckRollup") or []
    for chk in checks:
        if not isinstance(chk, dict):
            continue
        concl = str(chk.get("conclusion") or "").upper()
        state = str(chk.get("state") or "").upper()
        if concl in ("FAILURE", "ERROR", "TIMED_OUT", "CANCELLED") or state in ("FAILURE", "ERROR"):
            return str(chk.get("name") or chk.get("context") or "ci_check")[:48]
    return ""


def _extract_file_set(pr: dict[str, Any]) -> set[str]:
    files = pr.get("files") or []
    out: set[str] = set()
    for f in files:
        if isinstance(f, dict):
            p = str(f.get("path") or f.get("filename") or "").strip()
        else:
            p = str(f).strip()
        if p:
            out.add(p)
    return out


def analyze_pr_queue(
    prs: list[dict[str, Any]],
    *,
    stale_days: int = 3,
    stale_ci_days: int = 14,
    now_utc: datetime | None = None,
    repo_statuses: list[dict[str, Any]] | None = None,
    files_unchecked: list[dict[str, Any]] | None = None,
    max_listed: int = 500,
    show_all_prs: bool = False,
) -> dict[str, Any]:
    now = now_utc or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=max(1, stale_days))

    by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for pr in prs:
        by_repo[str(pr.get("_repo") or "(local)")].append(pr)

    pr_files: dict[tuple[str, int], set[str]] = {}
    pr_tokens: dict[tuple[str, int], set[str]] = {}
    file_to_prs: dict[tuple[str, str], list[int]] = defaultdict(list)
    files_resolved_count = 0

    for rslug, rprs in by_repo.items():
        for pr in rprs:
            num = int(pr.get("number", 0))
            fset = _extract_file_set(pr)
            pr_files[(rslug, num)] = fset
            pr_tokens[(rslug, num)] = _title_tokens(str(pr.get("title") or ""))
            if fset:
                files_resolved_count += 1
                for fp in fset:
                    file_to_prs[(rslug, fp)].append(num)

    superseded_by: dict[tuple[str, int], int] = {}
    overlapping_with: dict[tuple[str, int], list[int]] = defaultdict(list)

    for rslug, rprs in by_repo.items():
        sorted_prs = sorted(rprs, key=lambda x: int(x.get("number", 0)))
        for idx, older in enumerate(sorted_prs):
            n_old = int(older.get("number", 0))
            f_old = pr_files[(rslug, n_old)]
            if not f_old:
                continue
            t_old = pr_tokens[(rslug, n_old)]
            for newer in sorted_prs[idx + 1:]:
                n_new = int(newer.get("number", 0))
                f_new = pr_files[(rslug, n_new)]
                if not f_new:
                    continue
                inter = f_old & f_new
                if not inter:
                    continue
                overlapping_with[(rslug, n_old)].append(n_new)
                newer_ok = (not bool(newer.get("isDraft", False))) and str(newer.get("mergeable") or "").upper() != "CONFLICTING"
                if newer_ok and f_old.issubset(f_new):
                    union_len = len(f_old | f_new)
                    jacc = len(inter) / union_len if union_len else 0.0
                    t_new = pr_tokens[(rslug, n_new)]
                    tok_ratio = (len(t_old & t_new) / max(1, min(len(t_old), len(t_new)))) if (t_old and t_new) else 0.0
                    if jacc >= 0.50 or tok_ratio >= 0.40:
                        superseded_by[(rslug, n_old)] = n_new

    classified_prs: list[dict[str, Any]] = []
    stale_count = 0
    action_counts = {"close_candidates": 0, "merge_ready": 0, "triage": 0}

    for pr in prs:
        rslug = str(pr.get("_repo") or "(local)")
        num = int(pr.get("number", 0))
        updated_raw = str(pr.get("updatedAt") or pr.get("createdAt") or "")
        age_days = 0.0
        is_stale = False
        if updated_raw:
            try:
                dt = datetime.fromisoformat(updated_raw.replace("Z", "+00:00"))
                age_days = round((now - dt).total_seconds() / 86400.0, 1)
                is_stale = dt < cutoff
            except ValueError:
                pass
        if is_stale:
            stale_count += 1

        is_draft = bool(pr.get("isDraft", False))
        mergeable = str(pr.get("mergeable") or "UNKNOWN").upper()
        red_check = _extract_red_check(pr)
        sup_num = superseded_by.get((rslug, num))
        ov_nums = overlapping_with.get((rslug, num)) or []
        ci_stale = age_days > float(max(1, stale_ci_days))

        if is_draft:
            reason = "DRAFT"
            rec_action = "close_candidates" if is_stale else "triage"
        elif sup_num is not None:
            reason = f"SUPERSEDED_EXACT_FILES (covered by #{sup_num})"
            rec_action = "close_candidates"
        elif mergeable == "CONFLICTING":
            reason = "MERGE_CONFLICT"
            rec_action = "triage"
        elif red_check:
            reason = f"CI_RED ({red_check})"
            rec_action = "triage"
        elif ov_nums:
            reason = f"OVERLAPPING_FILES (touches same files as #{ov_nums[-1]}; triage only)"
            rec_action = "triage"
        elif ci_stale:
            # v1.3.2 safety guard: never mark old PRs (e.g. 99d old) as merge_ready!
            reason = f"STALE_CI_RECHECK (updated {age_days}d ago > {stale_ci_days}d; rebase & re-run CI before merge)"
            rec_action = "triage"
        else:
            review_dec = str(pr.get("reviewDecision") or "").upper()
            if review_dec == "APPROVED" or (mergeable == "MERGEABLE" and not is_stale):
                reason = "AWAITING_HUMAN_DECISION (CI fresh & mergeable)"
                rec_action = "merge_ready"
            else:
                reason = "AWAITING_HUMAN_DECISION"
                rec_action = "merge_ready" if mergeable == "MERGEABLE" else "triage"

        action_counts[rec_action] += 1
        classified_prs.append({
            "repo": rslug,
            "number": num,
            "title": str(pr.get("title", ""))[:72],
            "age_days": age_days,
            "files_count": len(pr_files.get((rslug, num), set())),
            "blocking_reason": reason,
            "recommended_action": rec_action,
        })

    exact_file_hotspots = [
        {"repo": rslug, "file_path": fp, "open_pr_count": len(nums), "pr_numbers": sorted(nums)[:12]}
        for (rslug, fp), nums in sorted(file_to_prs.items(), key=lambda kv: len(kv[1]), reverse=True)
        if len(nums) >= 2
    ][:10]

    ordered = sorted(classified_prs, key=lambda x: x["age_days"], reverse=True)
    effective_limit = len(ordered) if (show_all_prs or max_listed <= 0) else max_listed
    shown = ordered[:effective_limit]

    summary_line = (
        f"close_candidates {action_counts['close_candidates']} / "
        f"merge_ready {action_counts['merge_ready']} / "
        f"triage {action_counts['triage']} (review before closing)"
    )
    unchecked = files_unchecked or []
    return {
        "open_pr_count": len(prs),
        "files_resolved_pr_count": files_resolved_count,
        "files_unchecked_count": len(unchecked),
        "files_unchecked_prs": unchecked,
        "stale_pr_threshold_days": stale_days,
        "stale_ci_threshold_days": stale_ci_days,
        "stale_pr_count": stale_count,
        "repo_pr_status": repo_statuses or [],
        "action_counts": action_counts,
        "summary_triage": summary_line,
        "exact_file_overlap_clusters": exact_file_hotspots,
        "prs_classified_total": len(ordered),
        "prs_classified_shown": len(shown),
        "prs_classified": shown,
    }


def _fetch_pr_files_rest(repo_slug: str, pr_number: int) -> tuple[list[dict[str, str]], str | None]:
    rc, out, err = _run_ro(
        ["gh", "api", f"repos/{repo_slug}/pulls/{pr_number}/files?per_page=100", "--jq", "[.[].filename]"],
        timeout=12,
    )
    if rc != 0:
        return [], (err.strip() or f"gh_api_exit_{rc}")[:120]
    try:
        names = json.loads(out or "[]")
        if isinstance(names, list):
            return [{"path": str(n)} for n in names if isinstance(n, str)], None
    except json.JSONDecodeError:
        return [], "invalid_json_files"
    return [], "unexpected_files_payload"


def fetch_gh_prs_readonly(
    repo_path: Path | None = None,
    repo_slug: str = "",
    *,
    pr_limit: int = 500,
    fetch_files: bool = False,
    max_file_lookups: int = 0,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    label = repo_slug or (repo_path.name if repo_path else "(local)")
    if os.environ.get("FOPS_OFFLINE_ONLY", "1").strip() == "1":
        return [], {"repo": label, "ok": False, "open_pr_count": 0, "error": "blocked_by_FOPS_OFFLINE_ONLY=1"}, []

    cmd = [
        "gh",
        "pr",
        "list",
        "--state",
        "open",
        "--limit",
        str(max(1, min(1000, pr_limit))),
        "--json",
        "number,title,createdAt,updatedAt,headRefName,isDraft,mergeable,statusCheckRollup,reviewDecision",
    ]
    if repo_slug:
        if not GH_SLUG_RE.match(repo_slug):
            return [], {"repo": label, "ok": False, "open_pr_count": 0, "error": "invalid_repo_slug"}, []
        cmd.extend(["-R", repo_slug])

    rc, out, err = _run_ro(cmd, cwd=repo_path if not repo_slug else None, timeout=45)
    if rc != 0:
        return [], {
            "repo": label,
            "ok": False,
            "open_pr_count": 0,
            "error": (err.strip() or f"gh_exit_code_{rc}")[:200],
        }, []
    try:
        parsed = json.loads(out or "[]")
    except json.JSONDecodeError:
        return [], {"repo": label, "ok": False, "open_pr_count": 0, "error": "invalid_json_from_gh"}, []

    if not isinstance(parsed, list):
        return [], {"repo": label, "ok": False, "open_pr_count": 0, "error": "unexpected_non_list_from_gh"}, []

    files_fetched = 0
    unchecked: list[dict[str, Any]] = []
    cap = len(parsed) if max_file_lookups <= 0 else max_file_lookups

    for item in parsed:
        if not isinstance(item, dict):
            continue
        item["_repo"] = label
        num = int(item.get("number", 0))
        if fetch_files:
            if not repo_slug:
                unchecked.append({"repo": label, "number": num, "reason": "repo_slug_required_for_rest_files"})
            elif files_fetched >= cap:
                unchecked.append({"repo": label, "number": num, "reason": f"max_file_lookups_cap_{cap}"})
            else:
                flist, ferr = _fetch_pr_files_rest(repo_slug, num)
                if ferr:
                    unchecked.append({"repo": label, "number": num, "reason": ferr})
                else:
                    item["files"] = flist
                    files_fetched += 1

    return parsed, {
        "repo": label,
        "ok": True,
        "open_pr_count": len(parsed),
        "files_fetched_prs": files_fetched,
        "files_unchecked_prs": len(unchecked),
        "error": None,
    }, unchecked


def fetch_live_health_shas(health_map: dict[str, str], timeout: int = 8) -> dict[str, str]:
    if os.environ.get("FOPS_OFFLINE_ONLY", "1").strip() == "1":
        return {}
    out: dict[str, str] = {}
    for svc, url in health_map.items():
        if not (url.startswith("https://") or url.startswith("http://127.0.0.1")):
            out[svc] = "BLOCKED_NON_HTTPS"
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"FractalOps-DeliveryAudit/{VERSION}"}, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_text = resp.read(32768).decode("utf-8", errors="ignore")
                sha_val = ""
                try:
                    data = json.loads(raw_text)
                    if isinstance(data, dict):
                        for k in SHA_KEYS:
                            if data.get(k):
                                sha_val = str(data[k]).strip()[:12]
                                break
                except json.JSONDecodeError:
                    m = DPL_HTML_RE.search(raw_text)
                    if m:
                        sha_val = m.group(1)[:12]
                out[svc] = sha_val or "NO_SHA_IN_HEALTH_RESPONSE"
        except (urllib.error.URLError, TimeoutError, OSError):
            out[svc] = "HEALTH_UNREACHABLE"
    return out


def load_health_endpoints(health_map_arg: str, health_file_arg: str, check_health: bool) -> dict[str, str]:
    merged: dict[str, str] = {}
    candidates: list[Path] = []
    if health_file_arg:
        candidates.append(Path(health_file_arg).expanduser())
    elif check_health:
        candidates.append(Path.home() / "FractalOps" / "health_endpoints.json")

    for p in candidates:
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for k, v in raw.items():
                        if isinstance(v, str) and v.strip():
                            merged[str(k).strip()] = v.strip()
                        elif isinstance(v, dict):
                            for sub_k, sub_v in v.items():
                                if isinstance(sub_v, str) and sub_v.strip():
                                    merged[f"{k}:{sub_k}"] = sub_v.strip()
            except json.JSONDecodeError:
                pass

    if health_map_arg:
        for pair in health_map_arg.split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k.strip() and v.strip():
                    merged[k.strip()] = v.strip()
    return merged


def analyze_deploy_drift(main_sha: str, deploy_manifest: dict[str, str] | None) -> dict[str, Any]:
    if not deploy_manifest:
        return {"checked": False, "half_deploy_detected": False, "unshipped_main": False, "services": {}}
    norm = {str(k): str(v).strip()[:12] for k, v in deploy_manifest.items() if str(v).strip()}
    unique_shas = set(norm.values())
    half_deploy = len(unique_shas) > 1
    ref_prefix = main_sha[:12]
    unshipped = any(
        s in ("HEALTH_UNREACHABLE", "NO_SHA_IN_HEALTH_RESPONSE", "BLOCKED_NON_HTTPS")
        or (ref_prefix and not ref_prefix.startswith(s) and not s.startswith(ref_prefix))
        for s in unique_shas
    )
    return {
        "checked": True,
        "main_sha": ref_prefix,
        "services": norm,
        "half_deploy_detected": half_deploy,
        "unshipped_main": unshipped,
    }


def load_explicit_repos(repos_arg: str, repos_file: str) -> list[str]:
    out: list[str] = []
    if repos_arg:
        for item in repos_arg.split(","):
            slug = item.strip()
            if slug and GH_SLUG_RE.match(slug) and slug not in out:
                out.append(slug)
    candidates = [Path(repos_file).expanduser()] if repos_file else [Path.home() / "FractalOps" / "repos_gh.txt"]
    for p in candidates:
        if p.is_file():
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                slug = line.strip()
                if slug and not slug.startswith("#") and GH_SLUG_RE.match(slug) and slug not in out:
                    out.append(slug)
    return out[:25]


def build_delivery_report(
    repo: Path,
    *,
    days: int = 30,
    stale_days: int = 3,
    stale_ci_days: int = 14,
    check_gh_prs: bool = False,
    fetch_pr_files: bool = False,
    pr_limit: int = 500,
    max_file_lookups: int = 0,
    max_listed: int = 500,
    show_all_prs: bool = False,
    gh_repos: list[str] | None = None,
    pr_override: list[dict[str, Any]] | None = None,
    repo_statuses_override: list[dict[str, Any]] | None = None,
    files_unchecked_override: list[dict[str, Any]] | None = None,
    deploy_manifest: dict[str, str] | None = None,
    health_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    git_res = analyze_git_delivery(repo, days=days)
    if not git_res.get("is_git_repo") and not gh_repos and pr_override is None:
        return {
            "version": VERSION,
            "mode": "READ_ONLY_ZERO_EGRESS",
            "status": "NOT_A_GIT_REPO",
            "repo": str(repo),
            "findings": [],
        }

    prs: list[dict[str, Any]] | None = None
    repo_statuses: list[dict[str, Any]] = list(repo_statuses_override or [])
    files_unchecked: list[dict[str, Any]] = list(files_unchecked_override or [])

    if pr_override is not None:
        prs = pr_override
    elif check_gh_prs:
        prs = []
        if gh_repos:
            for slug in gh_repos:
                r_prs, st, unchk = fetch_gh_prs_readonly(
                    repo_slug=slug,
                    pr_limit=pr_limit,
                    fetch_files=fetch_pr_files,
                    max_file_lookups=max_file_lookups,
                )
                prs.extend(r_prs)
                repo_statuses.append(st)
                files_unchecked.extend(unchk)
        elif git_res.get("is_git_repo"):
            r_prs, st, unchk = fetch_gh_prs_readonly(
                repo_path=repo,
                pr_limit=pr_limit,
                fetch_files=fetch_pr_files,
                max_file_lookups=max_file_lookups,
            )
            prs.extend(r_prs)
            repo_statuses.append(st)
            files_unchecked.extend(unchk)

    pr_res = (
        analyze_pr_queue(
            prs,
            stale_days=stale_days,
            stale_ci_days=stale_ci_days,
            repo_statuses=repo_statuses,
            files_unchecked=files_unchecked,
            max_listed=max_listed,
            show_all_prs=show_all_prs,
        )
        if prs is not None
        else None
    )

    effective_manifest = dict(deploy_manifest or {})
    if health_map:
        effective_manifest.update(fetch_live_health_shas(health_map))
    ref_sha = git_res.get("main_sha") or git_res.get("head_sha") or ""
    deploy_res = analyze_deploy_drift(ref_sha, effective_manifest if effective_manifest else None)

    findings: list[dict[str, Any]] = []

    failed_repos = [s for s in repo_statuses if not s.get("ok")]
    if failed_repos:
        findings.append({
            "id": "REPO_PR_FETCH_ERROR",
            "severity": "HIGH",
            "evidence": "; ".join(f"{s['repo']}: {s.get('error')}" for s in failed_repos),
            "action": "Re-run failed repo with `FOPS_OFFLINE_ONLY=0` and verify `gh auth status` / network timeout.",
            "rollback": "No workspace mutation performed (read-only audit).",
        })

    if git_res.get("file_path_hotspots"):
        top = git_res["file_path_hotspots"][0]
        findings.append({
            "id": "MODULE_BAND_AID_HOTSPOT",
            "severity": "HIGH",
            "evidence": (
                f"Path `{top['file_path']}` touched {top['repeat_touches']} times in {days}d "
                f"({top['total_churn_lines']} churn lines, threshold >= {git_res['path_churn_threshold']}; path-based, squash-safe)."
            ),
            "action": "Enforce 2-Strike Anti-Spec-Gaming: freeze patch #N, write failing invariant test + root-cause RCA before next edit.",
            "rollback": "git checkout -- <file_path>",
        })

    if git_res.get("is_git_repo") and git_res["rework_ratio_pct"] >= 45.0 and git_res["commits"]["fix"] >= 4:
        sev = "CRITICAL" if git_res["rework_ratio_pct"] >= 60.0 else "HIGH"
        findings.append({
            "id": "REWORK_RATIO_ALARM",
            "severity": sev,
            "evidence": f"Secondary header signal: {git_res['rework_ratio_pct']}% fix/hotfix commits ({git_res['commits']['fix']}/{git_res['commits']['total']} in {days}d).",
            "action": "Gate merges on hot paths with Pre-Merge /council <diff> + root-cause test requirement.",
            "rollback": "No workspace mutation performed (read-only audit).",
        })

    if pr_res is not None:
        if pr_res["open_pr_count"] >= 10 or pr_res["stale_pr_count"] >= 3 or pr_res["exact_file_overlap_clusters"]:
            sev = "CRITICAL" if pr_res["open_pr_count"] >= 25 else "HIGH"
            findings.append({
                "id": "ZOMBIE_PR_QUEUE",
                "severity": sev,
                "evidence": f"{pr_res['open_pr_count']} open PRs ({pr_res['stale_pr_count']} stale >{stale_days}d). Summary: {pr_res['summary_triage']}.",
                "action": "Review `close_candidates` manually (only stale drafts & exact-file superseded PRs); merge fresh `merge_ready`; rebase/re-run CI on stale PRs.",
                "rollback": "gh pr reopen <number> if any PR is closed in error.",
            })

    if deploy_res.get("half_deploy_detected") or deploy_res.get("unshipped_main"):
        findings.append({
            "id": "INV-DONE-EQUALS-LIVE-SHA",
            "severity": "CRITICAL" if deploy_res.get("half_deploy_detected") else "HIGH",
            "evidence": f"main={deploy_res['main_sha']} vs live={deploy_res['services']} (half_deploy={deploy_res['half_deploy_detected']}, unshipped_main={deploy_res['unshipped_main']}).",
            "action": "Block 'Done' status until all service /health `rev` SHAs (web, worker, bot, Fly machines) match merged main SHA + 1 smoke probe.",
            "rollback": "Pin all services to last known-good unified SHA tag.",
        })

    offline_active = os.environ.get("FOPS_OFFLINE_ONLY", "1").strip() == "1"
    return {
        "version": VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "READ_ONLY_ZERO_EGRESS" if offline_active else "READ_ONLY_OPT_IN_GH_HEALTH",
        "fops_offline_only": offline_active,
        "git_delivery": git_res,
        "pr_queue": pr_res,
        "deploy_drift": deploy_res,
        "findings_count": len(findings),
        "findings": findings[:5],
        "anti_spec_gaming_rule": "2-Strike Protocol: If 2 fix attempts fail on the same file/module, STOP patching, write a deterministic failing invariant test, and run Pre-Merge /council before attempt #3.",
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="fops_delivery_test_") as tmp:
        repo = Path(tmp) / "demo_app"
        repo.mkdir()
        env = dict(os.environ)
        env.update({
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        })

        def _git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=str(repo), env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, shell=False)

        _git("init")
        target = repo / "src" / "services" / "billing.py"
        target.parent.mkdir(parents=True)
        for i in range(1, 6):
            target.write_text(f"x = {i}\n", encoding="utf-8")
            _git("add", ".")
            msg = f"fix(billing): patch {i}" if i >= 2 else "feat(billing): initial engine"
            _git("commit", "-m", msg)

        ancient_ts = (datetime.now(timezone.utc) - timedelta(days=99)).isoformat()
        stale_ts = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        fresh_ts = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        fake_prs = [
            {"_repo": "org/app", "number": 101, "title": "add invoice tax rounding", "createdAt": fresh_ts, "updatedAt": fresh_ts, "isDraft": False, "mergeable": "MERGEABLE", "files": [{"path": "src/services/invoice.py"}]},
            {"_repo": "org/app", "number": 102, "title": "add webhook retry backoff", "createdAt": fresh_ts, "updatedAt": fresh_ts, "isDraft": False, "mergeable": "MERGEABLE", "files": [{"path": "src/services/webhook.py"}]},
            {"_repo": "org/app", "number": 103, "title": "wip experiment", "createdAt": stale_ts, "updatedAt": stale_ts, "isDraft": True, "mergeable": "MERGEABLE", "files": [{"path": "src/services/exp.py"}]},
            {"_repo": "org/app", "number": 104, "title": "fix billing ledger race", "createdAt": stale_ts, "updatedAt": stale_ts, "isDraft": False, "mergeable": "MERGEABLE", "files": [{"path": "src/services/billing.py"}]},
            {"_repo": "org/app", "number": 105, "title": "fix billing ledger race v2", "createdAt": fresh_ts, "updatedAt": fresh_ts, "isDraft": False, "mergeable": "MERGEABLE", "reviewDecision": "APPROVED", "files": [{"path": "src/services/billing.py"}]},
            {"_repo": "org/app", "number": 106, "title": "refactor auth flow", "createdAt": fresh_ts, "updatedAt": fresh_ts, "isDraft": False, "mergeable": "MERGEABLE", "statusCheckRollup": [{"name": "pytest", "conclusion": "FAILURE"}], "files": [{"path": "src/services/auth.py"}]},
            # 107 is 99 days old with old green CI -> MUST NOT be merge_ready (must be STALE_CI_RECHECK -> triage!)
            {"_repo": "org/app", "number": 107, "title": "old feature branch", "createdAt": ancient_ts, "updatedAt": ancient_ts, "isDraft": False, "mergeable": "MERGEABLE", "files": [{"path": "src/services/legacy.py"}]},
        ]
        # Verify nested health_endpoints.json loader
        hp = Path(tmp) / "health_endpoints.json"
        hp.write_text(json.dumps({"app": {"web": "https://example.com/health", "worker": "https://worker.example.com/health"}}), encoding="utf-8")
        loaded_h = load_health_endpoints("", str(hp), check_health=True)
        assert loaded_h == {"app:web": "https://example.com/health", "app:worker": "https://worker.example.com/health"}

        rep = build_delivery_report(
            repo,
            days=14,
            stale_days=3,
            stale_ci_days=14,
            show_all_prs=True,
            pr_override=fake_prs,
            files_unchecked_override=[{"repo": "org/app", "number": 199, "reason": "rate_limit"}],
            repo_statuses_override=[
                {"repo": "org/app", "ok": True, "open_pr_count": 7, "error": None},
                {"repo": "org/huge-repo", "ok": False, "open_pr_count": 0, "error": "timeout_after_45s"},
            ],
            deploy_manifest={"web": "deadbeef1234", "worker": "cafebabe5678"},
        )
        ids = {f["id"] for f in rep["findings"]}
        expected = {"REPO_PR_FETCH_ERROR", "MODULE_BAND_AID_HOTSPOT", "REWORK_RATIO_ALARM", "ZOMBIE_PR_QUEUE", "INV-DONE-EQUALS-LIVE-SHA"}
        assert expected.issubset(ids), f"Missing detectors: {expected - ids}"
        by_num = {p["number"]: p for p in rep["pr_queue"]["prs_classified"]}
        assert by_num[101]["recommended_action"] == "merge_ready" and by_num[102]["recommended_action"] == "merge_ready"
        assert by_num[103]["recommended_action"] == "close_candidates"
        assert by_num[104]["recommended_action"] == "close_candidates"
        assert by_num[107]["recommended_action"] == "triage" and "STALE_CI_RECHECK" in by_num[107]["blocking_reason"]
        assert rep["pr_queue"]["files_unchecked_count"] == 1
        assert rep["pr_queue"]["prs_classified_shown"] == 7
        print(json.dumps({
            "self_test": "PASS",
            "version": VERSION,
            "detectors_triggered": sorted(ids),
            "summary_triage": rep["pr_queue"]["summary_triage"],
            "stale_99d_blocked_from_merge_ready": True,
            "files_unchecked_explicit": True,
            "health_endpoints_file_ok": True,
        }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Delivery, Safe PR Queue & Live Prod-SHA Engine (v{VERSION})")
    parser.add_argument("--path", default=".", help="Path to local git repository")
    parser.add_argument("--days", type=int, default=30, help="Git history window in days")
    parser.add_argument("--stale-days", type=int, default=3, help="Days before open PR is flagged stale")
    parser.add_argument("--stale-ci-days", type=int, default=14, help="Days after which an untouched PR requires CI recheck instead of merge_ready")
    parser.add_argument("--repos", default="", help="Explicit comma-separated GitHub slugs (owner/repo,...)")
    parser.add_argument("--repos-file", default="", help="Explicit file of owner/repo slugs (default ~/FractalOps/repos_gh.txt)")
    parser.add_argument("--check-gh-prs", action="store_true", help="Opt-in read-only `gh pr list` (requires FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--fetch-pr-files", action="store_true", help="Opt-in lightweight REST file fetch per PR for exact-file overlap detection")
    parser.add_argument("--pr-limit", type=int, default=500, help="Max open PRs fetched per repo (default 500)")
    parser.add_argument("--max-file-lookups", type=int, default=0, help="Max REST PR-files calls per repo (0 = ALL fetched PRs)")
    parser.add_argument("--max-listed", type=int, default=500, help="Max classified PRs returned in output (0 = all)")
    parser.add_argument("--show-all-prs", action="store_true", help="Return every classified PR with no truncation")
    parser.add_argument("--deploy-manifest", default="", help="Optional JSON file mapping service->live_sha")
    parser.add_argument("--check-health", action="store_true", help="Opt-in live /health SHA check (auto-loads ~/FractalOps/health_endpoints.json when FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--health-file", default="", help="Optional JSON file of service->health_url mappings")
    parser.add_argument("--health-map", default="", help="Opt-in service=https://.../health,... (requires FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic offline self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    manifest: dict[str, str] | None = None
    if args.deploy_manifest:
        p = Path(args.deploy_manifest).expanduser()
        if p.is_file():
            manifest = json.loads(p.read_text(encoding="utf-8"))

    health_map = load_health_endpoints(args.health_map, args.health_file, args.check_health)
    gh_repos = load_explicit_repos(args.repos, args.repos_file)
    rep = build_delivery_report(
        Path(args.path).expanduser().resolve(),
        days=args.days,
        stale_days=args.stale_days,
        stale_ci_days=args.stale_ci_days,
        check_gh_prs=args.check_gh_prs,
        fetch_pr_files=args.fetch_pr_files,
        pr_limit=args.pr_limit,
        max_file_lookups=args.max_file_lookups,
        max_listed=args.max_listed,
        show_all_prs=args.show_all_prs,
        gh_repos=gh_repos,
        deploy_manifest=manifest,
        health_map=health_map or None,
    )
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
