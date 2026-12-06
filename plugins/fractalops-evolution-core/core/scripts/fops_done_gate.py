#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
"""
FractalOps Evolution v1.4.0 — Done Gate, Task Delivery Ledger & Multi-Product Deploy Drift Engine
(`fops_done_gate.py`, Python 3.9+ stdlib only, FOPS_OFFLINE_ONLY=1 fail-closed default).

Solves the #1 production AI delivery failure ("agent claimed Done, code never reached prod"):
1. Multi-product portfolio map (`~/FractalOps/products.json` or `--products-file`):
   Each product compares live SHAs strictly against ITS OWN repository's `main` branch (zero cross-repo false alarms).
2. Multi-source live version extraction (strictly read-only, opt-in when FOPS_OFFLINE_ONLY=0):
   - HTTP JSON `/health` (`rev`, `sha`, `git_sha`, `commit`, `commit_sha`, `gh_sha`, `version`)
   - HTTP HTML `dpl=<sha>` markers
   - Native Fly.io machine image tags (`fly machines list -a <app> --json`, per process group `web`/`worker`/etc.,
     automatically excluding custom standalone images such as postgres/redis/custom overrides)
   - Offline `--deploy-manifest` / `--fly-json-file` snapshots
3. Docs-only / non-deploy path filter (`git diff --name-only <live_sha>..<main_sha>`):
   Classifies commits touching only `*.md`, `docs/**`, `.github/**` (customizable per product) as
   `DOCS_ONLY_AHEAD` (`ok: true`) instead of false-alarming as unshipped code.
4. Last deploy workflow run link & exact stop reason (read-only `gh run list` + `gh run view --json jobs`):
   When deploy is not green, surfaces the exact workflow run URL and failed/blocked job + step name.
5. Append-only Task Delivery Ledger (`~/FractalOps/.internal/task_ledger.jsonl`) & Hard Done Gate:
   Refuses `DONE` (`verdict: "NOT_SHIPPED"`) whenever merge, deploy, live SHA, or smoke check is false,
   lists `intentionally_not_done` explicitly, and generates a daily stuck-task digest (1 reason per task).
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

VERSION = "1.5.4"

DEFAULT_NON_DEPLOY_PATHS = [
    "*.md",
    "docs/**",
    ".github/**",
    "README*",
    "LICENSE*",
    "NOTICE",
    ".gitignore",
]

SHA_KEYS = ("rev", "sha", "git_sha", "commit", "commit_sha", "gh_sha", "version")
DPL_HTML_RE = re.compile(r"(?:dpl=|data-rev=|build-sha[\"':=\s]+)([0-9a-f]{7,40})", re.I)
FLY_CI_SHA_RE = re.compile(r"ci-([0-9a-f]{7,40})", re.I)
FLY_GENERIC_SHA_RE = re.compile(r"(?:^|[^0-9a-f])(?:ci-|sha-|git-|rev-)?([0-9a-f]{7,40})(?:[^0-9a-f]|$)", re.I)
SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
SAFE_APP_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")
SAFE_WORKFLOW_RE = re.compile(r"^[A-Za-z0-9._ /\-]{1,120}$")
SAFE_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
BLOCKED_HOST_RE = re.compile(r"^https?://(?:169\.254\.169\.254|metadata\.google\.internal|\[::1\]|0\.0\.0\.0)", re.I)
LOG_SECRET_RE = re.compile(
    r"(?:sk_(?:live|test)_[A-Za-z0-9]{10,}|rk_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9]{10,}|"
    r"gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
    r"Bearer\s+[A-Za-z0-9._~+/=-]{12,}|(?:postgres|mysql|redis|mongodb|https?)://[^\s:@/]+:[^\s@/]+@)",
    re.I,
)
SAFETY_GUARD_RE = re.compile(
    r"(?:active[_ -]runs?(?:[_ -]present)?|candidate[_ -]not[_ -]fresh|in[_ -]progress|release[_ -]stopped|"
    r"concurrency|lock(?:ed)?|guard|untouched|prod[_ -]not[_ -]touched|skipping[_ -]deploy|busy|cooldown|"
    r"\u0437\u0430\u0449\u0438\u0442|\u0430\u043a\u0442\u0438\u0432\u043d\w*\s+\u043f\u0440\u043e\u0433\u043e\u043d)",
    re.I,
)


def _offline_mode() -> bool:
    return os.environ.get("FOPS_OFFLINE_ONLY", "1").strip() == "1"


def _run_ro(cmd: list[str], cwd: Path | None = None, timeout: int = 15) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def _matches_pattern(rel_path: str, pattern: str) -> bool:
    rel = rel_path.lstrip("./")
    pat = pattern.strip().lstrip("./")
    if not pat:
        return False
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return rel == prefix or rel.startswith(prefix + "/")
    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        return rel == prefix or rel.startswith(prefix + "/")
    if "/" not in pat:
        base = rel.rsplit("/", 1)[-1]
        if fnmatch.fnmatch(base, pat):
            return True
    return fnmatch.fnmatch(rel, pat)


def classify_changed_paths(
    changed_files: list[str],
    non_deploy_paths: list[str] | None = None,
) -> dict[str, Any]:
    patterns = non_deploy_paths if non_deploy_paths is not None else DEFAULT_NON_DEPLOY_PATHS
    code_files: list[str] = []
    non_deploy_files: list[str] = []
    for f in changed_files:
        clean = f.strip()
        if not clean:
            continue
        if any(_matches_pattern(clean, pat) for pat in patterns):
            non_deploy_files.append(clean)
        else:
            code_files.append(clean)
    return {
        "changed_total": len(code_files) + len(non_deploy_files),
        "changed_code_files": code_files,
        "changed_non_deploy_files": non_deploy_files,
        "non_deploy_only": len(code_files) == 0 and len(non_deploy_files) > 0,
    }


def resolve_repo_main_sha(repo_path: Path, branch: str = "main", allow_fetch: bool = False) -> dict[str, Any]:
    if not SAFE_BRANCH_RE.match(branch):
        return {"ok": False, "error": "invalid_branch_name", "main_sha": ""}
    if not repo_path.is_dir():
        return {"ok": False, "error": f"repo_path_not_found:{repo_path}", "main_sha": ""}
    fetched = False
    if allow_fetch and not _offline_mode():
        rc_f, _, _ = _run_ro(["git", "fetch", "--quiet", "origin", branch], cwd=repo_path, timeout=20)
        fetched = rc_f == 0

    candidates = [f"origin/{branch}", branch, "HEAD"] if fetched else [branch, f"origin/{branch}", "HEAD"]
    for ref in candidates:
        rc, out, _ = _run_ro(["git", "rev-parse", "--verify", ref], cwd=repo_path, timeout=8)
        sha = out.strip()
        if rc == 0 and SAFE_SHA_RE.match(sha):
            return {"ok": True, "ref": ref, "main_sha": sha, "fetched_origin": fetched}
    return {"ok": False, "error": "unable_to_resolve_main_sha", "main_sha": ""}


def git_diff_files_between(repo_path: Path, live_sha: str, main_sha: str) -> tuple[bool, list[str], str]:
    if not (SAFE_SHA_RE.match(live_sha) and SAFE_SHA_RE.match(main_sha)):
        return False, [], "invalid_sha_format"
    if main_sha.lower().startswith(live_sha.lower()) or live_sha.lower().startswith(main_sha.lower()):
        return True, [], ""
    rc, out, err = _run_ro(["git", "diff", "--name-only", f"{live_sha}..{main_sha}"], cwd=repo_path, timeout=10)
    if rc != 0:
        return False, [], (err.strip() or "live_sha_not_in_local_git_history")[:160]
    files = [line.strip() for line in out.splitlines() if line.strip()]
    return True, files, ""


def fetch_http_endpoints(endpoints: dict[str, str], timeout: int = 8) -> dict[str, str]:
    if _offline_mode() or not endpoints:
        return {}
    out: dict[str, str] = {}
    for svc, url in endpoints.items():
        u = str(url).strip()
        if not (u.startswith("https://") or u.startswith("http://127.0.0.1")) or BLOCKED_HOST_RE.match(u):
            out[svc] = "BLOCKED_URL_POLICY"
            continue
        try:
            req = urllib.request.Request(u, headers={"User-Agent": f"FractalOps-DoneGate/{VERSION}"}, method="GET")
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
                out[svc] = sha_val or "NO_SHA_IN_RESPONSE"
        except (urllib.error.URLError, TimeoutError, OSError):
            out[svc] = "HEALTH_UNREACHABLE"
    return out


def parse_fly_machines_json(
    machines: list[dict[str, Any]],
    app_name: str,
    groups: list[str] | None = None,
    image_sha_regex: str = "",
    exclude_machines: list[str] | None = None,
    exclude_image_patterns: list[str] | None = None,
) -> dict[str, Any]:
    excl_names = {str(x).strip().lower() for x in (exclude_machines or []) if str(x).strip()}
    excl_imgs = [str(x).strip().lower() for x in (exclude_image_patterns or []) if str(x).strip()]
    allowed_groups = {str(g).strip() for g in (groups or []) if str(g).strip()}
    custom_re = re.compile(image_sha_regex, re.I) if image_sha_regex else None

    group_shas: dict[str, set[str]] = {}
    excluded: list[dict[str, str]] = []
    warnings: list[str] = []

    for m in machines:
        if not isinstance(m, dict):
            continue
        state = str(m.get("state") or "started").lower()
        if state in ("destroyed", "destroying"):
            continue
        m_name = str(m.get("name") or m.get("id") or "unknown")
        cfg = m.get("config") if isinstance(m.get("config"), dict) else {}
        meta = cfg.get("metadata") if isinstance(cfg.get("metadata"), dict) else {}
        env_map = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        group = str(
            meta.get("fly_process_group")
            or env_map.get("FLY_PROCESS_GROUP")
            or m.get("process_group")
            or "app"
        ).strip()

        image = str(cfg.get("image") or "").strip()
        if not image and isinstance(m.get("image_ref"), dict):
            ref = m["image_ref"]
            image = f"{ref.get('repository', '')}:{ref.get('tag', '')}"

        if m_name.lower() in excl_names or any(pat in image.lower() for pat in excl_imgs):
            excluded.append({"machine": m_name, "group": group, "reason": "explicit_exclude"})
            continue
        if allowed_groups and group not in allowed_groups:
            excluded.append({"machine": m_name, "group": group, "reason": "group_not_selected"})
            continue

        sha = ""
        if custom_re:
            match = custom_re.search(image)
            if match:
                sha = match.group(1) if match.lastindex else match.group(0)
        else:
            m_ci = FLY_CI_SHA_RE.search(image)
            if m_ci:
                sha = m_ci.group(1)
            else:
                m_gen = FLY_GENERIC_SHA_RE.search(image)
                if m_gen:
                    sha = m_gen.group(1)

        if not sha or not SAFE_SHA_RE.match(sha):
            excluded.append({"machine": m_name, "group": group, "reason": "custom_non_main_image"})
            continue

        group_shas.setdefault(group, set()).add(sha.lower()[:12])

    services: dict[str, str] = {}
    for grp, shas in sorted(group_shas.items()):
        svc_key = f"fly:{app_name}:{grp}"
        if len(shas) == 1:
            services[svc_key] = next(iter(shas))
        else:
            sorted_shas = sorted(shas)
            services[svc_key] = f"MIXED_GROUP_SHAS:{','.join(sorted_shas)}"
            warnings.append(f"{svc_key} has mixed machine SHAs: {sorted_shas}")

    return {"services": services, "excluded_machines": excluded, "warnings": warnings}


def fetch_fly_machines_readonly(fly_cfg: dict[str, Any]) -> dict[str, Any]:
    app = str(fly_cfg.get("app") or "").strip()
    if not SAFE_APP_RE.match(app):
        return {"services": {}, "excluded_machines": [], "warnings": [f"invalid_fly_app_name:{app}"]}

    fixture_path = str(fly_cfg.get("fly_json_file") or "").strip()
    if fixture_path:
        p = Path(fixture_path).expanduser()
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    return parse_fly_machines_json(
                        data,
                        app_name=app,
                        groups=fly_cfg.get("groups"),
                        image_sha_regex=str(fly_cfg.get("image_sha_regex") or ""),
                        exclude_machines=fly_cfg.get("exclude_machines"),
                        exclude_image_patterns=fly_cfg.get("exclude_image_patterns"),
                    )
            except json.JSONDecodeError:
                return {"services": {}, "excluded_machines": [], "warnings": [f"invalid_fly_json:{fixture_path}"]}

    if _offline_mode():
        return {"services": {}, "excluded_machines": [], "warnings": [f"fly_skipped_offline:{app}"]}

    rc, out, err = _run_ro(["fly", "machines", "list", "-a", app, "--json"], timeout=15)
    if rc != 0:
        return {
            "services": {f"fly:{app}": "FLY_CLI_ERROR"},
            "excluded_machines": [],
            "warnings": [(err.strip() or f"fly_exit_{rc}")[:160]],
        }
    try:
        machines = json.loads(out)
    except json.JSONDecodeError:
        return {"services": {f"fly:{app}": "FLY_JSON_PARSE_ERROR"}, "excluded_machines": [], "warnings": ["bad_json"]}
    if not isinstance(machines, list):
        return {"services": {}, "excluded_machines": [], "warnings": ["unexpected_fly_output"]}

    return parse_fly_machines_json(
        machines,
        app_name=app,
        groups=fly_cfg.get("groups"),
        image_sha_regex=str(fly_cfg.get("image_sha_regex") or ""),
        exclude_machines=fly_cfg.get("exclude_machines"),
        exclude_image_patterns=fly_cfg.get("exclude_image_patterns"),
    )


def extract_failed_log_excerpt(raw_log: str, max_chars: int = 220) -> str:
    if not raw_log:
        return ""
    lines = [ln.strip() for ln in raw_log.splitlines() if ln.strip()]
    if not lines:
        return ""

    def _clean_line(s: str) -> str:
        # Strip GitHub Actions job\tstep\ttimestamp prefix when present
        parts = s.split("\t")
        body = parts[-1] if len(parts) >= 3 else s
        body = re.sub(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+", "", body)
        body = re.sub(r"^##\[(?:error|warning)\]\s*", "", body, flags=re.I)
        body = LOG_SECRET_RE.sub("[REDACTED]", body)
        return " ".join(body.split())

    err_indices = [i for i, ln in enumerate(lines) if "##[error]" in ln.lower()]
    picked: list[str] = []
    if err_indices:
        # Take the last 1-2 ##[error] lines plus 1 informative preceding line if generic exit code
        last_idx = err_indices[-1]
        last_clean = _clean_line(lines[last_idx])
        if last_idx > 0 and ("process completed with exit code" in last_clean.lower() or len(last_clean) < 36):
            prev_clean = _clean_line(lines[last_idx - 1])
            if prev_clean and prev_clean != last_clean:
                picked.append(prev_clean)
        if len(err_indices) >= 2:
            prev_err = _clean_line(lines[err_indices[-2]])
            if prev_err and prev_err not in picked and prev_err != last_clean:
                picked.append(prev_err)
        if last_clean and last_clean not in picked:
            picked.append(last_clean)
    else:
        for ln in lines[-2:]:
            c = _clean_line(ln)
            if c and c not in picked:
                picked.append(c)

    joined = " | ".join(picked[-2:])
    return joined[:max_chars].rstrip() + ("..." if len(joined) > max_chars else "")


def _matches_safety_guard(text: str, extra_patterns: list[str] | None = None) -> bool:
    if not text:
        return False
    if SAFETY_GUARD_RE.search(text):
        return True
    low = text.lower()
    for pat in (extra_patterns or []):
        p = str(pat).strip()
        if not p:
            continue
        if p.lower() in low:
            return True
        try:
            if re.search(p, text, re.I):
                return True
        except re.error:
            pass
    return False


def summarize_deploy_run(
    run_obj: dict[str, Any],
    jobs: list[dict[str, Any]] | None = None,
    failed_log_text: str = "",
    safety_guard_patterns: list[str] | None = None,
) -> dict[str, Any]:
    status = str(run_obj.get("status") or "").lower()
    conclusion = str(run_obj.get("conclusion") or "").lower()
    is_in_progress = status in ("in_progress", "queued", "waiting", "pending", "requested")
    is_green = status == "completed" and conclusion == "success"
    step_reason = ""
    error_excerpt = ""

    if is_green:
        deploy_green: bool | None = True
        deploy_state = "SUCCESS"
        stop_category = "OK"
    elif is_in_progress:
        deploy_green = None
        deploy_state = "IN_PROGRESS"
        stop_category = "IN_PROGRESS"
        for job in (jobs or []):
            if not isinstance(job, dict):
                continue
            j_stat = str(job.get("status") or "").lower()
            if j_stat in ("in_progress", "queued", "waiting", "pending"):
                j_name = str(job.get("name") or "job")
                active_step = ""
                for st in (job.get("steps") or []):
                    if isinstance(st, dict) and str(st.get("status") or "").lower() in ("in_progress", "queued"):
                        active_step = str(st.get("name") or "")
                        break
                step_reason = f"{j_name} / {active_step} ({j_stat})" if active_step else f"{j_name} ({j_stat})"
                break
        if not step_reason:
            step_reason = f"{run_obj.get('workflowName') or run_obj.get('name') or 'deploy'} ({status})"
    else:
        deploy_green = False
        deploy_state = "FAILED"
        stop_category = "DEPLOY_FAILURE"
        for job in (jobs or []):
            if not isinstance(job, dict):
                continue
            j_conc = str(job.get("conclusion") or "").lower()
            j_stat = str(job.get("status") or "").lower()
            if j_conc in ("failure", "cancelled", "timed_out", "action_required"):
                j_name = str(job.get("name") or "job")
                failed_step = ""
                for st in (job.get("steps") or []):
                    if isinstance(st, dict) and str(st.get("conclusion") or "").lower() in ("failure", "cancelled", "timed_out"):
                        failed_step = str(st.get("name") or "")
                        break
                tag = j_conc or j_stat
                step_reason = f"{j_name} / {failed_step} ({tag})" if failed_step else f"{j_name} ({tag})"
                break
        if not step_reason:
            step_reason = f"{run_obj.get('workflowName') or run_obj.get('name') or 'deploy'} ({conclusion or status or 'unknown'})"

        error_excerpt = extract_failed_log_excerpt(failed_log_text, max_chars=220)
        if error_excerpt and _matches_safety_guard(error_excerpt, safety_guard_patterns):
            stop_category = "SAFETY_GUARD_RETRYABLE"
        elif error_excerpt:
            stop_category = "BUILD_OR_DEPLOY_ERROR"

    stop_reason = (
        f"deploy {status}: {step_reason}"
        if is_in_progress
        else (f"{step_reason}: {error_excerpt}" if (step_reason and error_excerpt) else step_reason)
    )

    return {
        "checked": True,
        "run_id": run_obj.get("databaseId") or run_obj.get("id"),
        "workflow": run_obj.get("workflowName") or run_obj.get("name") or "",
        "title": run_obj.get("displayTitle") or "",
        "head_sha": str(run_obj.get("headSha") or "")[:12],
        "status": status,
        "conclusion": conclusion,
        "deploy_state": deploy_state,
        "deploy_green": deploy_green,
        "run_url": run_obj.get("url") or "",
        "stop_step": step_reason,
        "error_excerpt": error_excerpt,
        "stop_category": stop_category,
        "stop_reason": stop_reason,
    }


def fetch_last_deploy_run_readonly(
    gh_repo: str,
    branch: str = "main",
    workflow_hint: str = "",
    safety_guard_patterns: list[str] | None = None,
) -> dict[str, Any]:
    if _offline_mode() or not gh_repo or not SAFE_SLUG_RE.match(gh_repo) or not SAFE_BRANCH_RE.match(branch):
        return {"checked": False, "deploy_green": None, "run_url": "", "stop_reason": "", "error_excerpt": ""}

    hint = workflow_hint.strip()
    if hint:
        if not SAFE_WORKFLOW_RE.match(hint):
            return {"checked": False, "deploy_green": None, "run_url": "", "stop_reason": "invalid_deploy_workflow_name", "error_excerpt": ""}
        # Bug #1 fix: query the exact workflow directly (never eclipsed by hourly cron runs, NEVER silently substitute another workflow!)
        rc, out, err = _run_ro(
            [
                "gh", "run", "list",
                "--repo", gh_repo,
                "--branch", branch,
                "--workflow", hint,
                "--limit", "1",
                "--json", "databaseId,name,workflowName,displayTitle,status,conclusion,url,headSha,createdAt",
            ],
            timeout=15,
        )
        if rc != 0:
            return {
                "checked": False,
                "deploy_green": None,
                "run_url": "",
                "stop_reason": f"deploy_workflow_query_failed:{hint}:{(err.strip() or 'gh_error')[:90]}",
                "error_excerpt": "",
            }
        try:
            runs = json.loads(out)
        except json.JSONDecodeError:
            return {"checked": False, "deploy_green": None, "run_url": "", "stop_reason": "gh_run_json_error", "error_excerpt": ""}
        if not isinstance(runs, list) or not runs:
            return {
                "checked": False,
                "deploy_green": None,
                "run_url": "",
                "stop_reason": f"deploy_workflow_not_found:{hint}",
                "error_excerpt": "",
            }
        chosen = runs[0]
    else:
        rc, out, err = _run_ro(
            [
                "gh", "run", "list",
                "--repo", gh_repo,
                "--branch", branch,
                "--limit", "25",
                "--json", "databaseId,name,workflowName,displayTitle,status,conclusion,url,headSha,createdAt",
            ],
            timeout=15,
        )
        if rc != 0:
            return {"checked": False, "deploy_green": None, "run_url": "", "stop_reason": (err.strip() or "gh_run_list_failed")[:120], "error_excerpt": ""}
        try:
            runs = json.loads(out)
        except json.JSONDecodeError:
            return {"checked": False, "deploy_green": None, "run_url": "", "stop_reason": "gh_run_json_error", "error_excerpt": ""}
        if not isinstance(runs, list) or not runs:
            return {"checked": False, "deploy_green": None, "run_url": "", "stop_reason": "no_workflow_runs_found", "error_excerpt": ""}
        chosen = None
        for r in runs:
            hay = f"{r.get('workflowName', '')} {r.get('name', '')}".lower()
            if any(bad in hay for bad in ("drift", "watch", "monitor", "cron", "audit")):
                continue
            if any(k in hay for k in ("deploy", "release", "ship")):
                chosen = r
                break
        if chosen is None:
            return {
                "checked": False,
                "deploy_green": None,
                "run_url": "",
                "stop_reason": "no_deploy_workflow_matched_set_deploy_workflow_in_products_json",
                "error_excerpt": "",
            }

    jobs: list[dict[str, Any]] = []
    failed_log_text = ""
    chosen_status = str(chosen.get("status") or "").lower()
    chosen_conc = str(chosen.get("conclusion") or "").lower()
    is_running = chosen_status in ("in_progress", "queued", "waiting", "pending", "requested")
    if chosen_conc != "success" and chosen.get("databaseId"):
        run_id_str = str(chosen["databaseId"])
        rc_j, out_j, _ = _run_ro(
            ["gh", "run", "view", run_id_str, "--repo", gh_repo, "--json", "jobs"],
            timeout=15,
        )
        if rc_j == 0:
            try:
                j_data = json.loads(out_j)
                if isinstance(j_data, dict) and isinstance(j_data.get("jobs"), list):
                    jobs = j_data["jobs"]
            except json.JSONDecodeError:
                pass
        # Only pull --log-failed for completed non-success runs (never for actively running deploys)
        if not is_running:
            rc_l, out_l, _ = _run_ro(
                ["gh", "run", "view", run_id_str, "--repo", gh_repo, "--log-failed"],
                timeout=15,
            )
            if rc_l == 0 and out_l:
                failed_log_text = out_l[-65536:]

    return summarize_deploy_run(
        chosen,
        jobs=jobs,
        failed_log_text=failed_log_text,
        safety_guard_patterns=safety_guard_patterns,
    )


def audit_single_product(
    prod: dict[str, Any],
    *,
    check_health: bool = False,
    check_fly: bool = False,
    check_gh_runs: bool = False,
    allow_fetch: bool = False,
    cli_non_deploy_paths: list[str] | None = None,
    global_safety_guard_patterns: list[str] | None = None,
) -> dict[str, Any]:
    pid = str(prod.get("id") or prod.get("name") or "product")
    repo_path = Path(str(prod.get("repo_path") or ".")).expanduser().resolve()
    branch = str(prod.get("branch") or "main").strip()
    gh_repo = str(prod.get("gh_repo") or "").strip()
    non_deploy_paths = (
        list(prod["non_deploy_paths"])
        if isinstance(prod.get("non_deploy_paths"), list)
        else (cli_non_deploy_paths if cli_non_deploy_paths is not None else DEFAULT_NON_DEPLOY_PATHS)
    )

    main_info = resolve_repo_main_sha(repo_path, branch=branch, allow_fetch=allow_fetch or bool(prod.get("fetch_origin")))
    main_sha = main_info.get("main_sha", "")
    main_prefix = main_sha[:12]

    services: dict[str, str] = {}
    excluded_machines: list[dict[str, str]] = []
    warnings: list[str] = []

    if isinstance(prod.get("deploy_manifest"), dict):
        for k, v in prod["deploy_manifest"].items():
            if str(v).strip():
                services[str(k)] = str(v).strip()[:12]

    if check_health and isinstance(prod.get("endpoints"), dict):
        services.update(fetch_http_endpoints(prod["endpoints"]))

    if isinstance(prod.get("fly_apps"), list):
        for fly_cfg in prod["fly_apps"]:
            if not isinstance(fly_cfg, dict):
                continue
            if check_fly or fly_cfg.get("fly_json_file"):
                f_res = fetch_fly_machines_readonly(fly_cfg)
                services.update(f_res["services"])
                excluded_machines.extend(f_res["excluded_machines"])
                warnings.extend(f_res["warnings"])

    safety_patterns: list[str] = list(global_safety_guard_patterns or [])
    if isinstance(prod.get("safety_guard_patterns"), list):
        safety_patterns.extend(str(x) for x in prod["safety_guard_patterns"] if str(x).strip())

    deploy_run = {"checked": False, "deploy_green": None, "run_url": "", "stop_reason": "", "error_excerpt": ""}
    if isinstance(prod.get("deploy_run_snapshot"), dict):
        snap = prod["deploy_run_snapshot"]
        deploy_run = summarize_deploy_run(
            snap.get("run", snap),
            jobs=snap.get("jobs"),
            failed_log_text=str(snap.get("failed_log_text") or ""),
            safety_guard_patterns=safety_patterns,
        )
    elif check_gh_runs and gh_repo:
        deploy_run = fetch_last_deploy_run_readonly(
            gh_repo,
            branch=branch,
            workflow_hint=str(prod.get("deploy_workflow") or ""),
            safety_guard_patterns=safety_patterns,
        )

    if not main_info.get("ok"):
        return {
            "product": pid,
            "ok": False,
            "drift_status": "REPO_ERROR",
            "error": main_info.get("error"),
            "services": services,
            "deploy_run": deploy_run,
        }
    if not services:
        return {
            "product": pid,
            "ok": True,
            "drift_status": "NO_LIVE_SOURCES_CONFIGURED",
            "main_sha": main_prefix,
            "services": {},
            "deploy_run": deploy_run,
            "warnings": warnings,
        }

    # Evaluate each service against THIS product's own main_sha
    valid_shas: set[str] = set()
    hard_errors: list[str] = []
    service_diffs: dict[str, Any] = {}
    all_code_files: list[str] = []
    all_non_deploy_files: list[str] = []
    any_unshipped_code = False
    any_docs_only = False

    for svc_name, live_val in sorted(services.items()):
        if not SAFE_SHA_RE.match(live_val):
            hard_errors.append(f"{svc_name}:{live_val}")
            any_unshipped_code = True
            continue
        valid_shas.add(live_val.lower()[:12])
        if main_prefix.lower().startswith(live_val.lower()) or live_val.lower().startswith(main_prefix.lower()):
            service_diffs[svc_name] = {"status": "SYNCED", "live_sha": live_val[:12]}
            continue

        diff_ok, changed, diff_err = git_diff_files_between(repo_path, live_val, main_sha)
        if not diff_ok:
            any_unshipped_code = True
            service_diffs[svc_name] = {"status": "UNSHIPPED_UNKNOWN_HISTORY", "live_sha": live_val[:12], "error": diff_err}
        else:
            cls = classify_changed_paths(changed, non_deploy_paths=non_deploy_paths)
            if cls["non_deploy_only"] or cls["changed_total"] == 0:
                any_docs_only = True
                all_non_deploy_files.extend(cls["changed_non_deploy_files"])
                service_diffs[svc_name] = {
                    "status": "DOCS_ONLY_AHEAD",
                    "live_sha": live_val[:12],
                    "non_deploy_files": cls["changed_non_deploy_files"][:25],
                }
            else:
                any_unshipped_code = True
                all_code_files.extend(cls["changed_code_files"])
                all_non_deploy_files.extend(cls["changed_non_deploy_files"])
                service_diffs[svc_name] = {
                    "status": "UNSHIPPED_CODE_DRIFT",
                    "live_sha": live_val[:12],
                    "code_files": cls["changed_code_files"][:25],
                }

    half_deploy = len(valid_shas) > 1
    if hard_errors or (half_deploy and any_unshipped_code):
        drift_status = "HALF_DEPLOY_DRIFT" if half_deploy else "LIVE_SOURCE_ERROR"
        ok = False
    elif any_unshipped_code:
        drift_status = "UNSHIPPED_CODE_DRIFT"
        ok = False
    elif half_deploy:
        # Different services on different SHAs even if delta is docs-only -> surface explicitly
        drift_status = "HALF_DEPLOY_DOCS_DELTA"
        ok = True
    elif any_docs_only:
        drift_status = "DOCS_ONLY_AHEAD"
        ok = True
    else:
        drift_status = "SYNCED"
        ok = True

    if deploy_run.get("checked") and deploy_run.get("deploy_state") == "IN_PROGRESS" and not ok:
        blocking_reason = (
            f"{drift_status}: deploy currently IN_PROGRESS ({deploy_run['stop_step']}) — wait for completion ({deploy_run['run_url']})"
            if deploy_run.get("run_url")
            else f"{drift_status}: deploy currently IN_PROGRESS ({deploy_run['stop_step']})"
        )
    elif deploy_run.get("checked") and deploy_run.get("deploy_green") is False and not ok:
        blocking_reason = (
            f"{drift_status}: deploy stopped at {deploy_run['stop_reason']} ({deploy_run['run_url']})"
            if deploy_run.get("run_url")
            else f"{drift_status}: deploy stopped at {deploy_run['stop_reason']}"
        )
    elif not ok:
        uniq_code = sorted(set(all_code_files))
        blocking_reason = (
            f"{drift_status}: {len(uniq_code)} unshipped code file(s) ({', '.join(uniq_code[:4])})"
            if uniq_code
            else f"{drift_status}: {', '.join(hard_errors) or 'live SHA behind main'}"
        )
    else:
        blocking_reason = ""

    return {
        "product": pid,
        "gh_repo": gh_repo,
        "branch": branch,
        "main_sha": main_prefix,
        "ok": ok,
        "drift_status": drift_status,
        "half_deploy_detected": half_deploy,
        "non_deploy_only": (drift_status == "DOCS_ONLY_AHEAD"),
        "changed_code_files": sorted(set(all_code_files))[:30],
        "changed_non_deploy_files": sorted(set(all_non_deploy_files))[:30],
        "services": services,
        "service_details": service_diffs,
        "excluded_machines": excluded_machines,
        "deploy_run": deploy_run,
        "blocking_reason": blocking_reason,
        "warnings": warnings,
    }


def audit_products_portfolio(
    products_cfg: dict[str, Any],
    *,
    check_health: bool = False,
    check_fly: bool = False,
    check_gh_runs: bool = False,
    allow_fetch: bool = False,
    cli_non_deploy_paths: list[str] | None = None,
) -> dict[str, Any]:
    products = products_cfg.get("products") if isinstance(products_cfg, dict) else []
    if not isinstance(products, list):
        products = []
    global_sg = list(products_cfg.get("safety_guard_patterns") or []) if isinstance(products_cfg, dict) else []
    results = [
        audit_single_product(
            p,
            check_health=check_health,
            check_fly=check_fly,
            check_gh_runs=check_gh_runs,
            allow_fetch=allow_fetch,
            cli_non_deploy_paths=cli_non_deploy_paths,
            global_safety_guard_patterns=global_sg,
        )
        for p in products
        if isinstance(p, dict)
    ]
    failing = [r for r in results if not r.get("ok")]
    return {
        "schema_version": "fractalops_multi_product_drift_v1.4.0",
        "version": VERSION,
        "offline_mode": _offline_mode(),
        "products_checked": len(results),
        "products_ok": len(results) - len(failing),
        "products_drifted": len(failing),
        "all_ok": len(failing) == 0,
        "products": results,
    }


def default_ledger_path() -> Path:
    return Path.home() / "FractalOps" / ".internal" / "task_ledger.jsonl"


def append_task_event(ledger_path: Path, entry: dict[str, Any]) -> dict[str, Any]:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        **entry,
    }
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with ledger_path.open("a", encoding="utf-8") as fh:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return record


def load_latest_tasks(ledger_path: Path) -> dict[str, dict[str, Any]]:
    tasks: dict[str, dict[str, Any]] = {}
    if not ledger_path.is_file():
        return tasks
    for line in ledger_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        tid = str(rec.get("task_id") or "").strip()
        if not tid:
            continue
        cur = tasks.get(tid, {})
        merged = {**cur, **rec}
        tasks[tid] = merged
    return tasks


def evaluate_done_gate(task: dict[str, Any], product_audit: dict[str, Any] | None = None) -> dict[str, Any]:
    merged = bool(task.get("merged", False))
    deploy_green = task.get("deploy_green")
    live_sha_ok = task.get("live_sha_ok")
    smoke_ok = bool(task.get("smoke_ok", False))
    deploy_run_url = str(task.get("deploy_run_url") or "")
    deploy_stop_reason = str(task.get("deploy_stop_reason") or "")

    if product_audit is not None:
        dr = product_audit.get("deploy_run") or {}
        if dr.get("checked"):
            deploy_green = dr.get("deploy_green")
            deploy_run_url = str(dr.get("run_url") or deploy_run_url)
            deploy_stop_reason = str(dr.get("stop_reason") or deploy_stop_reason)
        live_sha_ok = bool(product_audit.get("ok"))

    reasons: list[str] = []
    if not merged:
        reasons.append("PR not merged into main")
    dr_state = str(((product_audit or {}).get("deploy_run") or {}).get("deploy_state") or "")
    if dr_state == "IN_PROGRESS":
        reasons.append(f"deploy currently IN_PROGRESS ({deploy_stop_reason or 'running'}) — wait for completion")
    elif deploy_green is False:
        reasons.append(f"deploy stopped: {deploy_stop_reason or 'workflow failed'}")
    elif deploy_green is None:
        reasons.append("deploy run status not verified")
    if live_sha_ok is not True:
        prod_reason = (product_audit or {}).get("blocking_reason") or "live production SHA behind main"
        reasons.append(prod_reason)
    if not smoke_ok:
        reasons.append("post-deploy symptom smoke probe not confirmed")

    shipped = len(reasons) == 0
    intentionally_not_done = task.get("intentionally_not_done") or []
    if isinstance(intentionally_not_done, str):
        intentionally_not_done = [x.strip() for x in intentionally_not_done.split(";") if x.strip()]

    primary_reason = reasons[0] if reasons else ""
    return {
        "task_id": task.get("task_id"),
        "product": task.get("product"),
        "summary": task.get("summary", ""),
        "verdict": "SHIPPED_VERIFIED" if shipped else "NOT_SHIPPED",
        "shipped": shipped,
        "primary_blocking_reason": primary_reason,
        "all_blocking_reasons": reasons,
        "blocking_message": (
            f"SHIPPED & VERIFIED ({task.get('product')})"
            if shipped
            else f"NOT SHIPPED — blocked by: {primary_reason}"
        ),
        "deploy_run_url": deploy_run_url,
        "deploy_stop_reason": deploy_stop_reason,
        "intentionally_not_done": intentionally_not_done,
        "gates": {
            "merged": merged,
            "deploy_green": deploy_green,
            "live_sha_ok": live_sha_ok,
            "smoke_ok": smoke_ok,
        },
    }


def build_daily_stuck_digest(ledger_path: Path, portfolio_report: dict[str, Any] | None = None) -> dict[str, Any]:
    tasks = load_latest_tasks(ledger_path)
    prod_map = {}
    if portfolio_report and isinstance(portfolio_report.get("products"), list):
        prod_map = {str(p.get("product")): p for p in portfolio_report["products"] if isinstance(p, dict)}

    stuck: list[dict[str, Any]] = []
    shipped_count = 0
    for tid, t in sorted(tasks.items()):
        pa = prod_map.get(str(t.get("product") or ""))
        ev = evaluate_done_gate(t, product_audit=pa)
        if ev["shipped"]:
            shipped_count += 1
        else:
            stuck.append({
                "task_id": tid,
                "product": ev["product"],
                "summary": ev["summary"],
                "blocking_reason": ev["primary_blocking_reason"],
                "deploy_run_url": ev["deploy_run_url"],
                "deploy_stop_reason": ev["deploy_stop_reason"],
                "intentionally_not_done": ev["intentionally_not_done"],
            })
    return {
        "schema_version": "fractalops_daily_stuck_digest_v1.4.0",
        "ledger_path": str(ledger_path),
        "total_tasks": len(tasks),
        "shipped_verified": shipped_count,
        "stuck_count": len(stuck),
        "stuck_tasks": stuck,
    }


def run_self_test() -> int:
    os.environ["FOPS_OFFLINE_ONLY"] = "1"
    with tempfile.TemporaryDirectory(prefix="fops_done_gate_test_") as tmp:
        root = Path(tmp)
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }

        def init_repo(name: str) -> tuple[Path, str]:
            rp = root / name
            rp.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=rp, check=True, env=git_env)
            (rp / "src").mkdir(exist_ok=True)
            (rp / "src" / "app.py").write_text("print('v1')\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=rp, check=True, env=git_env)
            subprocess.run(["git", "commit", "-q", "-m", "feat: initial"], cwd=rp, check=True, env=git_env)
            sha1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=rp, text=True).strip()
            return rp, sha1

        # 1. Product A: synced on main
        repo_a, sha_a = init_repo("svc-synced")

        # 2. Product B: main ahead ONLY by README.md + docs/ + .github/
        repo_b, sha_b_live = init_repo("svc-docs-only")
        (repo_b / "docs").mkdir(exist_ok=True)
        (repo_b / ".github").mkdir(exist_ok=True)
        (repo_b / "README.md").write_text("# Updated docs\n", encoding="utf-8")
        (repo_b / "docs" / "runbook.md").write_text("notes\n", encoding="utf-8")
        (repo_b / ".github" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo_b, check=True, env=git_env)
        subprocess.run(["git", "commit", "-q", "-m", "docs: update runbook"], cwd=repo_b, check=True, env=git_env)

        # 3. Product C: main ahead by src/worker.py + Fly web/worker half-deploy + custom redis excluded + failed deploy run
        repo_c, sha_c_live = init_repo("svc-unshipped-code")
        (repo_c / "src" / "worker.py").write_text("print('v2 fix')\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo_c, check=True, env=git_env)
        subprocess.run(["git", "commit", "-q", "-m", "fix: worker retry"], cwd=repo_c, check=True, env=git_env)
        sha_c_main = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_c, text=True).strip()

        fly_fixture = root / "fly_c.json"
        fly_fixture.write_text(
            json.dumps([
                {
                    "id": "m1", "name": "c-web-1", "state": "started",
                    "config": {"image": f"registry.fly.io/svc-c:ci-{sha_c_main[:12]}-1700", "metadata": {"fly_process_group": "web"}},
                },
                {
                    "id": "m2", "name": "c-worker-1", "state": "started",
                    "config": {"image": f"registry.fly.io/svc-c:ci-{sha_c_live[:12]}-1600", "metadata": {"fly_process_group": "worker"}},
                },
                {
                    "id": "m3", "name": "redis-custom", "state": "started",
                    "config": {"image": "custom/redis:7-alpine", "metadata": {"fly_process_group": "cache"}},
                },
            ]),
            encoding="utf-8",
        )

        portfolio_cfg = {
            "products": [
                {"id": "svc-synced", "repo_path": str(repo_a), "branch": "main", "deploy_manifest": {"web": sha_a[:12]}},
                {"id": "svc-docs-only", "repo_path": str(repo_b), "branch": "main", "deploy_manifest": {"web": sha_b_live[:12]}},
                {
                    "id": "svc-unshipped-code",
                    "repo_path": str(repo_c),
                    "gh_repo": "example/svc-unshipped-code",
                    "branch": "main",
                    "fly_apps": [{"app": "svc-c", "fly_json_file": str(fly_fixture), "exclude_machines": ["redis-custom"]}],
                    "deploy_run_snapshot": {
                        "run": {
                            "databaseId": 99001,
                            "workflowName": "Deploy Prod",
                            "status": "completed",
                            "conclusion": "failure",
                            "url": "https://github.com/example/svc-unshipped-code/actions/runs/99001",
                            "headSha": sha_c_main,
                        },
                        "jobs": [
                            {
                                "name": "deploy-prod",
                                "status": "completed",
                                "conclusion": "failure",
                                "steps": [{"name": "safety-gate-check", "conclusion": "failure"}],
                            }
                        ],
                        "failed_log_text": (
                            "deploy-prod\tsafety-gate-check\t2026-12-06T17:00:01Z Release stopped: active_runs_present (token Bearer topsecret1234567890)\n"
                            "deploy-prod\tsafety-gate-check\t2026-12-06T17:00:02Z ##[error]Process completed with exit code 1.\n"
                        ),
                    },
                    "safety_guard_patterns": ["active_runs_present", "candidate_not_fresh"],
                },
            ]
        }

        rep = audit_products_portfolio(portfolio_cfg)
        by_id = {p["product"]: p for p in rep["products"]}
        assert by_id["svc-synced"]["ok"] is True and by_id["svc-synced"]["drift_status"] == "SYNCED"
        assert by_id["svc-docs-only"]["ok"] is True and by_id["svc-docs-only"]["drift_status"] == "DOCS_ONLY_AHEAD"
        assert by_id["svc-docs-only"]["non_deploy_only"] is True
        c_res = by_id["svc-unshipped-code"]
        assert c_res["ok"] is False
        assert c_res["drift_status"] == "HALF_DEPLOY_DRIFT"
        assert c_res["half_deploy_detected"] is True
        assert "src/worker.py" in c_res["changed_code_files"]
        assert len(c_res["excluded_machines"]) == 1 and c_res["excluded_machines"][0]["machine"] == "redis-custom"
        assert c_res["deploy_run"]["stop_step"] == "deploy-prod / safety-gate-check (failure)"
        assert c_res["deploy_run"]["stop_category"] == "SAFETY_GUARD_RETRYABLE"
        assert "active_runs_present" in c_res["deploy_run"]["error_excerpt"]
        assert "topsecret1234567890" not in c_res["deploy_run"]["error_excerpt"]
        assert "[REDACTED]" in c_res["deploy_run"]["error_excerpt"]
        # Verify custom safety_guard_patterns matches non-builtin token too
        custom_dr = summarize_deploy_run(
            {"status": "completed", "conclusion": "failure", "name": "deploy"},
            failed_log_text="##[error]abort: custom_window_freeze_token",
            safety_guard_patterns=["custom_window_freeze_token"],
        )
        assert custom_dr["stop_category"] == "SAFETY_GUARD_RETRYABLE"
        # Verify in_progress deploy run is classified as IN_PROGRESS (NOT DEPLOY_FAILURE!)
        running_dr = summarize_deploy_run(
            {"status": "in_progress", "conclusion": "", "name": "Deploy Prod"},
            jobs=[{"name": "build-and-deploy", "status": "in_progress", "conclusion": None, "steps": [{"name": "Push image", "status": "in_progress"}]}],
        )
        assert running_dr["deploy_state"] == "IN_PROGRESS"
        assert running_dr["deploy_green"] is None
        assert running_dr["stop_category"] == "IN_PROGRESS"

        # 4. Task Delivery Ledger + Hard Done Gate + Daily Stuck Digest
        ledger = root / "task_ledger.jsonl"
        append_task_event(ledger, {
            "task_id": "T-101",
            "product": "svc-unshipped-code",
            "summary": "Worker retry fix",
            "merged": True,
            "smoke_ok": False,
            "intentionally_not_done": ["legacy batch migration deferred"],
        })
        append_task_event(ledger, {
            "task_id": "T-102",
            "product": "svc-synced",
            "summary": "Clean shipped fix",
            "merged": True,
            "deploy_green": True,
            "live_sha_ok": True,
            "smoke_ok": True,
        })
        digest = build_daily_stuck_digest(ledger, portfolio_report=rep)
        assert digest["total_tasks"] == 2
        assert digest["shipped_verified"] == 1
        assert digest["stuck_count"] == 1
        stuck0 = digest["stuck_tasks"][0]
        assert stuck0["task_id"] == "T-101"
        assert "safety-gate-check" in stuck0["deploy_stop_reason"]
        assert stuck0["intentionally_not_done"] == ["legacy batch migration deferred"]

        print(json.dumps({
            "self_test": "PASS",
            "version": VERSION,
            "offline_only": True,
            "products_verified": 3,
            "docs_only_no_false_alarm": True,
            "fly_half_deploy_and_custom_exclude_ok": True,
            "done_gate_not_shipped_enforced": True,
            "deploy_stop_reason": c_res["deploy_run"]["stop_reason"],
        }))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"FractalOps Done Gate & Multi-Product Deploy Drift (v{VERSION})")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--products-file", default="", help="Path to multi-product JSON config (default ~/FractalOps/products.json)")
    parser.add_argument("--check-health", action="store_true", help="Opt-in read-only HTTP /health check (requires FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--check-fly", action="store_true", help="Opt-in read-only `fly machines list --json` (requires FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--check-gh-runs", action="store_true", help="Opt-in read-only `gh run list`/`view` stop-reason lookup (requires FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--fetch", action="store_true", help="Opt-in read-only `git fetch origin <branch>` before comparing (requires FOPS_OFFLINE_ONLY=0)")
    parser.add_argument("--non-deploy-paths", default="", help="Comma-separated glob patterns ignored as docs-only (e.g. '*.md,docs/**,.github/**')")
    parser.add_argument("--ledger-file", default="", help="Append-only task ledger path (default ~/FractalOps/.internal/task_ledger.jsonl)")
    parser.add_argument("--record-task", action="store_true", help="Append a task delivery state record to the ledger")
    parser.add_argument("--task-id", default="")
    parser.add_argument("--product", default="")
    parser.add_argument("--summary", default="")
    parser.add_argument("--merged", action="store_true")
    parser.add_argument("--smoke-ok", action="store_true")
    parser.add_argument("--intentionally-not-done", default="", help="Semicolon-separated intentionally deferred items")
    parser.add_argument("--check-done", action="store_true", help="Evaluate Hard Done Gate for --task-id")
    parser.add_argument("--daily-stuck", action="store_true", help="Output daily stuck-tasks digest (1 reason per task)")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    ledger_path = Path(args.ledger_file).expanduser() if args.ledger_file else default_ledger_path()
    cli_ndp = [p.strip() for p in args.non_deploy_paths.split(",") if p.strip()] if args.non_deploy_paths else None

    if args.record_task:
        if not args.task_id or not args.product:
            print(json.dumps({"ok": False, "error": "record_task requires --task-id and --product"}))
            return 2
        rec = append_task_event(ledger_path, {
            "task_id": args.task_id.strip(),
            "product": args.product.strip(),
            "summary": args.summary.strip(),
            "merged": bool(args.merged),
            "smoke_ok": bool(args.smoke_ok),
            "intentionally_not_done": [x.strip() for x in args.intentionally_not_done.split(";") if x.strip()],
        })
        print(json.dumps({"ok": True, "recorded": rec}, indent=2, ensure_ascii=False))
        return 0

    portfolio_report = None
    prod_file = Path(args.products_file).expanduser() if args.products_file else (Path.home() / "FractalOps" / "products.json")
    if prod_file.is_file():
        cfg = json.loads(prod_file.read_text(encoding="utf-8"))
        portfolio_report = audit_products_portfolio(
            cfg,
            check_health=args.check_health,
            check_fly=args.check_fly,
            check_gh_runs=args.check_gh_runs,
            allow_fetch=args.fetch,
            cli_non_deploy_paths=cli_ndp,
        )

    if args.check_done:
        tasks = load_latest_tasks(ledger_path)
        t = tasks.get(args.task_id.strip())
        if not t:
            print(json.dumps({"ok": False, "error": f"task_not_found:{args.task_id}"}))
            return 1
        pa = None
        if portfolio_report:
            for p in portfolio_report["products"]:
                if p.get("product") == t.get("product"):
                    pa = p
                    break
        ev = evaluate_done_gate(t, product_audit=pa)
        print(json.dumps(ev, indent=2, ensure_ascii=False))
        return 0 if ev["shipped"] else 1

    if args.daily_stuck:
        digest = build_daily_stuck_digest(ledger_path, portfolio_report=portfolio_report)
        print(json.dumps(digest, indent=2, ensure_ascii=False))
        return 0

    if portfolio_report is not None:
        print(json.dumps(portfolio_report, indent=2, ensure_ascii=False))
        return 0 if portfolio_report["all_ok"] else 1

    print(json.dumps({
        "ok": True,
        "version": VERSION,
        "note": "No ~/FractalOps/products.json found. Pass --products-file <path> or --self-test.",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
