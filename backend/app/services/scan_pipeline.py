from __future__ import annotations

import asyncio
import secrets
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Set

from ..scanners.dependency_scanner import run_dependency_scanner
from ..scanners.performance_scanner import run_performance_scanner
from ..scanners.quality_scanner import run_quality_scanner
from ..scanners.secrets_scanner import run_secrets_scanner
from ..scanners.security_scanner import run_security_scanner
from ..store import add_audit_log, upsert_persisted_scan, utc_now_iso
from .architecture_analyzer import build_architecture_graph
from .gemini_service import enrich_findings_with_gemini
from .github_service import fetch_repository_files
from .scoring import calculate_deterministic_scores

STAGE_NAMES = [
    "Repository validation",
    "Repository retrieval",
    "File discovery",
    "Language detection",
    "Dependency discovery & OSV lookup",
    "Security vulnerability scanning",
    "Secrets detection",
    "Code quality & complexity scanning",
    "Performance & latency analysis",
    "AI-assisted review & remediation",
    "Finding normalization & risk scoring",
    "Report indexing & finalization",
]

_scan_jobs: Dict[str, Dict[str, Any]] = {}
_cancelled_scans: Set[str] = set()
_subscribers: Dict[str, List[asyncio.Queue]] = {}


def list_scan_jobs(owner_uid: str) -> List[Dict[str, Any]]:
    jobs = [j for j in _scan_jobs.values() if j.get("ownerUid") == owner_uid]
    jobs.sort(key=lambda x: str(x.get("startedAt", "")), reverse=True)
    return jobs


def get_scan_job(scan_id: str, owner_uid: str) -> Optional[Dict[str, Any]]:
    job = _scan_jobs.get(scan_id)
    if not job or job.get("ownerUid") != owner_uid:
        return None
    return job


def subscribe_scan_progress(scan_id: str) -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue()
    _subscribers.setdefault(scan_id, []).append(q)
    return q


def unsubscribe_scan_progress(scan_id: str, q: asyncio.Queue) -> None:
    subs = _subscribers.get(scan_id)
    if subs and q in subs:
        subs.remove(q)
        if not subs:
            _subscribers.pop(scan_id, None)


def _elapsed_ms(started_iso: str) -> int:
    try:
        dt = datetime.fromisoformat(started_iso.replace("Z", "+00:00"))
        return max(0, int((time.time() - dt.timestamp()) * 1000))
    except Exception:
        return 0


def _emit_progress(job: Dict[str, Any]) -> None:
    payload = {
        "id": job["id"],
        "status": job["status"],
        "progress": job["progress"],
        "currentStage": job["currentStage"],
        "stages": job["stages"],
        "filesScanned": job["filesScanned"],
        "durationMs": _elapsed_ms(job["startedAt"]),
        "error": job.get("error"),
        "failedStage": job.get("failedStage"),
    }
    for q in list(_subscribers.get(job["id"], [])):
        try:
            q.put_nowait(payload)
        except Exception:
            pass


def cancel_scan_job(scan_id: str, owner_uid: str) -> bool:
    job = _scan_jobs.get(scan_id)
    if not job or job.get("ownerUid") != owner_uid or job.get("status") not in ("running", "queued"):
        return False
    _cancelled_scans.add(scan_id)
    job["status"] = "cancelled"
    job["completedAt"] = utc_now_iso()
    job["durationMs"] = _elapsed_ms(job["startedAt"])
    upsert_persisted_scan(job, owner_uid)
    _emit_progress(job)
    return True


def update_finding_status_in_memory(finding_id: str, status: str, owner_uid: str) -> Optional[Dict[str, Any]]:
    for job in _scan_jobs.values():
        if job.get("ownerUid") != owner_uid:
            continue
        findings = job.get("findings") or []
        for idx, f in enumerate(findings):
            if f.get("id") == finding_id:
                updated = {**f, "status": status, "ownerUid": owner_uid}
                findings[idx] = updated
                job["scores"] = calculate_deterministic_scores(findings)
                return updated
    return None


def _create_initial_stages() -> List[Dict[str, Any]]:
    return [
        {"stageNumber": idx + 1, "name": name, "status": "pending"}
        for idx, name in enumerate(STAGE_NAMES)
    ]


def start_scan_pipeline(
    repo: Dict[str, Any],
    branch: str,
    scan_mode: str,
    ai_enabled: bool,
    owner_uid: str,
    commit_sha: Optional[str] = None,
    pr_number: Optional[int] = None,
    base_commit_sha: Optional[str] = None,
    suppressed_fingerprints: Optional[List[str]] = None,
) -> Dict[str, Any]:
    scan_id = f"scan_{int(time.time() * 1000):x}_{secrets.token_hex(3)}"
    job: Dict[str, Any] = {
        "id": scan_id,
        "repoId": repo["id"],
        "repoFullName": repo["fullName"],
        "branch": branch or repo.get("selectedBranch") or repo.get("defaultBranch") or "main",
        "commitSha": commit_sha or repo.get("latestCommitSha") or "HEAD",
        "scanMode": scan_mode,
        "prNumber": pr_number,
        "baseCommitSha": base_commit_sha,
        "aiEnabled": ai_enabled,
        "status": "queued",
        "progress": 0,
        "currentStage": STAGE_NAMES[0],
        "stages": _create_initial_stages(),
        "startedAt": utc_now_iso(),
        "durationMs": 0,
        "filesScanned": 0,
        "scores": {
            "overallScore": 100,
            "securityScore": 100,
            "reliabilityScore": 100,
            "performanceScore": 100,
            "dependencyScore": 100,
            "criticalCount": 0,
            "highCount": 0,
            "mediumCount": 0,
            "lowCount": 0,
            "infoCount": 0,
            "methodologyNote": "",
        },
        "findings": [],
        "dependencies": [],
        "fileMetrics": [],
        "ownerUid": owner_uid,
    }
    _scan_jobs[scan_id] = job
    upsert_persisted_scan(job, owner_uid)

    asyncio.create_task(_execute_pipeline(job, repo, set(suppressed_fingerprints or [])))
    return job


class _ScanCancelledError(Exception):
    pass


async def _execute_pipeline(
    job: Dict[str, Any],
    repo: Dict[str, Any],
    suppressed: Set[str],
) -> None:
    async def run_stage(index: int, coro_fn):
        if job["id"] in _cancelled_scans:
            raise _ScanCancelledError()
        stage = job["stages"][index]
        stage["status"] = "running"
        job["currentStage"] = stage["name"]
        job["progress"] = round((index / len(STAGE_NAMES)) * 100)
        _emit_progress(job)

        t0 = time.time()
        try:
            res = await coro_fn()
            stage["status"] = "completed"
            stage["durationMs"] = int((time.time() - t0) * 1000)
            job["progress"] = round(((index + 1) / len(STAGE_NAMES)) * 100)
            _emit_progress(job)
            return res
        except Exception as err:
            stage["status"] = "failed"
            stage["durationMs"] = int((time.time() - t0) * 1000)
            stage["detail"] = str(err)
            job["failedStage"] = stage["name"]
            raise

    job["status"] = "running"
    _emit_progress(job)
    files: List[Dict[str, Any]] = []

    try:
        async def _s0():
            if not repo.get("fullName") or not job.get("branch"):
                raise ValueError("Invalid repository or branch configuration.")
            job["stages"][0]["detail"] = (
                f"Validated {repo['fullName']} @ {job['branch']} ({job['scanMode']} mode)"
            )

        await run_stage(0, _s0)

        async def _s1():
            mode = job["scanMode"] if job["scanMode"] in ("incremental", "pr") else "full"
            fetched, resolved_sha, total_disc = await fetch_repository_files(
                repo=repo,
                branch=job["branch"],
                scan_mode=mode,
                commit_sha=job.get("commitSha"),
                base_commit_sha=job.get("baseCommitSha"),
                pr_number=job.get("prNumber"),
            )
            job["commitSha"] = resolved_sha
            job["filesScanned"] = len(fetched)
            job["stages"][1]["detail"] = (
                f"Loaded {len(fetched)} files transiently in memory (commit {resolved_sha[:8]})"
            )
            return fetched, total_disc

        files, total_discovered = await run_stage(1, _s1)

        ctx = {
            "repoId": repo["id"],
            "repoFullName": repo["fullName"],
            "scanId": job["id"],
            "branch": job["branch"],
            "commitSha": job["commitSha"],
        }

        async def _s2():
            job["stages"][2]["detail"] = f"{len(files)} scannable files selected from {total_discovered} discovered"

        await run_stage(2, _s2)

        async def _s3():
            langs = sorted({str(f.get("language", "")) for f in files if f.get("language")})
            job["stages"][3]["detail"] = f"Detected: {', '.join(langs) or 'None'}"

        await run_stage(3, _s3)

        async def _s4():
            deps, dep_findings = await run_dependency_scanner(files, ctx)
            job["dependencies"] = deps
            job["stages"][4]["detail"] = f"Audited {len(deps)} packages via OSV.dev ({len(dep_findings)} advisories)"
            return dep_findings

        dep_findings = await run_stage(4, _s4)

        async def _s5():
            res = run_security_scanner(files, ctx)
            job["stages"][5]["detail"] = f"Found {len(res)} static security issues"
            return res

        sec_findings = await run_stage(5, _s5)

        async def _s6():
            res = run_secrets_scanner(files, ctx)
            job["stages"][6]["detail"] = f"Found {len(res)} exposed credential/secret patterns"
            return res

        secret_findings = await run_stage(6, _s6)

        async def _s7():
            res_f, res_m = run_quality_scanner(files, ctx)
            job["stages"][7]["detail"] = f"Analyzed {len(res_m)} files ({len(res_f)} quality issues)"
            return res_f, res_m

        qual_findings, qual_metrics = await run_stage(7, _s7)

        async def _s8():
            res = run_performance_scanner(files, ctx)
            job["stages"][8]["detail"] = f"Identified {len(res)} static performance bottlenecks"
            return res

        perf_findings = await run_stage(8, _s8)

        now_iso = utc_now_iso()
        unified: List[Dict[str, Any]] = []
        for f in (*sec_findings, *secret_findings, *qual_findings, *perf_findings, *dep_findings):
            item = dict(f)
            if item["fingerprint"] in suppressed:
                item["status"] = "False Positive"
            item["createdAt"] = now_iso
            item["ownerUid"] = job["ownerUid"]
            unified.append(item)

        calculate_deterministic_scores(unified)

        if job.get("aiEnabled"):
            async def _s9():
                nonlocal unified
                try:
                    unified = await enrich_findings_with_gemini(unified, files)
                    job["stages"][9]["detail"] = "Enriched top findings with Gemini 4 Hydrogen remediation & impact analysis"
                except Exception as ai_err:
                    job["stages"][9]["detail"] = f"Static findings preserved; AI review skipped: {ai_err}"

            await run_stage(9, _s9)
        else:
            job["stages"][9]["status"] = "skipped"
            job["stages"][9]["detail"] = "Static-only mode enabled (source code not sent to external AI)"
            job["progress"] = round((10 / len(STAGE_NAMES)) * 100)
            _emit_progress(job)

        async def _s10():
            deduped: Dict[str, Dict[str, Any]] = {}
            for f in unified:
                fp = f["fingerprint"]
                if fp not in deduped:
                    # Zero-code-retention: strip raw source snippets
                    deduped[fp] = {**f, "codeSnippet": ""}
            job["findings"] = sorted(deduped.values(), key=lambda x: x.get("priorityScore", 0), reverse=True)
            job["scores"] = calculate_deterministic_scores(job["findings"])

            metric_map = {m["filePath"]: dict(m) for m in qual_metrics}
            for f in job["findings"]:
                fp = f["filePath"]
                m = metric_map.setdefault(
                    fp,
                    {
                        "filePath": fp,
                        "language": "Manifest",
                        "linesOfCode": 10,
                        "cyclomaticComplexity": 1,
                        "securityIssues": 0,
                        "qualityIssues": 0,
                        "performanceIssues": 0,
                        "totalIssues": 0,
                    },
                )
                if f["category"] in ("Security", "Secrets", "Dependency"):
                    m["securityIssues"] += 1
                elif f["category"] == "Performance":
                    m["performanceIssues"] += 1
                m["totalIssues"] = m["securityIssues"] + m["qualityIssues"] + m["performanceIssues"]

            job["fileMetrics"] = sorted(metric_map.values(), key=lambda x: x["totalIssues"], reverse=True)
            job["architecture"] = build_architecture_graph(files, job["findings"])
            job["stages"][10]["detail"] = (
                f"Health Score {job['scores']['overallScore']}/100 · "
                f"Mapped {job['architecture']['totalFiles']} files & {job['architecture']['totalFunctions']} functions"
            )

        await run_stage(10, _s10)

        async def _s11():
            job["status"] = "completed"
            job["completedAt"] = utc_now_iso()
            job["durationMs"] = _elapsed_ms(job["startedAt"])
            job["stages"][11]["detail"] = f"Completed in {job['durationMs'] / 1000:.1f}s (source files discarded)"
            upsert_persisted_scan(job, job["ownerUid"])
            add_audit_log("scan.completed", f"{job['repoFullName']} score={job['scores']['overallScore']}", job["ownerUid"])

        await run_stage(11, _s11)
        _emit_progress(job)

    except _ScanCancelledError:
        job["status"] = "cancelled"
        job["completedAt"] = utc_now_iso()
        job["durationMs"] = _elapsed_ms(job["startedAt"])
        upsert_persisted_scan(job, job["ownerUid"])
        _emit_progress(job)
    except Exception as err:
        job["status"] = "failed"
        job["error"] = str(err)
        job["completedAt"] = utc_now_iso()
        job["durationMs"] = _elapsed_ms(job["startedAt"])
        upsert_persisted_scan(job, job["ownerUid"])
        _emit_progress(job)
    finally:
        # Release transient source files immediately
        for f in files:
            f["content"] = ""
        files.clear()
