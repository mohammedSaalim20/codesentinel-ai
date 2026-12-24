from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .auth import AuthenticatedUser, create_session_token, require_auth, revoke_session_token
from .config import APP_URL, DIST_DIR
from .security import check_rate_limit
from .services.architecture_analyzer import (
    build_architecture_from_metadata,
    build_architecture_graph,
    generate_architecture_suggestions,
)
from .services.gemini_service import (
    SUPPORTED_DOC_MIMES,
    analyze_uploaded_document,
    format_gemini_error,
    quick_triage_with_flash_lite,
    run_free_web_grounded_research,
    run_security_chat,
    semantic_search_with_embeddings,
)
from .services.github_service import (
    BENCHMARK_FIXTURE_FILES,
    connect_repository,
    get_connected_repo_by_id,
    list_repository_branches,
    register_repo_in_session,
    remove_repo_from_session,
)
from .services.ingest_service import (
    build_zero_pull_cli_snippet,
    build_zero_pull_workflow_yaml,
    create_sample_zero_pull_sarif,
    ingest_zero_pull_results,
)
from .services.report_service import (
    generate_csv_report,
    generate_html_report,
    generate_json_report,
    generate_pdf_report_bytes,
)
from .services.scan_pipeline import (
    cancel_scan_job,
    get_scan_job,
    list_scan_jobs,
    start_scan_pipeline,
    subscribe_scan_progress,
    unsubscribe_scan_progress,
    update_finding_status_in_memory,
)
from .store import (
    BENCHMARK_FIXTURE_ID,
    add_audit_log,
    create_ingest_token,
    create_local_user,
    delete_audit_document,
    delete_persisted_repo,
    get_all_persisted_findings,
    get_all_session_hydration_repos,
    get_audit_documents,
    get_audit_logs,
    get_false_positive_fingerprints,
    get_false_positives,
    get_persisted_repo_by_id,
    get_persisted_repos,
    get_persisted_scan_by_id,
    get_persisted_scans,
    list_ingest_tokens,
    revoke_ingest_token,
    save_audit_document,
    update_persisted_finding_status,
    upsert_persisted_repo,
    verify_ingest_token,
    verify_local_user_credentials,
)

VALID_STATUSES = {"Open", "In Progress", "Fixed", "Accepted Risk", "False Positive"}
MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB

# Hydrate session repository registry from persistent store
for _repo in get_all_session_hydration_repos():
    register_repo_in_session(_repo)

app = FastAPI(title="CodeSentinel AI API", version="2.0.0")


# ---------------------------------------------------------------------------
# Security headers & error formatting (frontend expects {"error": "..."})
# ---------------------------------------------------------------------------
@app.middleware("http")
async def security_headers_and_rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api"):
        try:
            check_rate_limit(request, max_requests=180, window_seconds=60.0)
        except HTTPException as exc:
            return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"error": str(exc.detail)})


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError):
    return JSONResponse(status_code=400, content={"error": f"Invalid request payload: {exc.errors()}"})


def _strip_token_ref(repo: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in repo.items() if k != "tokenRef"}


def _get_merged_scans(owner_uid: str) -> List[Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    for s in get_persisted_scans(owner_uid):
        merged[s["id"]] = s
    for s in list_scan_jobs(owner_uid):
        merged[s["id"]] = s
    return sorted(merged.values(), key=lambda x: str(x.get("startedAt", "")), reverse=True)


def _get_merged_scan_by_id(scan_id: str, owner_uid: str) -> Optional[Dict[str, Any]]:
    return get_scan_job(scan_id, owner_uid) or get_persisted_scan_by_id(scan_id, owner_uid)


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------
class RegisterPayload(BaseModel):
    username: str
    password: str
    displayName: Optional[str] = None


class LoginPayload(BaseModel):
    username: str
    password: str


class ConnectRepoPayload(BaseModel):
    url: str
    accessToken: Optional[str] = None
    branch: Optional[str] = None


class StartScanPayload(BaseModel):
    repoId: str
    branch: Optional[str] = None
    commitSha: Optional[str] = None
    scanMode: Optional[str] = "full"
    prNumber: Optional[int] = None
    baseCommitSha: Optional[str] = None
    aiEnabled: bool = True


class UpdateFindingStatusPayload(BaseModel):
    status: str
    reason: Optional[str] = None


class CreateIngestTokenPayload(BaseModel):
    label: Optional[str] = "CI/CD Zero-Pull Token"
    repoScope: Optional[str] = None


class QuickTriagePayload(BaseModel):
    title: str
    severity: Optional[str] = "Medium"
    filePath: Optional[str] = "unknown"
    codeSnippet: Optional[str] = ""
    description: Optional[str] = ""
    question: Optional[str] = None


class ChatPayload(BaseModel):
    model: Optional[str] = "gemini-4-hydrogen"
    history: Optional[List[Dict[str, Any]]] = None
    message: str
    scanId: Optional[str] = None


class SemanticSearchPayload(BaseModel):
    query: str
    scanId: Optional[str] = None


class ResearchPayload(BaseModel):
    topic: str


# ---------------------------------------------------------------------------
# PUBLIC HEALTH & ZERO-PULL CI/CD PUSH ENDPOINT
# ---------------------------------------------------------------------------
@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "backend": "python-fastapi",
        "mode": "100% Free Local + Google Auth Isolation",
    }


@app.post("/api/ingest/results", status_code=201)
async def ingest_results(request: Request):
    check_rate_limit(request, max_requests=60, window_seconds=60.0)
    try:
        auth_header = request.headers.get("authorization", "")
        raw_token = (
            auth_header[7:].strip()
            if auth_header.startswith("Bearer ")
            else request.headers.get("x-codesentinel-token", "").strip()
        )
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"error": "JSON object payload required."})

        is_raw_sarif = isinstance(body.get("runs"), list)
        repo_full_name = str(
            (request.headers.get("x-repo-name") if is_raw_sarif else body.get("repoFullName"))
            or request.headers.get("x-repo-name")
            or ""
        ).strip()
        if not repo_full_name:
            return JSONResponse(
                status_code=400,
                content={"error": "Repository name is required (provide repoFullName in JSON body or X-Repo-Name header)."},
            )

        verified = verify_ingest_token(raw_token, repo_full_name)
        if not verified:
            return JSONResponse(
                status_code=401,
                content={"error": "Invalid, revoked, or out-of-scope ingest token. Generate a token in Zero-Pull CI/CD settings."},
            )

        payload: Dict[str, Any] = (
            {
                "repoFullName": repo_full_name,
                "branch": request.headers.get("x-repo-branch", "main"),
                "commitSha": request.headers.get("x-commit-sha", ""),
                "sarif": body,
            }
            if is_raw_sarif
            else {
                "repoFullName": repo_full_name,
                "branch": body.get("branch") if isinstance(body.get("branch"), str) else request.headers.get("x-repo-branch", "main"),
                "commitSha": body.get("commitSha") if isinstance(body.get("commitSha"), str) else request.headers.get("x-commit-sha", ""),
                "repoUrl": body.get("repoUrl"),
                "languages": body.get("languages"),
                "filesScanned": body.get("filesScanned"),
                "sarif": body.get("sarif"),
                "sarifReports": body.get("sarifReports"),
                "findings": body.get("findings"),
                "dependencies": body.get("dependencies"),
                "architecture": body.get("architecture"),
            }
        )
        result = ingest_zero_pull_results(payload, f"token:{verified['label']}", verified["ownerUid"])
        return {
            "ingested": True,
            "scan": result["scan"],
            "repository": result["repository"],
            "scanners": result["scanners"],
            "zeroCodeRetention": True,
        }
    except Exception as exc:
        return JSONResponse(status_code=400, content={"error": str(exc) or "Failed to ingest CI/CD scan results."})


# ---------------------------------------------------------------------------
# LOCAL USERNAME/PASSWORD AUTH
# ---------------------------------------------------------------------------
@app.post("/api/auth/register", status_code=201)
async def register_local(payload: RegisterPayload, request: Request):
    check_rate_limit(request, max_requests=20, window_seconds=60.0)
    try:
        user = create_local_user(payload.username, payload.password, payload.displayName)
        token = create_session_token(user["uid"], user["username"], user["displayName"])
        return {
            "token": token,
            "user": {
                "uid": user["uid"],
                "email": "",
                "name": user["displayName"],
                "emailVerified": True,
                "provider": "local",
                "username": user["username"],
            },
        }
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})


@app.post("/api/auth/login")
async def login_local(payload: LoginPayload, request: Request):
    check_rate_limit(request, max_requests=20, window_seconds=60.0)
    if not payload.username.strip() or not payload.password:
        return JSONResponse(status_code=400, content={"error": "Username and password are required."})
    user = verify_local_user_credentials(payload.username, payload.password)
    if not user:
        return JSONResponse(status_code=401, content={"error": "Invalid username or password."})
    token = create_session_token(user["uid"], user["username"], user["displayName"])
    add_audit_log("auth.local_login", user["username"], user["uid"])
    return {
        "token": token,
        "user": {
            "uid": user["uid"],
            "email": "",
            "name": user["displayName"],
            "emailVerified": True,
            "provider": "local",
            "username": user["username"],
        },
    }


@app.get("/api/auth/me")
async def auth_me(user: AuthenticatedUser = Depends(require_auth)):
    return {"user": user.to_dict()}


@app.post("/api/auth/logout")
async def auth_logout(request: Request, _user: AuthenticatedUser = Depends(require_auth)):
    sess_tok = getattr(request.state, "session_token", None)
    if sess_tok:
        revoke_session_token(sess_tok)
    return {"signedOut": True}


# ---------------------------------------------------------------------------
# REPOSITORY ENDPOINTS
# ---------------------------------------------------------------------------
@app.get("/api/repositories")
async def list_repositories(user: AuthenticatedUser = Depends(require_auth)):
    repos = [_strip_token_ref(r) for r in get_persisted_repos(user.uid)]
    return {"repositories": repos}


@app.post("/api/repositories/connect", status_code=201)
async def connect_repo_endpoint(payload: ConnectRepoPayload, user: AuthenticatedUser = Depends(require_auth)):
    if not payload.url.strip():
        return JSONResponse(status_code=400, content={"error": "Repository URL is required."})
    try:
        repository, branches = await connect_repository(
            url=payload.url,
            owner_uid=user.uid,
            access_token=payload.accessToken,
            branch=payload.branch,
        )
        upsert_persisted_repo(repository, user.uid)
        add_audit_log("repository.connected", f"{repository['fullName']} ({repository['selectedBranch']})", user.uid)
        return {"repository": _strip_token_ref(repository), "branches": branches}
    except Exception as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})


@app.get("/api/repositories/{repo_id}")
async def get_repository(repo_id: str, user: AuthenticatedUser = Depends(require_auth)):
    repo = get_connected_repo_by_id(repo_id, user.uid) or get_persisted_repo_by_id(repo_id, user.uid)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    return {"repository": _strip_token_ref(repo)}


@app.get("/api/repositories/{repo_id}/branches")
async def get_repository_branches(repo_id: str, user: AuthenticatedUser = Depends(require_auth)):
    repo = get_connected_repo_by_id(repo_id, user.uid) or get_persisted_repo_by_id(repo_id, user.uid)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found.")
    branches = await list_repository_branches(repo)
    return {"branches": branches}


@app.delete("/api/repositories/{repo_id}")
async def remove_repository(repo_id: str, user: AuthenticatedUser = Depends(require_auth)):
    removed = delete_persisted_repo(repo_id, user.uid)
    if not removed:
        return JSONResponse(status_code=400, content={"error": "Repository cannot be deleted or was not found."})
    remove_repo_from_session(repo_id, user.uid)
    add_audit_log("repository.deleted", repo_id, user.uid)
    return {"deleted": True, "repoId": repo_id}


# ---------------------------------------------------------------------------
# SCAN EXECUTION & REAL-TIME SSE PROGRESS
# ---------------------------------------------------------------------------
@app.get("/api/scans")
async def list_scans(repoId: Optional[str] = Query(default=None), user: AuthenticatedUser = Depends(require_auth)):
    scans = _get_merged_scans(user.uid)
    if repoId:
        scans = [s for s in scans if s.get("repoId") == repoId]
    return {"scans": scans}


@app.post("/api/scans", status_code=202)
async def create_scan(payload: StartScanPayload, user: AuthenticatedUser = Depends(require_auth)):
    if not payload.repoId:
        return JSONResponse(status_code=400, content={"error": "repoId is required to initiate a scan."})
    repo = get_connected_repo_by_id(payload.repoId, user.uid) or get_persisted_repo_by_id(payload.repoId, user.uid)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found. Connect the repository first.")

    valid_mode = payload.scanMode if payload.scanMode in ("incremental", "pr") else "full"
    suppressed = get_false_positive_fingerprints(repo["id"], user.uid)
    job = start_scan_pipeline(
        repo=repo,
        branch=(payload.branch or "").strip() or repo.get("selectedBranch") or repo.get("defaultBranch") or "main",
        commit_sha=(payload.commitSha or "").strip() or None,
        scan_mode=valid_mode,
        pr_number=payload.prNumber if (payload.prNumber and payload.prNumber > 0) else None,
        base_commit_sha=(payload.baseCommitSha or "").strip() or None,
        ai_enabled=bool(payload.aiEnabled),
        suppressed_fingerprints=suppressed,
        owner_uid=user.uid,
    )
    add_audit_log("scan.started", f"{repo['fullName']} ({valid_mode}, ai={bool(payload.aiEnabled)})", user.uid)
    return {"scan": job}


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str, user: AuthenticatedUser = Depends(require_auth)):
    scan = _get_merged_scan_by_id(scan_id, user.uid)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"scan": scan}


@app.get("/api/scans/{scan_id}/architecture")
async def get_scan_architecture(scan_id: str, user: AuthenticatedUser = Depends(require_auth)):
    scan = _get_merged_scan_by_id(scan_id, user.uid)
    if not scan:
        if scan_id == "fixture":
            graph = build_architecture_graph(BENCHMARK_FIXTURE_FILES, [])
            return {
                "architecture": graph,
                "source": "fixture-preview",
                "repoFullName": "codesentinel-fixtures/vulnerable-commerce-api",
                "branch": "main",
                "commitSha": "f4a9c2e81b7d304829c1a5f6b90311d8a7c0e214",
            }
        raise HTTPException(status_code=404, detail="Scan not found.")

    arch = scan.get("architecture")
    if isinstance(arch, dict) and arch.get("files"):
        suggestions = arch.get("suggestions") or generate_architecture_suggestions(
            files=arch.get("files", []),
            file_edges=arch.get("fileEdges", []),
            functions=arch.get("functions", []),
            call_edges=arch.get("callEdges", []),
            findings=scan.get("findings", []),
            external_packages=arch.get("externalPackages", []),
        )
        return {
            "architecture": {**arch, "suggestions": suggestions},
            "source": "scan-metadata",
            "repoFullName": scan.get("repoFullName"),
            "branch": scan.get("branch"),
            "commitSha": scan.get("commitSha"),
        }

    if scan.get("repoId") == BENCHMARK_FIXTURE_ID:
        graph = build_architecture_graph(BENCHMARK_FIXTURE_FILES, scan.get("findings", []))
        return {
            "architecture": graph,
            "source": "fixture-analysis",
            "repoFullName": scan.get("repoFullName"),
            "branch": scan.get("branch"),
            "commitSha": scan.get("commitSha"),
        }

    fallback = build_architecture_from_metadata(
        scan.get("fileMetrics", []),
        scan.get("findings", []),
        scan.get("dependencies", []),
    )
    return {
        "architecture": fallback,
        "source": "metadata-only",
        "repoFullName": scan.get("repoFullName"),
        "branch": scan.get("branch"),
        "commitSha": scan.get("commitSha"),
    }


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str, user: AuthenticatedUser = Depends(require_auth)):
    ok = cancel_scan_job(scan_id, user.uid)
    if not ok:
        return JSONResponse(status_code=400, content={"error": "Scan is not active or cannot be cancelled."})
    add_audit_log("scan.cancelled", scan_id, user.uid)
    return {"cancelled": True}


@app.get("/api/scans/{scan_id}/progress")
async def stream_scan_progress(scan_id: str, request: Request, user: AuthenticatedUser = Depends(require_auth)):
    current = _get_merged_scan_by_id(scan_id, user.uid)
    if not current:
        raise HTTPException(status_code=404, detail="Scan not found.")

    async def event_generator():
        initial = {
            "id": current["id"],
            "status": current["status"],
            "progress": current["progress"],
            "currentStage": current["currentStage"],
            "stages": current["stages"],
            "filesScanned": current["filesScanned"],
            "durationMs": current["durationMs"],
            "error": current.get("error"),
            "failedStage": current.get("failedStage"),
        }
        yield f"data: {json.dumps(initial)}\n\n"

        if current["status"] in ("completed", "failed", "cancelled"):
            return

        queue = subscribe_scan_progress(scan_id)
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    payload = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(payload)}\n\n"
                    if payload.get("status") in ("completed", "failed", "cancelled"):
                        break
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            unsubscribe_scan_progress(scan_id, queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


# ---------------------------------------------------------------------------
# FINDINGS & FALSE-POSITIVE WORKFLOW
# ---------------------------------------------------------------------------
@app.get("/api/findings")
async def list_findings(
    scanId: Optional[str] = None,
    repoId: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    user: AuthenticatedUser = Depends(require_auth),
):
    if scanId:
        scan = _get_merged_scan_by_id(scanId, user.uid)
        findings = list(scan.get("findings", [])) if scan else []
    else:
        findings = get_all_persisted_findings(user.uid)

    if repoId:
        findings = [f for f in findings if f.get("repoId") == repoId]
    if severity and severity != "All":
        findings = [f for f in findings if f.get("severity") == severity]
    if category and category != "All":
        findings = [f for f in findings if f.get("category") == category]
    if status and status != "All":
        findings = [f for f in findings if f.get("status") == status]
    if search and search.strip():
        q = search.lower()
        findings = [
            f for f in findings
            if q in str(f.get("title", "")).lower()
            or q in str(f.get("filePath", "")).lower()
            or q in str(f.get("description", "")).lower()
            or q in str(f.get("vulnerabilityId", "")).lower()
        ]

    findings.sort(key=lambda x: x.get("priorityScore", 0), reverse=True)
    return {"findings": findings, "total": len(findings)}


@app.patch("/api/findings/{finding_id}/status")
async def patch_finding_status(
    finding_id: str,
    payload: UpdateFindingStatusPayload,
    user: AuthenticatedUser = Depends(require_auth),
):
    if payload.status not in VALID_STATUSES:
        return JSONResponse(status_code=400, content={"error": "Invalid finding status."})
    update_finding_status_in_memory(finding_id, payload.status, user.uid)
    result = update_persisted_finding_status(finding_id, payload.status, user.uid, payload.reason)
    if not result:
        raise HTTPException(status_code=404, detail="Finding not found.")
    updated_finding, updated_scan = result
    return {"finding": updated_finding, "updatedScores": updated_scan["scores"]}


@app.get("/api/false-positives")
async def list_false_positives(user: AuthenticatedUser = Depends(require_auth)):
    return {"rules": get_false_positives(user.uid)}


# ---------------------------------------------------------------------------
# ANALYTICS OVERVIEW
# ---------------------------------------------------------------------------
@app.get("/api/analytics/overview")
async def analytics_overview(
    scanId: Optional[str] = None,
    user: AuthenticatedUser = Depends(require_auth),
):
    scans = [s for s in _get_merged_scans(user.uid) if s.get("status") == "completed"]
    active_scan = _get_merged_scan_by_id(scanId, user.uid) if scanId else (scans[0] if scans else None)
    if not active_scan:
        return {"activeScan": None, "history": [], "recurringIssues": []}

    recurring_map: Dict[str, Dict[str, Any]] = {}
    for f in active_scan.get("findings") or []:
        t = str(f.get("title", ""))
        if t in recurring_map:
            recurring_map[t]["count"] += 1
        else:
            recurring_map[t] = {
                "title": t,
                "category": f.get("category", ""),
                "count": 1,
                "severity": f.get("severity", ""),
            }

    history = [
        {
            "scanId": s["id"],
            "timestamp": s.get("completedAt") or s.get("startedAt"),
            "branch": s.get("branch"),
            "commitSha": str(s.get("commitSha", ""))[:7],
            "overallScore": (s.get("scores") or {}).get("overallScore", 0),
            "securityScore": (s.get("scores") or {}).get("securityScore", 0),
            "reliabilityScore": (s.get("scores") or {}).get("reliabilityScore", 0),
            "performanceScore": (s.get("scores") or {}).get("performanceScore", 0),
            "dependencyScore": (s.get("scores") or {}).get("dependencyScore", 0),
            "totalFindings": len(s.get("findings") or []),
        }
        for s in reversed([s for s in scans if s.get("repoId") == active_scan.get("repoId")][:12])
    ]
    recurring = sorted(recurring_map.values(), key=lambda x: x["count"], reverse=True)[:8]
    return {"activeScan": active_scan, "history": history, "recurringIssues": recurring}


# ---------------------------------------------------------------------------
# REPORT EXPORTS (PDF, HTML, CSV, JSON)
# ---------------------------------------------------------------------------
@app.get("/api/reports/{scan_id}/download")
async def download_report(
    scan_id: str,
    format: str = Query(default="json"),
    user: AuthenticatedUser = Depends(require_auth),
):
    scan = _get_merged_scan_by_id(scan_id, user.uid)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    fmt = format.lower()
    safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", str(scan.get("repoFullName", "repo")))

    if fmt == "pdf":
        pdf_bytes = generate_pdf_report_bytes(scan)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="codesentinel_{safe_name}_{scan_id}.pdf"'},
        )
    if fmt == "csv":
        csv_text = generate_csv_report(scan)
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="codesentinel_{safe_name}_{scan_id}.csv"'},
        )
    if fmt == "html":
        html_text = generate_html_report(scan)
        return HTMLResponse(
            content=html_text,
            headers={"Content-Disposition": f'attachment; filename="codesentinel_{safe_name}_{scan_id}.html"'},
        )
    json_text = generate_json_report(scan)
    return Response(
        content=json_text,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="codesentinel_{safe_name}_{scan_id}.json"'},
    )


# ---------------------------------------------------------------------------
# ZERO-PULL CI/CD TOKENS, WORKFLOWS & UPLOAD
# ---------------------------------------------------------------------------
@app.get("/api/cicd/workflow")
async def get_cicd_workflow(
    request: Request,
    repo: str = "owner/repository",
    branch: str = "main",
    _user: AuthenticatedUser = Depends(require_auth),
):
    r = repo.strip() or "owner/repository"
    b = branch.strip() or "main"
    endpoint_url = APP_URL or f"{request.url.scheme}://{request.headers.get('host', 'localhost:8000')}"
    return {
        "yaml": build_zero_pull_workflow_yaml(r, b, endpoint_url),
        "cliSnippet": build_zero_pull_cli_snippet(r, b, endpoint_url),
        "endpointUrl": endpoint_url,
    }


@app.get("/api/ingest/tokens")
async def get_tokens(user: AuthenticatedUser = Depends(require_auth)):
    return {"tokens": list_ingest_tokens(user.uid)}


@app.post("/api/ingest/tokens", status_code=201)
async def create_token(payload: CreateIngestTokenPayload, user: AuthenticatedUser = Depends(require_auth)):
    return create_ingest_token(payload.label or "CI/CD Zero-Pull Token", user.uid, payload.repoScope)


@app.delete("/api/ingest/tokens/{token_id}")
async def delete_token(token_id: str, user: AuthenticatedUser = Depends(require_auth)):
    if not revoke_ingest_token(token_id, user.uid):
        raise HTTPException(status_code=404, detail="Ingest token not found.")
    return {"revoked": True}


@app.post("/api/ingest/upload", status_code=201)
async def upload_zero_pull_report(
    repoFullName: str = Form(default="demo-org/zero-pull-payments-api"),
    branch: str = Form(default="main"),
    commitSha: str = Form(default=""),
    useSampleSarif: str = Form(default="false"),
    report: Optional[UploadFile] = File(default=None),
    user: AuthenticatedUser = Depends(require_auth),
):
    try:
        rname = repoFullName.strip() or "demo-org/zero-pull-payments-api"
        br = branch.strip() or "main"
        sha = commitSha.strip()
        if useSampleSarif.lower() == "true":
            sample = create_sample_zero_pull_sarif(rname)
            result = ingest_zero_pull_results(
                {
                    "repoFullName": rname,
                    "branch": br,
                    "commitSha": sha or "9e4c1ab2f801",
                    "filesScanned": 42,
                    "languages": ["Python", "TypeScript"],
                    "sarif": sample,
                },
                "sample-ci-push",
                user.uid,
            )
            return {
                "ingested": True,
                "scan": result["scan"],
                "repository": result["repository"],
                "scanners": result["scanners"],
            }

        if report is None:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "Upload a .sarif or .json scan results file (from Semgrep, Bandit, Gitleaks, Trivy, CodeQL, or OSV-Scanner)."
                },
            )

        raw_bytes = await report.read(MAX_UPLOAD_BYTES + 1)
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            return JSONResponse(status_code=400, content={"error": "Report file exceeds 15 MB limit."})

        parsed = json.loads(raw_bytes.decode("utf-8"))
        is_raw_sarif = isinstance(parsed, dict) and isinstance(parsed.get("runs"), list)
        payload: Dict[str, Any] = (
            {"repoFullName": rname, "branch": br, "commitSha": sha, "sarif": parsed}
            if is_raw_sarif
            else {
                "repoFullName": parsed.get("repoFullName") or rname,
                "branch": parsed.get("branch") or br,
                "commitSha": parsed.get("commitSha") or sha,
                "filesScanned": parsed.get("filesScanned"),
                "sarif": parsed.get("sarif"),
                "sarifReports": parsed.get("sarifReports"),
                "findings": parsed.get("findings"),
            }
        )
        result = ingest_zero_pull_results(payload, f"upload:{report.filename or 'report.sarif'}", user.uid)
        return {
            "ingested": True,
            "scan": result["scan"],
            "repository": result["repository"],
            "scanners": result["scanners"],
        }
    except Exception as exc:
        return JSONResponse(status_code=400, content={"error": str(exc) or "Invalid SARIF or JSON report file."})


# ---------------------------------------------------------------------------
# GEMINI AI ENDPOINTS
# ---------------------------------------------------------------------------
@app.post("/api/ai/quick-triage")
async def ai_quick_triage(payload: QuickTriagePayload, _user: AuthenticatedUser = Depends(require_auth)):
    if not payload.title.strip():
        return JSONResponse(status_code=400, content={"error": "Finding title is required."})
    try:
        return await quick_triage_with_flash_lite(
            title=payload.title,
            severity=payload.severity or "Medium",
            file_path=payload.filePath or "unknown",
            code_snippet=payload.codeSnippet or payload.description or payload.title,
            question=payload.question,
        )
    except Exception as exc:
        status, msg = format_gemini_error(exc)
        return JSONResponse(status_code=status, content={"error": msg})


@app.post("/api/ai/chat")
async def ai_chat(payload: ChatPayload, user: AuthenticatedUser = Depends(require_auth)):
    if not payload.message.strip():
        return JSONResponse(status_code=400, content={"error": "Message is required."})
    try:
        active_scan = _get_merged_scan_by_id(payload.scanId, user.uid) if payload.scanId else (
            _get_merged_scans(user.uid)[0] if _get_merged_scans(user.uid) else None
        )
        summary = ""
        if active_scan:
            top_list = "\n".join(
                f"- [{f.get('severity')}] {f.get('title')} ({f.get('filePath')}:{f.get('startLine')}, {f.get('category')}, status={f.get('status')}, id={f.get('vulnerabilityId')})"
                for f in (active_scan.get("findings") or [])[:12]
            )
            sc = active_scan.get("scores") or {}
            summary = (
                f"Repo: {active_scan.get('repoFullName')} (branch: {active_scan.get('branch')}, commit: {str(active_scan.get('commitSha', ''))[:8]})\n"
                f"Scores: Overall {sc.get('overallScore', 0)}/100, Security {sc.get('securityScore', 0)}, "
                f"Reliability {sc.get('reliabilityScore', 0)}, Performance {sc.get('performanceScore', 0)}, Dependency {sc.get('dependencyScore', 0)}\n"
                f"Top Findings:\n{top_list}"
            )
        return await run_security_chat(
            model=payload.model or "gemini-4-hydrogen",
            history=payload.history or [],
            message=payload.message.strip(),
            scan_context_summary=summary,
        )
    except Exception as exc:
        status, msg = format_gemini_error(exc)
        return JSONResponse(status_code=status, content={"error": msg})


@app.get("/api/ai/documents")
async def list_documents(user: AuthenticatedUser = Depends(require_auth)):
    return {"documents": get_audit_documents(user.uid)}


@app.delete("/api/ai/documents/{doc_id}")
async def remove_document(doc_id: str, user: AuthenticatedUser = Depends(require_auth)):
    if not delete_audit_document(doc_id, user.uid):
        raise HTTPException(status_code=404, detail="Document not found.")
    return {"deleted": True}


@app.post("/api/ai/analyze-document")
async def analyze_document_endpoint(
    file: UploadFile = File(...),
    question: Optional[str] = Form(default=None),
    user: AuthenticatedUser = Depends(require_auth),
):
    mime = (file.content_type or "").lower()
    if mime not in SUPPORTED_DOC_MIMES:
        return JSONResponse(
            status_code=400,
            content={"error": f"Unsupported file type ({mime}). Supported formats: PDF, DOCX, XLSX, PPTX, TXT, MD."},
        )
    try:
        raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            return JSONResponse(status_code=400, content={"error": "Uploaded document exceeds 15 MB limit."})
        result = await analyze_uploaded_document(
            file_name=file.filename or "document",
            mime_type=mime,
            raw_bytes=raw_bytes,
            size_bytes=len(raw_bytes),
            question=question,
        )
        save_audit_document(result["audit"], user.uid)
        add_audit_log("document.analyzed", file.filename or "document", user.uid)
        return result
    except Exception as exc:
        status, msg = format_gemini_error(exc)
        return JSONResponse(status_code=status, content={"error": msg})


@app.post("/api/ai/semantic-search")
async def semantic_search(payload: SemanticSearchPayload, user: AuthenticatedUser = Depends(require_auth)):
    if not payload.query.strip():
        return JSONResponse(status_code=400, content={"error": "Search query is required."})
    try:
        scans = _get_merged_scans(user.uid)
        active_scan = _get_merged_scan_by_id(payload.scanId, user.uid) if payload.scanId else (scans[0] if scans else None)
        candidates: List[Dict[str, Any]] = []

        if active_scan:
            for f in (active_scan.get("findings") or [])[:28]:
                candidates.append(
                    {
                        "id": f["id"],
                        "type": "finding",
                        "title": f["title"],
                        "subtitle": f"{f.get('category')} · {f.get('filePath')}:{f.get('startLine')} · {f.get('scannerName')}",
                        "snippet": f.get("description", ""),
                        "textToEmbed": f"{f.get('title')}\n{f.get('category')}\n{f.get('description')}\n{f.get('potentialImpact')}\n{f.get('recommendedSolution')}\n{f.get('filePath')}",
                        "severity": f.get("severity"),
                        "filePath": f.get("filePath"),
                    }
                )
        for doc in get_audit_documents(user.uid)[:5]:
            candidates.append(
                {
                    "id": doc["id"],
                    "type": "document",
                    "title": doc["fileName"],
                    "subtitle": f"Audited Document · {doc.get('riskCount', 0)} high/critical risks",
                    "snippet": str(doc.get("summary", ""))[:240],
                    "textToEmbed": f"{doc['fileName']}\n{doc.get('summary', '')}\n" + "\n".join(doc.get("extractedControls") or []),
                }
            )
        if not candidates:
            return {
                "matches": [],
                "note": "Run a repository scan or upload a document first to index items for semantic search.",
            }
        matches = await semantic_search_with_embeddings(payload.query.strip(), candidates)
        return {"matches": matches, "indexedCount": len(candidates)}
    except Exception as exc:
        status, msg = format_gemini_error(exc)
        return JSONResponse(status_code=status, content={"error": msg})


@app.post("/api/ai/research")
async def ai_research(payload: ResearchPayload, user: AuthenticatedUser = Depends(require_auth)):
    if not payload.topic.strip():
        return JSONResponse(status_code=400, content={"error": "Research topic is required."})
    try:
        result = await run_free_web_grounded_research(payload.topic.strip())
        add_audit_log("research.executed", payload.topic.strip()[:80], user.uid)
        return result
    except Exception as exc:
        status, msg = format_gemini_error(exc)
        return JSONResponse(status_code=status, content={"error": msg})


@app.get("/api/audit-logs")
async def audit_logs(user: AuthenticatedUser = Depends(require_auth)):
    return {"logs": get_audit_logs(user.uid)}


# ---------------------------------------------------------------------------
# Serve built React frontend (production) if dist/ exists
# ---------------------------------------------------------------------------
if DIST_DIR.exists():
    assets_dir = DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        candidate = (DIST_DIR / full_path).resolve()
        if candidate.is_file() and str(candidate).startswith(str(DIST_DIR.resolve())):
            return FileResponse(str(candidate))
        index_file = DIST_DIR / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
        raise HTTPException(status_code=404, detail="Frontend build not found.")
