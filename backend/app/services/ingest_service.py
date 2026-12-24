from __future__ import annotations

import hashlib
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from ..store import (
    add_audit_log,
    get_false_positive_fingerprints,
    get_persisted_repos,
    upsert_persisted_repo,
    upsert_persisted_scan,
    utc_now_iso,
)
from .architecture_analyzer import build_architecture_from_metadata
from .github_service import register_repo_in_session
from .scoring import calculate_deterministic_scores

MAX_FINDINGS_PER_PUSH = 500


def _sanitize_repo_full_name(raw: str) -> Tuple[str, str, str]:
    cleaned = re.sub(
        r"^https?://(www\.)?(github|gitlab|bitbucket)\.(com|org)/",
        "",
        raw.strip(),
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\.git$", "", cleaned, flags=re.IGNORECASE).strip("/")
    parts = [p for p in cleaned.split("/") if p]
    raw_owner = parts[0] if len(parts) >= 2 else "local-ci"
    raw_name = parts[1] if len(parts) >= 2 else (parts[0] if parts else "scanned-repository")
    owner = re.sub(r"[^a-zA-Z0-9_.-]", "", raw_owner)[:64] or "local-ci"
    name = re.sub(r"[^a-zA-Z0-9_.-]", "", raw_name)[:80] or "scanned-repository"
    return owner, name, f"{owner}/{name}"


def _sanitize_file_path(raw_uri: Optional[str]) -> str:
    if not raw_uri or not isinstance(raw_uri, str):
        return "unknown"
    stripped = re.sub(r"^file://", "", raw_uri, flags=re.IGNORECASE).replace("\\", "/").lstrip("/")
    safe_segs = [seg[:120] for seg in stripped.split("/") if seg and seg not in (".", "..")]
    return "/".join(safe_segs)[:260] or "unknown"


def _clamp_text(val: Any, max_len: int, fallback: str = "") -> str:
    if not isinstance(val, str):
        return fallback
    return val.strip()[:max_len] or fallback


def _map_severity(
    level: Optional[str] = None,
    security_severity: Any = None,
    explicit: Optional[str] = None,
) -> str:
    exp = (explicit or "").lower()
    if exp == "critical":
        return "Critical"
    if exp == "high":
        return "High"
    if exp in ("medium", "moderate"):
        return "Medium"
    if exp == "low":
        return "Low"
    if exp in ("informational", "info"):
        return "Informational"

    try:
        if security_severity is not None and str(security_severity).strip() != "":
            cvss = float(security_severity)
            if cvss >= 9.0:
                return "Critical"
            if cvss >= 7.0:
                return "High"
            if cvss >= 4.0:
                return "Medium"
            if cvss >= 1.0:
                return "Low"
            return "Informational"
    except (TypeError, ValueError):
        pass

    lvl = (level or "").lower()
    if lvl == "error":
        return "High"
    if lvl == "warning":
        return "Medium"
    if lvl == "note":
        return "Low"
    return "Informational"


def _map_category(
    scanner_name: str,
    rule_id: str,
    tags: List[str],
    explicit: Optional[str] = None,
) -> str:
    exp = (explicit or "").lower()
    if exp in ("secrets", "secret"):
        return "Secrets"
    if exp in ("dependency", "dependencies"):
        return "Dependency"
    if exp == "performance":
        return "Performance"
    if exp in ("code quality", "quality", "reliability"):
        return "Code Quality"
    if exp == "security":
        return "Security"

    combined = f"{scanner_name} {rule_id} {' '.join(tags)}".lower()
    if re.search(r"gitleaks|trufflehog|secret|credential|api[-_ ]?key|token|private[-_ ]?key", combined):
        return "Secrets"
    if re.search(r"osv|trivy|pip-audit|npm-audit|depend|cve-|ghsa-|sca|vuln-pkg", combined):
        return "Dependency"
    if re.search(r"perf|latency|n\+1|complexity|slow|blocking|memory-leak", combined):
        return "Performance"
    if re.search(r"eslint|pylint|ruff|quality|maintain|reliability|dead-code|unused|exception", combined):
        return "Code Quality"
    return "Security"


def _map_confidence(precision: Optional[str] = None, explicit: Optional[str] = None) -> str:
    raw = (explicit or precision or "").lower()
    if raw in ("very-high", "high"):
        return "High"
    if raw == "low":
        return "Low"
    return "Medium"


def _compute_priority(severity: str, confidence: str, category: str) -> int:
    sev_base = {"Critical": 92, "High": 76, "Medium": 54, "Low": 30, "Informational": 14}
    conf_delta = {"High": 6, "Medium": 0, "Low": -8}
    cat_delta = {"Secrets": 6, "Security": 4, "Dependency": 2, "Performance": 0, "Code Quality": -2}
    raw = sev_base.get(severity, 54) + conf_delta.get(confidence, 0) + cat_delta.get(category, 0)
    return max(5, min(100, raw))


def _infer_language(file_path: str) -> str:
    ext = file_path.rsplit(".", 1)[-1].lower() if "." in file_path else ""
    mapping = {
        "py": "Python",
        "ts": "TypeScript",
        "tsx": "TypeScript",
        "js": "JavaScript",
        "jsx": "JavaScript",
        "go": "Go",
        "rs": "Rust",
        "java": "Java",
        "rb": "Ruby",
        "php": "PHP",
        "cs": "C#",
        "cpp": "C++",
        "c": "C",
        "yml": "YAML",
        "yaml": "YAML",
        "json": "JSON",
        "tf": "Terraform",
    }
    return mapping.get(ext, "Manifest")


def _extract_from_sarif(doc: Dict[str, Any], ctx: Dict[str, str]) -> Tuple[List[Dict[str, Any]], List[str]]:
    findings: List[Dict[str, Any]] = []
    scanners: Set[str] = set()

    for run in doc.get("runs") or []:
        driver = ((run.get("tool") or {}).get("driver")) or {}
        scanner_name = _clamp_text(driver.get("name"), 60, "External CI Scanner")
        scanners.add(scanner_name)

        rule_map: Dict[str, Dict[str, Any]] = {}
        for r in driver.get("rules") or []:
            if isinstance(r, dict) and r.get("id"):
                rule_map[str(r["id"])] = r

        for res in run.get("results") or []:
            if len(findings) >= MAX_FINDINGS_PER_PUSH:
                break
            rule_id = _clamp_text(res.get("ruleId"), 100, "CI-RULE")
            rule = rule_map.get(rule_id) or {}
            rule_props = rule.get("properties") or {}
            res_props = res.get("properties") or {}
            tags = [str(t) for t in (rule_props.get("tags") or [])]

            locations = res.get("locations") or []
            phys = (locations[0].get("physicalLocation") if locations else {}) or {}
            artifact = phys.get("artifactLocation") or {}
            region = phys.get("region") or {}

            file_path = _sanitize_file_path(artifact.get("uri"))
            start_line = max(1, int(region.get("startLine") or 1))
            end_line = max(start_line, int(region.get("endLine") or start_line))

            severity = _map_severity(
                level=res.get("level") or (rule.get("defaultConfiguration") or {}).get("level"),
                security_severity=rule_props.get("security-severity"),
                explicit=res_props.get("severity"),
            )
            category = _map_category(
                scanner_name,
                rule_id,
                tags,
                explicit=res_props.get("category") or rule_props.get("category"),
            )
            confidence = _map_confidence(precision=rule_props.get("precision"))

            msg_text = str((res.get("message") or {}).get("text") or "")
            short_desc = str((rule.get("shortDescription") or {}).get("text") or "")
            full_desc = str((rule.get("fullDescription") or {}).get("text") or "")
            title = _clamp_text(
                short_desc or rule.get("name") or (msg_text.splitlines()[0] if msg_text else "") or rule_id,
                140,
                rule_id,
            )
            description = _clamp_text(
                msg_text or full_desc or short_desc,
                800,
                f"Detected by {scanner_name} ({rule_id}) inside isolated CI runner.",
            )
            recommended = _clamp_text(
                res_props.get("recommendation") or (rule.get("help") or {}).get("text"),
                600,
                f"Review {file_path} around line {start_line} and remediate {rule_id} according to {scanner_name} guidance.",
            )
            impact = _clamp_text(
                res_props.get("impact"),
                400,
                "High likelihood of exploitable security or reliability impact if deployed."
                if severity in ("Critical", "High")
                else "Potential maintainability, security posture, or runtime efficiency risk.",
            )
            tag_id = next((t for t in tags if re.match(r"^(CWE|CVE|GHSA|OWASP)", t, re.IGNORECASE)), "")
            vuln_id = _clamp_text(res_props.get("cve") or res_props.get("cwe") or tag_id or rule_id, 80, rule_id)

            fp = hashlib.sha256(
                f"{ctx['repoId']}|{scanner_name}|{rule_id}|{file_path}|{start_line}".encode("utf-8")
            ).hexdigest()[:20]

            findings.append(
                {
                    "id": f"ci_{secrets.token_hex(4)}",
                    "fingerprint": fp,
                    "category": category,
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "confidence": confidence,
                    "status": "Open",
                    "repoId": ctx["repoId"],
                    "repoFullName": ctx["repoFullName"],
                    "scanId": ctx["scanId"],
                    "branch": ctx["branch"],
                    "commitSha": ctx["commitSha"],
                    "filePath": file_path,
                    "startLine": start_line,
                    "endLine": end_line,
                    "codeSnippet": "",  # Strictly stripped under Zero-Code-Retention
                    "detectionMethod": "osv-advisory" if category == "Dependency" else "static",
                    "scannerName": f"{scanner_name} (CI Zero-Pull)",
                    "vulnerabilityId": vuln_id,
                    "potentialImpact": impact,
                    "recommendedSolution": recommended,
                    "suggestedCode": "",
                    "referenceUrl": _clamp_text(rule.get("helpUri"), 300, ""),
                    "priorityScore": _compute_priority(severity, confidence, category),
                    "createdAt": utc_now_iso(),
                }
            )

    return findings, list(scanners)


def _extract_from_custom_list(
    items: List[Dict[str, Any]],
    ctx: Dict[str, str],
) -> Tuple[List[Dict[str, Any]], List[str]]:
    findings: List[Dict[str, Any]] = []
    scanners: Set[str] = set()

    for item in items[:MAX_FINDINGS_PER_PUSH]:
        scanner_name = _clamp_text(item.get("scannerName"), 60, "CI Push Scanner")
        scanners.add(scanner_name)
        file_path = _sanitize_file_path(item.get("filePath"))
        start_line = max(1, int(item.get("startLine") or 1))
        end_line = max(start_line, int(item.get("endLine") or start_line))
        severity = _map_severity(explicit=item.get("severity"))
        vuln_id = _clamp_text(item.get("vulnerabilityId"), 80, "CI-FINDING")
        title = _clamp_text(item.get("title"), 140, "CI Finding")
        category = _map_category(scanner_name, f"{vuln_id} {title}", [], explicit=item.get("category"))
        confidence = _map_confidence(explicit=item.get("confidence"))

        fp = hashlib.sha256(
            f"{ctx['repoId']}|{scanner_name}|{vuln_id}|{file_path}|{start_line}".encode("utf-8")
        ).hexdigest()[:20]

        findings.append(
            {
                "id": f"ci_{secrets.token_hex(4)}",
                "fingerprint": fp,
                "category": category,
                "title": title,
                "description": _clamp_text(item.get("description"), 800, title),
                "severity": severity,
                "confidence": confidence,
                "status": "Open",
                "repoId": ctx["repoId"],
                "repoFullName": ctx["repoFullName"],
                "scanId": ctx["scanId"],
                "branch": ctx["branch"],
                "commitSha": ctx["commitSha"],
                "filePath": file_path,
                "startLine": start_line,
                "endLine": end_line,
                "codeSnippet": "",
                "detectionMethod": "osv-advisory" if category == "Dependency" else "static",
                "scannerName": f"{scanner_name} (CI Zero-Pull)",
                "vulnerabilityId": vuln_id,
                "potentialImpact": _clamp_text(
                    item.get("potentialImpact"),
                    400,
                    "Reported by external CI/CD static analyzer without transferring source code.",
                ),
                "recommendedSolution": _clamp_text(
                    item.get("recommendedSolution"),
                    600,
                    f"Inspect {file_path}:{start_line} in your repository and apply the recommended security fix.",
                ),
                "suggestedCode": _clamp_text(item.get("suggestedCode"), 1000, ""),
                "referenceUrl": _clamp_text(item.get("referenceUrl"), 300, ""),
                "priorityScore": _compute_priority(severity, confidence, category),
                "createdAt": utc_now_iso(),
            }
        )

    return findings, list(scanners)


def ingest_zero_pull_results(
    payload: Dict[str, Any],
    source_label: str,
    owner_uid: str,
) -> Dict[str, Any]:
    owner, name, full_name = _sanitize_repo_full_name(str(payload.get("repoFullName", "")))
    branch = _clamp_text(payload.get("branch"), 100, "main")
    commit_sha = _clamp_text(payload.get("commitSha"), 64, secrets.token_hex(6))

    existing_repo = next(
        (
            r for r in get_persisted_repos(owner_uid)
            if r.get("ownerUid") == owner_uid and str(r.get("fullName", "")).lower() == full_name.lower()
        ),
        None,
    )
    uid_tag = hashlib.sha256(owner_uid.encode("utf-8")).hexdigest()[:8]
    repo_id = (
        existing_repo["id"]
        if existing_repo
        else re.sub(r"[^a-z0-9_-]", "_", f"ci_{uid_tag}_{owner.lower()}_{name.lower()}")
    )

    scan_id = f"push_{int(time.time() * 1000):x}_{secrets.token_hex(3)}"
    ctx = {"repoId": repo_id, "repoFullName": full_name, "scanId": scan_id, "branch": branch, "commitSha": commit_sha}

    raw_findings: List[Dict[str, Any]] = []
    scanners_used: Set[str] = set()

    if isinstance(payload.get("sarif"), dict):
        out_f, out_s = _extract_from_sarif(payload["sarif"], ctx)
        raw_findings.extend(out_f)
        scanners_used.update(out_s)

    if isinstance(payload.get("sarifReports"), list):
        for report in payload["sarifReports"][:10]:
            if isinstance(report, dict):
                out_f, out_s = _extract_from_sarif(report, ctx)
                raw_findings.extend(out_f)
                scanners_used.update(out_s)

    if isinstance(payload.get("findings"), list):
        out_f, out_s = _extract_from_custom_list(payload["findings"], ctx)
        raw_findings.extend(out_f)
        scanners_used.update(out_s)

    suppressed = set(get_false_positive_fingerprints(repo_id, owner_uid))
    deduped: Dict[str, Dict[str, Any]] = {}
    for f in raw_findings:
        fp = f["fingerprint"]
        if fp not in deduped:
            f["codeSnippet"] = ""
            if fp in suppressed:
                f["status"] = "False Positive"
            f["ownerUid"] = owner_uid
            deduped[fp] = f

    findings = sorted(deduped.values(), key=lambda x: x["priorityScore"], reverse=True)
    scores = calculate_deterministic_scores(findings)

    metric_map: Dict[str, Dict[str, Any]] = {}
    detected_langs: Set[str] = set(payload.get("languages") or []) if isinstance(payload.get("languages"), list) else set()
    for f in findings:
        fp = f["filePath"]
        lang = _infer_language(fp)
        if lang != "Manifest":
            detected_langs.add(lang)
        m = metric_map.setdefault(
            fp,
            {
                "filePath": fp,
                "language": lang,
                "linesOfCode": 0,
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
        else:
            m["qualityIssues"] += 1
        m["totalIssues"] = m["securityIssues"] + m["qualityIssues"] + m["performanceIssues"]

    file_metrics = sorted(metric_map.values(), key=lambda x: x["totalIssues"], reverse=True)
    now = utc_now_iso()
    repo = {
        "id": repo_id,
        "name": name,
        "owner": owner,
        "fullName": full_name,
        "url": _clamp_text(payload.get("repoUrl"), 300, (existing_repo or {}).get("url") or f"https://github.com/{full_name}"),
        "provider": (existing_repo or {}).get("provider") or "github",
        "defaultBranch": (existing_repo or {}).get("defaultBranch") or branch,
        "selectedBranch": branch,
        "latestCommitSha": commit_sha,
        "fileCount": int(payload.get("filesScanned") or 0) or max((existing_repo or {}).get("fileCount") or 0, len(file_metrics)),
        "sizeKb": (existing_repo or {}).get("sizeKb") or 0,
        "languages": list(detected_langs)[:10],
        "isPrivate": (existing_repo or {}).get("isPrivate", True),
        "lastUpdated": now,
        "ownerUid": owner_uid,
    }

    register_repo_in_session(repo)
    upsert_persisted_repo(repo, owner_uid)

    deps = payload.get("dependencies") if isinstance(payload.get("dependencies"), list) else []
    scanner_list = sorted(scanners_used)
    arch = payload.get("architecture")
    if not (isinstance(arch, dict) and isinstance(arch.get("files"), list)):
        arch = build_architecture_from_metadata(file_metrics, findings, deps)

    scan = {
        "id": scan_id,
        "repoId": repo["id"],
        "repoFullName": repo["fullName"],
        "branch": branch,
        "commitSha": commit_sha,
        "scanMode": "ci-push",
        "aiEnabled": False,
        "status": "completed",
        "progress": 100,
        "currentStage": "Zero-Pull CI/CD Results Ingested",
        "stages": [
            {
                "stageNumber": 1,
                "name": "Zero-Pull CI/CD Authentication & Validation",
                "status": "completed",
                "detail": f"Verified {source_label} push for {full_name}@{branch} (zero source code received)",
                "durationMs": 4,
            },
            {
                "stageNumber": 2,
                "name": "SARIF / Results Normalization & Snippet Stripping",
                "status": "completed",
                "detail": f"Normalized {len(findings)} findings from {', '.join(scanner_list) or 'CI Scanner'} (all code snippets stripped)",
                "durationMs": 8,
            },
            {
                "stageNumber": 3,
                "name": "Deterministic Health Scoring & Persistence",
                "status": "completed",
                "detail": f"Overall Health Score {scores['overallScore']}/100 saved with metadata only",
                "durationMs": 3,
            },
        ],
        "startedAt": now,
        "completedAt": now,
        "durationMs": 15,
        "filesScanned": repo["fileCount"],
        "scores": scores,
        "findings": findings,
        "dependencies": deps[:200],
        "fileMetrics": file_metrics,
        "architecture": arch,
        "ownerUid": owner_uid,
    }

    upsert_persisted_scan(scan, owner_uid)
    add_audit_log(
        "cicd.zero_pull_ingested",
        f"{full_name}@{branch} ({len(findings)} findings, score={scores['overallScore']}, source={source_label})",
        owner_uid,
    )
    return {"scan": scan, "repository": repo, "scanners": scanner_list}


def build_zero_pull_workflow_yaml(repo_full_name: str, branch: str, endpoint_url: str) -> str:
    b = branch or "main"
    return f"""name: CodeSentinel AI — Zero-Pull Security Gate

# Runs Semgrep, Gitleaks & OSV-Scanner inside GitHub's isolated runner.
# NEVER gives CodeSentinel AI access to your repository or source code —
# only stripped SARIF finding metadata is pushed over HTTPS.

on:
  push:
    branches: [{b}]
  pull_request:
    branches: [{b}]

jobs:
  zero-pull-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code inside ephemeral GitHub runner
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run Semgrep (SAST -> SARIF, no code snippets)
        run: |
          pip install --quiet semgrep
          semgrep scan --config auto --sarif --output semgrep.sarif || true

      - name: Run Gitleaks (Secrets -> SARIF)
        uses: gitleaks/gitleaks-action@v2
        continue-on-error: true
        env:
          GITHUB_TOKEN: ${{{{ secrets.GITHUB_TOKEN }}}}
          GITLEAKS_REPORT_FORMAT: sarif
          GITLEAKS_REPORT_PATH: gitleaks.sarif

      - name: Run OSV-Scanner (Dependencies -> SARIF)
        run: |
          curl -fsSL https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_amd64 -o /tmp/osv-scanner
          chmod +x /tmp/osv-scanner
          /tmp/osv-scanner scan --recursive --format sarif . > osv.sarif || true

      - name: Strip all source snippets locally & push results-only payload
        env:
          CODESENTINEL_URL: ${{{{ secrets.CODESENTINEL_URL }}}}
          CODESENTINEL_INGEST_TOKEN: ${{{{ secrets.CODESENTINEL_INGEST_TOKEN }}}}
        run: |
          jq -n \\
            --arg repo "${{{{ github.repository }}}}" \\
            --arg branch "${{{{ github.head_ref || github.ref_name }}}}" \\
            --arg sha "${{{{ github.sha }}}}" \\
            --argjson files "$(git ls-files | wc -l)" \\
            --slurpfile s1 <(jq 'del(.. | .snippet?)' semgrep.sarif 2>/dev/null || echo '{{"runs":[]}}') \\
            --slurpfile s2 <(jq 'del(.. | .snippet?)' gitleaks.sarif 2>/dev/null || echo '{{"runs":[]}}') \\
            --slurpfile s3 <(jq 'del(.. | .snippet?)' osv.sarif 2>/dev/null || echo '{{"runs":[]}}') \\
            '{{
              repoFullName: $repo,
              branch: $branch,
              commitSha: $sha,
              filesScanned: $files,
              sarifReports: [$s1[0], $s2[0], $s3[0]]
            }}' > codesentinel-payload.json

          curl -fsSL -X POST "${{CODESENTINEL_URL:-{endpoint_url}}}/api/ingest/results" \\
            -H "Authorization: Bearer $CODESENTINEL_INGEST_TOKEN" \\
            -H "Content-Type: application/json" \\
            --data-binary @codesentinel-payload.json
"""


def build_zero_pull_cli_snippet(repo_full_name: str, branch: str, endpoint_url: str) -> str:
    return f"""# 1. Run any SARIF-compatible scanner locally (your code never leaves your machine)
semgrep scan --config auto --sarif --output report.sarif

# 2. Strip any code snippets locally and push ONLY metadata/findings to CodeSentinel AI
jq 'del(.. | .snippet?)' report.sarif > stripped.sarif
curl -fsSL -X POST "{endpoint_url}/api/ingest/results" \\
  -H "Authorization: Bearer <YOUR_CS_PUSH_TOKEN>" \\
  -H "Content-Type: application/json" \\
  -H "X-Repo-Name: {repo_full_name}" \\
  -H "X-Repo-Branch: {branch}" \\
  -H "X-Commit-Sha: $(git rev-parse HEAD)" \\
  --data-binary @stripped.sarif"""


def create_sample_zero_pull_sarif(repo_full_name: str) -> Dict[str, Any]:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "version": "1.95.0",
                        "rules": [
                            {
                                "id": "python.sqlalchemy.security.audit.formatted-sql-query",
                                "name": "SQL Injection via String Formatting",
                                "shortDescription": {"text": "Parameterized query bypassed in SQL execution"},
                                "help": {
                                    "text": 'Use SQLAlchemy bound parameters (text("SELECT ... WHERE id = :id")) instead of string interpolation.'
                                },
                                "helpUri": "https://cwe.mitre.org/data/definitions/89.html",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"security-severity": "9.4", "precision": "high", "tags": ["CWE-89", "security", "OWASP-A03"]},
                            },
                            {
                                "id": "javascript.express.security.audit.cors-wildcard-credentials",
                                "name": "Permissive CORS with Credentials",
                                "shortDescription": {"text": "Wildcard CORS origin combined with credentials enabled"},
                                "help": {"text": "Replace wildcard origin with an explicit allowlist of trusted origins."},
                                "helpUri": "https://cwe.mitre.org/data/definitions/942.html",
                                "defaultConfiguration": {"level": "warning"},
                                "properties": {"security-severity": "7.4", "precision": "high", "tags": ["CWE-942", "security"]},
                            },
                            {
                                "id": "python.lang.performance.n-plus-one-db-loop",
                                "name": "N+1 Database Query Inside Loop",
                                "shortDescription": {"text": "Repeated database query executed inside request loop"},
                                "help": {"text": "Use eager loading (joinedload / selectinload) or batch IN-clause queries outside the loop."},
                                "helpUri": "https://docs.sqlalchemy.org/en/20/orm/queryguide/relationships.html",
                                "defaultConfiguration": {"level": "warning"},
                                "properties": {"security-severity": "5.2", "precision": "medium", "tags": ["performance", "latency"]},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.sqlalchemy.security.audit.formatted-sql-query",
                        "level": "error",
                        "message": {"text": f"Unsanitized user input flows into raw SQL execution in {repo_full_name}."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "services/orders/repository.py"}, "region": {"startLine": 84, "endLine": 89}}}],
                    },
                    {
                        "ruleId": "javascript.express.security.audit.cors-wildcard-credentials",
                        "level": "warning",
                        "message": {"text": "API gateway configures Access-Control-Allow-Origin dynamically without allowlist validation."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "gateway/middleware/cors.ts"}, "region": {"startLine": 19, "endLine": 27}}}],
                    },
                    {
                        "ruleId": "python.lang.performance.n-plus-one-db-loop",
                        "level": "warning",
                        "message": {"text": "Order items are queried per order inside a list comprehension, causing O(N) round-trips."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "services/orders/checkout.py"}, "region": {"startLine": 142, "endLine": 156}}}],
                    },
                ],
            },
            {
                "tool": {
                    "driver": {
                        "name": "Gitleaks",
                        "version": "8.21.2",
                        "rules": [
                            {
                                "id": "aws-access-token",
                                "name": "Hardcoded AWS Access Key Pattern",
                                "shortDescription": {"text": "Potential cloud access key detected in deployment config"},
                                "help": {"text": "Revoke and rotate the credential immediately, then inject via GitHub OIDC or Secrets Manager."},
                                "helpUri": "https://cwe.mitre.org/data/definitions/798.html",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"security-severity": "9.8", "precision": "high", "tags": ["CWE-798", "secrets"]},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "aws-access-token",
                        "level": "error",
                        "message": {"text": "Gitleaks flagged an access key pattern in staging deployment manifest (value redacted on runner)."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "deploy/staging.env.example"}, "region": {"startLine": 12, "endLine": 12}}}],
                    }
                ],
            },
            {
                "tool": {
                    "driver": {
                        "name": "OSV-Scanner",
                        "version": "1.9.1",
                        "rules": [
                            {
                                "id": "CVE-2024-47874",
                                "name": "Starlette Multipart DoS Advisory",
                                "shortDescription": {"text": "Vulnerable dependency starlette<0.40.0 detected in lockfile"},
                                "help": {"text": "Upgrade starlette to >=0.40.0 and regenerate lockfile."},
                                "helpUri": "https://osv.dev/vulnerability/GHSA-f96h-pmfr-66vw",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"security-severity": "7.5", "precision": "high", "tags": ["CVE-2024-47874", "dependency", "osv"]},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "CVE-2024-47874",
                        "level": "error",
                        "message": {"text": "starlette 0.37.2 is affected by GHSA-f96h-pmfr-66vw (multipart memory exhaustion). Upgrade to 0.40.0+."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "requirements.txt"}, "region": {"startLine": 7, "endLine": 7}}}],
                    }
                ],
            },
        ],
    }
