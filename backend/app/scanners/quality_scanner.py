from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from ..security import create_fingerprint, redact_secrets_in_text

_CC_RE = re.compile(r"\b(if|elif|else if|for|while|case|catch|except|&&|\|\||\?)\b")
_BARE_EXCEPT_RE = re.compile(r"^\s*except\s*:")
_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]*\)\s*\{\s*\}")
_SENSITIVE_LOG_RE = re.compile(
    r"(?:console\.log|logger\.(?:info|debug|warn|error)|print)\s*\([^)]*(?:password|passwd|secret|token|api_?key)",
    re.IGNORECASE,
)
_RESOURCE_LEAK_RE = re.compile(r"(?:sqlite3\.connect\s*\(|(?<!with\s)open\s*\([^)]+\)\.read\s*\()")


def _compute_cyclomatic_complexity(content: str) -> int:
    return 1 + len(_CC_RE.findall(content))


def _snippet_at(lines: List[str], idx: int):
    start = max(0, idx - 2)
    end = min(len(lines) - 1, idx + 2)
    snippet = "\n".join(
        f"{k + 1} | {redact_secrets_in_text(lines[k])}" for k in range(start, end + 1)
    )
    return snippet, start + 1, end + 1


def run_quality_scanner(
    files: List[Dict[str, Any]],
    ctx: Dict[str, str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    metrics: List[Dict[str, Any]] = []
    block_hashes: Dict[str, Tuple[str, int]] = {}

    for file in files:
        file_path = str(file.get("path", ""))
        language = str(file.get("language", ""))
        content = str(file.get("content", ""))
        lines = content.splitlines()
        complexity = _compute_cyclomatic_complexity(content)
        file_quality_count = 0

        if language not in ("Manifest", "JSON"):
            for i, line in enumerate(lines):
                if _BARE_EXCEPT_RE.search(line) or _EMPTY_CATCH_RE.search(line):
                    snippet, start_line, end_line = _snippet_at(lines, i)
                    fp = create_fingerprint([ctx["repoId"], "QUAL-EMPTY-CATCH", file_path, str(i + 1)])
                    file_quality_count += 1
                    findings.append(
                        {
                            "id": f"fnd_{fp[:14]}",
                            "fingerprint": fp,
                            "category": "Code Quality",
                            "title": "Swallowed Exception / Bare Except Handler",
                            "description": "Broad or empty exception handler silently suppresses runtime failures without logging or structured recovery.",
                            "severity": "Medium",
                            "confidence": "High",
                            "status": "Open",
                            "repoId": ctx["repoId"],
                            "repoFullName": ctx["repoFullName"],
                            "scanId": ctx["scanId"],
                            "branch": ctx["branch"],
                            "commitSha": ctx["commitSha"],
                            "filePath": file_path,
                            "startLine": start_line,
                            "endLine": end_line,
                            "codeSnippet": snippet,
                            "detectionMethod": "static",
                            "scannerName": "CodeSentinel-Quality (Reliability Analyzer)",
                            "vulnerabilityId": "QUAL-ERR-001",
                            "potentialImpact": "Silent error suppression hides production outages, masks security anomalies, and leaves resources or state corrupted.",
                            "recommendedSolution": "Catch specific exception types, emit structured error telemetry, and return or propagate an actionable error.",
                            "suggestedCode": 'try:\n    process_order()\nexcept ValueError as err:\n    logger.error("Order processing failed: %s", err)\n    raise',
                            "referenceUrl": "https://cwe.mitre.org/data/definitions/390.html",
                            "priorityScore": 0,
                        }
                    )

                if _SENSITIVE_LOG_RE.search(line):
                    snippet, start_line, end_line = _snippet_at(lines, i)
                    fp = create_fingerprint([ctx["repoId"], "QUAL-SENSITIVE-LOG", file_path, str(i + 1)])
                    file_quality_count += 1
                    findings.append(
                        {
                            "id": f"fnd_{fp[:14]}",
                            "fingerprint": fp,
                            "category": "Code Quality",
                            "title": "Sensitive Data Written to Application Logs",
                            "description": "Log statement references password, token, or secret variables directly.",
                            "severity": "High",
                            "confidence": "High",
                            "status": "Open",
                            "repoId": ctx["repoId"],
                            "repoFullName": ctx["repoFullName"],
                            "scanId": ctx["scanId"],
                            "branch": ctx["branch"],
                            "commitSha": ctx["commitSha"],
                            "filePath": file_path,
                            "startLine": start_line,
                            "endLine": end_line,
                            "codeSnippet": snippet,
                            "detectionMethod": "static",
                            "scannerName": "CodeSentinel-Quality (Privacy & Logging)",
                            "vulnerabilityId": "CWE-532",
                            "potentialImpact": "Credentials written into stdout or centralized log aggregators can be read by unauthorized operators.",
                            "recommendedSolution": "Mask or omit secrets and PII from all log payloads; log only correlation IDs and non-sensitive event metadata.",
                            "suggestedCode": 'logger.info("Processing credential hash for user authentication", extra={"user_id": user_id})',
                            "referenceUrl": "https://cwe.mitre.org/data/definitions/532.html",
                            "priorityScore": 0,
                        }
                    )

                if _RESOURCE_LEAK_RE.search(line) and not line.strip().startswith("with "):
                    snippet, start_line, end_line = _snippet_at(lines, i)
                    fp = create_fingerprint([ctx["repoId"], "QUAL-RESOURCE-LEAK", file_path, str(i + 1)])
                    file_quality_count += 1
                    findings.append(
                        {
                            "id": f"fnd_{fp[:14]}",
                            "fingerprint": fp,
                            "category": "Code Quality",
                            "title": "Potential Resource Leak: Unmanaged File or DB Connection",
                            "description": "File descriptor or database connection is opened without a guaranteed context manager cleanup.",
                            "severity": "Medium",
                            "confidence": "Medium",
                            "status": "Open",
                            "repoId": ctx["repoId"],
                            "repoFullName": ctx["repoFullName"],
                            "scanId": ctx["scanId"],
                            "branch": ctx["branch"],
                            "commitSha": ctx["commitSha"],
                            "filePath": file_path,
                            "startLine": start_line,
                            "endLine": end_line,
                            "codeSnippet": snippet,
                            "detectionMethod": "static",
                            "scannerName": "CodeSentinel-Quality (Resource Analyzer)",
                            "vulnerabilityId": "CWE-404",
                            "potentialImpact": "Under load or exceptions, leaked sockets and file handles exhaust OS descriptors and crash the service.",
                            "recommendedSolution": "Wrap connections and file reads in a context manager (`with ... as ...:`) or `try / finally` close block.",
                            "suggestedCode": 'with sqlite3.connect("orders.db") as conn:\n    cursor = conn.cursor()\n    rows = cursor.execute(query, params).fetchall()',
                            "referenceUrl": "https://cwe.mitre.org/data/definitions/404.html",
                            "priorityScore": 0,
                        }
                    )

            if complexity >= 22:
                fp = create_fingerprint([ctx["repoId"], "QUAL-COMPLEXITY", file_path])
                file_quality_count += 1
                findings.append(
                    {
                        "id": f"fnd_{fp[:14]}",
                        "fingerprint": fp,
                        "category": "Code Quality",
                        "title": f"High File Cyclomatic Complexity ({complexity})",
                        "description": f"{file_path} has a cyclomatic complexity score of {complexity} across {len(lines)} lines, indicating dense branching.",
                        "severity": "High" if complexity >= 40 else "Low",
                        "confidence": "High",
                        "status": "Open",
                        "repoId": ctx["repoId"],
                        "repoFullName": ctx["repoFullName"],
                        "scanId": ctx["scanId"],
                        "branch": ctx["branch"],
                        "commitSha": ctx["commitSha"],
                        "filePath": file_path,
                        "startLine": 1,
                        "endLine": min(20, max(1, len(lines))),
                        "codeSnippet": "\n".join(
                            f"{idx + 1} | {redact_secrets_in_text(l)}" for idx, l in enumerate(lines[:8])
                        ),
                        "detectionMethod": "static",
                        "scannerName": "CodeSentinel-Quality (Complexity Metrics)",
                        "vulnerabilityId": "QUAL-CC-001",
                        "potentialImpact": "Highly branched modules increase regression risk, slow onboarding, and make security audits error-prone.",
                        "recommendedSolution": "Extract cohesive helper functions, replace deep conditional chains with strategy maps, and add unit tests.",
                        "suggestedCode": "# Decompose large branching handlers into smaller pure domain helpers with single responsibilities.",
                        "referenceUrl": "https://en.wikipedia.org/wiki/Cyclomatic_complexity",
                        "priorityScore": 0,
                    }
                )

            normalized = [
                l.strip()
                for l in lines
                if len(l.strip()) > 18 and not l.strip().startswith(("import ", "from "))
            ]
            for w in range(0, max(0, len(normalized) - 5), 6):
                block = "\n".join(normalized[w : w + 6])
                bh = create_fingerprint([block])
                prev = block_hashes.get(bh)
                if prev and prev[0] != file_path:
                    fp = create_fingerprint([ctx["repoId"], "QUAL-DUPLICATE", file_path, prev[0]])
                    file_quality_count += 1
                    findings.append(
                        {
                            "id": f"fnd_{fp[:14]}",
                            "fingerprint": fp,
                            "category": "Code Quality",
                            "title": "Duplicate Code Block Detected Across Modules",
                            "description": f"Substantially identical logic block appears in both {file_path} and {prev[0]}.",
                            "severity": "Low",
                            "confidence": "Medium",
                            "status": "Open",
                            "repoId": ctx["repoId"],
                            "repoFullName": ctx["repoFullName"],
                            "scanId": ctx["scanId"],
                            "branch": ctx["branch"],
                            "commitSha": ctx["commitSha"],
                            "filePath": file_path,
                            "startLine": w + 1,
                            "endLine": w + 6,
                            "codeSnippet": redact_secrets_in_text(block),
                            "detectionMethod": "static",
                            "scannerName": "CodeSentinel-Quality (Clone Detector)",
                            "vulnerabilityId": "QUAL-DUP-001",
                            "potentialImpact": "Bug fixes or security patches applied to one copy often get missed in duplicated copies.",
                            "recommendedSolution": "Extract the shared logic into a reusable utility module and import it in both locations.",
                            "suggestedCode": "# Consolidate duplicated implementation into a shared service helper.",
                            "referenceUrl": "https://refactoring.guru/smells/duplicate-code",
                            "priorityScore": 0,
                        }
                    )
                    break
                elif not prev:
                    block_hashes[bh] = (file_path, w + 1)

        metrics.append(
            {
                "filePath": file_path,
                "language": language,
                "linesOfCode": len(lines),
                "cyclomaticComplexity": complexity,
                "securityIssues": 0,
                "qualityIssues": file_quality_count,
                "performanceIssues": 0,
                "totalIssues": file_quality_count,
            }
        )

    return findings, metrics
