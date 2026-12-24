from __future__ import annotations

import re
from typing import Any, Dict, List

from ..security import create_fingerprint, redact_secrets_in_text

_ASYNC_RE = re.compile(r"\basync\s+(?:def|function)\b|async\s*\(")
_LOOP_RE = re.compile(r"^(?:for|while)\b")
_N_PLUS_1_RE = re.compile(
    r"(?:cursor\.execute\s*\(|await\s+\w+\.(?:findMany|findOne|findUnique|query|execute)\s*\()",
    re.IGNORECASE,
)
_BLOCKING_RE = re.compile(r"(?:time\.sleep\s*\(|fs\.readFileSync\s*\(|fs\.writeFileSync\s*\(|execSync\s*\()")
_SELECT_STAR_RE = re.compile(r"SELECT\s+\*\s+FROM\b", re.IGNORECASE)


def _snippet_at(lines: List[str], idx: int, radius: int = 2):
    start = max(0, idx - radius)
    end = min(len(lines) - 1, idx + radius)
    snippet = "\n".join(
        f"{k + 1} | {redact_secrets_in_text(lines[k])}" for k in range(start, end + 1)
    )
    return snippet, start + 1, end + 1


def run_performance_scanner(files: List[Dict[str, Any]], ctx: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    for file in files:
        if file.get("language") in ("Manifest", "JSON"):
            continue
        file_path = str(file.get("path", ""))
        lines = str(file.get("content", "")).splitlines()
        inside_async = False
        loop_depth = 0
        loop_start_line = -1

        for i, line in enumerate(lines):
            trimmed = line.strip()
            if _ASYNC_RE.search(line):
                inside_async = True

            if _LOOP_RE.match(trimmed):
                loop_depth += 1
                if loop_depth == 1:
                    loop_start_line = i
                if loop_depth >= 3:
                    snippet, start_line, end_line = _snippet_at(lines, i, 3)
                    fp = create_fingerprint([ctx["repoId"], "PERF-NESTED-LOOP", file_path, str(i + 1)])
                    findings.append(
                        {
                            "id": f"fnd_{fp[:14]}",
                            "fingerprint": fp,
                            "category": "Performance",
                            "title": f"Deeply Nested Loop Pattern (O(n^{loop_depth}) Static Complexity Risk)",
                            "description": f"Statically identified {loop_depth}-level nested iteration starting near line {loop_start_line + 1}. Note: static complexity risk, not runtime-measured latency.",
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
                            "scannerName": "CodeSentinel-Perf (Algorithmic Analyzer)",
                            "vulnerabilityId": "PERF-ALG-001",
                            "potentialImpact": "Cubic or higher time complexity degrades CPU responsiveness rapidly as input collections grow.",
                            "recommendedSolution": "Pre-index inner lookup collections using a Hash Set or Dict to reduce lookup complexity to O(n * m) or O(n).",
                            "suggestedCode": "tag_set = set(all_tags)\nmatched = [item['id'] for item in items if any(t in tag_set for t in item['tags'])]",
                            "referenceUrl": "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Set",
                            "priorityScore": 0,
                        }
                    )
                    loop_depth = 1
            elif trimmed == "}" and loop_depth > 0:
                loop_depth = max(0, loop_depth - 1)

            if loop_depth >= 1 and _N_PLUS_1_RE.search(line):
                snippet, start_line, end_line = _snippet_at(lines, i, 2)
                fp = create_fingerprint([ctx["repoId"], "PERF-N-PLUS-1", file_path, str(i + 1)])
                findings.append(
                    {
                        "id": f"fnd_{fp[:14]}",
                        "fingerprint": fp,
                        "category": "Performance",
                        "title": "Statically Identified N+1 Database Query Pattern Inside Loop",
                        "description": "A database query is executed iteratively inside a loop over parent records, generating N+1 round-trips.",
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
                        "scannerName": "CodeSentinel-Perf (Query Pattern Analyzer)",
                        "vulnerabilityId": "PERF-DB-N1",
                        "potentialImpact": "Multiplying database round-trips saturates connection pools and causes tail-latency spikes as result sets scale.",
                        "recommendedSolution": "Batch child records using a single SQL JOIN or WHERE parent_id IN (...) query, or ORM eager loading.",
                        "suggestedCode": "user_ids = [u.id for u in users]\norders = await db.fetch_orders_by_user_ids(user_ids)",
                        "referenceUrl": "https://docs.sqlalchemy.org/en/20/orm/queryguide/relationships.html",
                        "priorityScore": 0,
                    }
                )

            if inside_async and _BLOCKING_RE.search(line):
                snippet, start_line, end_line = _snippet_at(lines, i, 2)
                fp = create_fingerprint([ctx["repoId"], "PERF-ASYNC-BLOCK", file_path, str(i + 1)])
                findings.append(
                    {
                        "id": f"fnd_{fp[:14]}",
                        "fingerprint": fp,
                        "category": "Performance",
                        "title": "Synchronous Blocking Call Inside Async Function",
                        "description": "Blocking synchronous I/O or sleep halts the single-threaded event loop (Node.js / asyncio) for all concurrent requests.",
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
                        "scannerName": "CodeSentinel-Perf (Async Concurrency)",
                        "vulnerabilityId": "PERF-IO-001",
                        "potentialImpact": "Stalls concurrent request handling across the worker process, causing cascading timeouts under load.",
                        "recommendedSolution": "Replace with non-blocking async APIs (await asyncio.sleep / await fs.promises.readFile / streams).",
                        "suggestedCode": "await asyncio.sleep(0.05)  # Non-blocking sleep inside async handlers",
                        "referenceUrl": "https://nodejs.org/en/learn/asynchronous-work/dont-block-the-event-loop",
                        "priorityScore": 0,
                    }
                )

            if ".findAll()" in line or _SELECT_STAR_RE.search(line):
                snippet, start_line, end_line = _snippet_at(lines, i, 2)
                fp = create_fingerprint([ctx["repoId"], "PERF-UNBOUNDED-QUERY", file_path, str(i + 1)])
                findings.append(
                    {
                        "id": f"fnd_{fp[:14]}",
                        "fingerprint": fp,
                        "category": "Performance",
                        "title": "Unbounded Table Scan or SELECT * Without Projection/Pagination",
                        "description": "Query fetches all columns or all rows without explicit column projection or LIMIT/cursor pagination.",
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
                        "scannerName": "CodeSentinel-Perf (SQL & Pagination)",
                        "vulnerabilityId": "PERF-DB-002",
                        "potentialImpact": "Transfers unnecessary payload bytes over the network and risks OOM spikes on large production tables.",
                        "recommendedSolution": "Project only required columns and enforce cursor or limit/offset pagination with an upper bound.",
                        "suggestedCode": "SELECT id, email FROM users ORDER BY id LIMIT 50 OFFSET 0",
                        "referenceUrl": "https://use-the-index-luke.com/sql/partial-results/fetch-next-page",
                        "priorityScore": 0,
                    }
                )

    return findings
