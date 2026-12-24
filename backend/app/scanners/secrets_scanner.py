from __future__ import annotations

import re
from typing import Any, Dict, List

from ..security import create_fingerprint, redact_secrets_in_text

_SECRET_PATTERNS: List[Dict[str, Any]] = [
    {
        "id": "SECRET-AWS-ACCESS-KEY",
        "title": "Hardcoded AWS Access Key ID Detected",
        "severity": "Critical",
        "regex": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "remediation": "Revoke the IAM key immediately, rotate credentials, and use IAM roles or environment-injected secrets.",
    },
    {
        "id": "SECRET-GITHUB-PAT",
        "title": "Hardcoded GitHub Personal Access Token",
        "severity": "Critical",
        "regex": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "remediation": "Revoke the exposed token in GitHub Settings, scrub git history, and inject via CI/runtime secrets.",
    },
    {
        "id": "SECRET-STRIPE-KEY",
        "title": "Hardcoded Stripe Secret API Key",
        "severity": "Critical",
        "regex": re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
        "remediation": "Rotate the Stripe key in the Stripe Dashboard and load it strictly from environment variables on the server.",
    },
    {
        "id": "SECRET-PRIVATE-KEY",
        "title": "Embedded PEM Private Key Material",
        "severity": "Critical",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "remediation": "Remove private keys from source control and mount certificates via a secret manager or KMS.",
    },
    {
        "id": "SECRET-DB-URI-CREDS",
        "title": "Database Connection URI with Embedded Password",
        "severity": "Critical",
        "regex": re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@]+:[^/\s@]{4,}@[^\s'\"]+",
            re.IGNORECASE,
        ),
        "remediation": "Move the connection string into server-side environment variables and rotate the database password.",
    },
    {
        "id": "SECRET-HARDCODED-SIGNING",
        "title": "Hardcoded Signing Secret, API Key, or Password Literal",
        "severity": "High",
        "regex": re.compile(
            r"\b(?:JWT_SECRET|API_SECRET|SECRET_KEY|AUTH_TOKEN|DB_PASSWORD|MASTER_KEY)\s*=\s*['\"][^'\"]{10,}['\"]",
            re.IGNORECASE,
        ),
        "remediation": "Replace literal secrets with environment variable lookups (os.environ / process.env) and rotate the exposed secret.",
    },
]


def run_secrets_scanner(files: List[Dict[str, Any]], ctx: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for file in files:
        file_path = str(file.get("path", ""))
        if file_path.endswith(".md") or file_path.endswith(".example"):
            continue
        lines = str(file.get("content", "")).splitlines()

        for i, line in enumerate(lines):
            if not line.strip():
                continue
            if "process.env" in line or "os.environ" in line or "os.getenv" in line:
                continue

            for pattern in _SECRET_PATTERNS:
                if pattern["regex"].search(line):
                    start = max(0, i - 1)
                    end = min(len(lines) - 1, i + 1)
                    snippet = "\n".join(
                        f"{k + 1} | {redact_secrets_in_text(lines[k])}" for k in range(start, end + 1)
                    )
                    fp = create_fingerprint([ctx["repoId"], pattern["id"], file_path, str(i + 1)])
                    findings.append(
                        {
                            "id": f"fnd_{fp[:14]}",
                            "fingerprint": fp,
                            "category": "Secrets",
                            "title": pattern["title"],
                            "description": f"Detected credential or secret literal in {file_path} at line {i + 1}. Raw value has been automatically redacted.",
                            "severity": pattern["severity"],
                            "confidence": "High",
                            "status": "Open",
                            "repoId": ctx["repoId"],
                            "repoFullName": ctx["repoFullName"],
                            "scanId": ctx["scanId"],
                            "branch": ctx["branch"],
                            "commitSha": ctx["commitSha"],
                            "filePath": file_path,
                            "startLine": start + 1,
                            "endLine": end + 1,
                            "codeSnippet": snippet,
                            "detectionMethod": "static",
                            "scannerName": "CodeSentinel-Secrets (Gitleaks Patterns)",
                            "vulnerabilityId": pattern["id"],
                            "potentialImpact": "Exposed credentials in source code can be harvested by anyone with repository access, enabling unauthorized cloud, payment, or database takeover.",
                            "recommendedSolution": pattern["remediation"],
                            "suggestedCode": 'secret = os.environ.get("APP_SECRET")\nif not secret:\n    raise RuntimeError("Missing required APP_SECRET environment variable")',
                            "referenceUrl": "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
                            "priorityScore": 0,
                        }
                    )
                    break
    return findings
