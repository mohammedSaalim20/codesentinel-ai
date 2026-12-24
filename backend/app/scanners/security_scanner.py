from __future__ import annotations

import re
from typing import Any, Dict, List

from ..security import create_fingerprint, redact_secrets_in_text

_SECURITY_RULES: List[Dict[str, Any]] = [
    {
        "id": "CWE-89",
        "scannerName": "CodeSentinel-SAST (Bandit/Semgrep Rules)",
        "title": "Potential SQL Injection via Dynamic Query Interpolation",
        "severity": "Critical",
        "confidence": "High",
        "languages": ["Python", "TypeScript", "JavaScript", "Java", "Go", "PHP", "Ruby"],
        "pattern": re.compile(
            r"(?:execute|query|raw)\s*\(\s*(?:f[\"'`]|[\"'`][^\"'`]*?(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"'`]*?(?:\+|\$\{|\.format\s*\(|%s))",
            re.IGNORECASE,
        ),
        "description": "SQL statements appear to be constructed using string interpolation or concatenation rather than parameterized bindings.",
        "potentialImpact": "Attackers can manipulate SQL syntax to read sensitive tables, bypass authentication, modify data, or drop database objects.",
        "recommendedSolution": "Replace interpolated SQL strings with parameterized queries / prepared statements using bind placeholders.",
        "suggestedCode": 'cursor.execute("SELECT id, status FROM orders WHERE email = ? AND status = ?", (customer_email, status))',
        "referenceUrl": "https://owasp.org/www-community/attacks/SQL_Injection",
    },
    {
        "id": "CWE-89-VAR",
        "scannerName": "CodeSentinel-SAST (Bandit/Semgrep Rules)",
        "title": "SQL Statement Built with String Formatting or Template Literal",
        "severity": "High",
        "confidence": "Medium",
        "languages": ["Python", "TypeScript", "JavaScript", "Java", "Go"],
        "pattern": re.compile(
            r"\b(?:query|sql)\s*=\s*(?:f[\"'`]|`[^`]*\$\{)[^;\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b",
            re.IGNORECASE,
        ),
        "description": "A SQL query variable is assembled via string formatting with dynamic variables.",
        "potentialImpact": "If any interpolated value originates from user input, an attacker can execute arbitrary SQL commands.",
        "recommendedSolution": "Pass user values as separate parameter arrays or use an ORM query builder with strict parameter binding.",
        "suggestedCode": 'const query = "SELECT id, email, status FROM orders WHERE email = $1 AND status = $2";\nconst rows = await db.query(query, [customerEmail, status]);',
        "referenceUrl": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    },
    {
        "id": "CWE-78",
        "scannerName": "CodeSentinel-SAST (Bandit B602/B605)",
        "title": "OS Command Injection Risk via Shell Execution",
        "severity": "Critical",
        "confidence": "High",
        "languages": ["Python", "TypeScript", "JavaScript", "Ruby", "PHP", "Go"],
        "pattern": re.compile(
            r"(?:os\.system\s*\(|subprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True|child_process\.exec\s*\(|\bexec\s*\(\s*['\"`][^'\"`]*['\"`]\s*\+)"
        ),
        "description": "Code invokes an operating system shell with dynamically constructed arguments or shell=True.",
        "potentialImpact": "Arbitrary shell metacharacters in input can lead to full Remote Code Execution (RCE) on the host server.",
        "recommendedSolution": "Use execFile / spawn / subprocess.run with an argument array and shell=False, and validate inputs against a strict allowlist.",
        "suggestedCode": 'subprocess.run(["gzip", "-c", safe_resolved_path], shell=False, check=True)',
        "referenceUrl": "https://owasp.org/www-community/attacks/Command_Injection",
    },
    {
        "id": "CWE-95",
        "scannerName": "CodeSentinel-SAST (Semgrep Eval)",
        "title": "Dynamic Code Execution via eval() or Function Constructor",
        "severity": "Critical",
        "confidence": "High",
        "languages": ["Python", "TypeScript", "JavaScript", "PHP", "Ruby"],
        "pattern": re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\(|(?<!re\.)\bexec\s*\(\s*[a-zA-Z_])"),
        "description": "Dynamic code evaluation executes strings as executable program logic at runtime.",
        "potentialImpact": "Untrusted input reaching eval/exec grants attackers immediate arbitrary code execution in the application process.",
        "recommendedSolution": "Remove eval/Function and replace with a safe parser (JSON.parse, ast.literal_eval, or declarative rule map).",
        "suggestedCode": "import ast\nresult = ast.literal_eval(rule_expr)  # Or evaluate against explicit operator allowlist",
        "referenceUrl": "https://cwe.mitre.org/data/definitions/95.html",
    },
    {
        "id": "CWE-502",
        "scannerName": "CodeSentinel-SAST (Bandit B301/B506)",
        "title": "Insecure Deserialization (pickle / unsafe yaml.load)",
        "severity": "Critical",
        "confidence": "High",
        "languages": ["Python"],
        "pattern": re.compile(r"(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader))"),
        "description": "Deserializing untrusted bytes with pickle or yaml.load without SafeLoader allows arbitrary object instantiation.",
        "potentialImpact": "Crafted payloads can trigger arbitrary Python function execution during deserialization (Remote Code Execution).",
        "recommendedSolution": "Use JSON for untrusted payloads and yaml.safe_load() for YAML documents.",
        "suggestedCode": "data = yaml.safe_load(policy_yaml)  # Use json.loads() instead of pickle.loads()",
        "referenceUrl": "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data",
    },
    {
        "id": "CWE-79",
        "scannerName": "CodeSentinel-SAST (Semgrep XSS)",
        "title": "Cross-Site Scripting (XSS) via Unsanitized HTML Injection",
        "severity": "High",
        "confidence": "High",
        "languages": ["TypeScript", "JavaScript"],
        "pattern": re.compile(r"(?:dangerouslySetInnerHTML\s*=|\.innerHTML\s*=|document\.write\s*\()"),
        "description": "Raw HTML is injected directly into the DOM without guaranteed sanitization.",
        "potentialImpact": "Attackers can execute arbitrary JavaScript in victim browsers, hijacking sessions, tokens, or performing unauthorized actions.",
        "recommendedSolution": "Render untrusted strings as plain React text nodes or sanitize HTML with DOMPurify before rendering.",
        "suggestedCode": "<div>{htmlBio}</div> // Or sanitize explicitly with DOMPurify.sanitize(htmlBio)",
        "referenceUrl": "https://owasp.org/www-community/attacks/xss/",
    },
    {
        "id": "CWE-22",
        "scannerName": "CodeSentinel-SAST (Path Confinement)",
        "title": "Potential Path Traversal via Unnormalized File Access",
        "severity": "High",
        "confidence": "Medium",
        "languages": ["Python", "TypeScript", "JavaScript", "Go", "Java"],
        "pattern": re.compile(
            r"(?:open\s*\(\s*[\"'`][^\"'`]+[\"'`]\s*\+|fs\.(?:readFile|readFileSync|createReadStream)\s*\(\s*[\"'`][^\"'`]+[\"'`]\s*\+)"
        ),
        "description": "A file path is built by concatenating a base directory with a dynamic variable without canonical containment checks.",
        "potentialImpact": "Using ../ sequences, an attacker may read sensitive host files such as /etc/passwd, .env files, or private keys.",
        "recommendedSolution": "Normalize with Path.resolve() / path.resolve and verify the resolved path starts with the canonical base directory separator.",
        "suggestedCode": 'const baseDir = path.resolve("./uploads");\nconst resolved = path.resolve(baseDir, path.basename(fileName));\nif (!resolved.startsWith(baseDir + path.sep)) throw new Error("Invalid path");',
        "referenceUrl": "https://owasp.org/www-community/attacks/Path_Traversal",
    },
    {
        "id": "CWE-918",
        "scannerName": "CodeSentinel-SAST (SSRF Detector)",
        "title": "Potential Server-Side Request Forgery (SSRF)",
        "severity": "High",
        "confidence": "Medium",
        "languages": ["Python", "TypeScript", "JavaScript", "Go"],
        "pattern": re.compile(
            r"(?:requests\.(?:get|post|put)\s*\(\s*[a-zA-Z_]\w*url\w*|fetch\s*\(\s*(?:req\.(?:query|body|params)|[a-zA-Z_]\w*url\w*))",
            re.IGNORECASE,
        ),
        "description": "Outbound HTTP request target appears to be driven directly by a variable URL without visible host allowlisting.",
        "potentialImpact": "Attackers can coerce the server into probing internal services or cloud metadata endpoints (e.g., 169.254.169.254).",
        "recommendedSolution": "Parse the URL, require https:, allowlist trusted domains, and block loopback/RFC1918/link-local IP ranges.",
        "suggestedCode": 'validateAllowedHttpsHost(webhook_url, ["hooks.trusted-domain.com"])\nresp = requests.get(webhook_url, timeout=5, allow_redirects=False)',
        "referenceUrl": "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
    },
    {
        "id": "CWE-327",
        "scannerName": "CodeSentinel-SAST (Bandit B303/Crypto)",
        "title": "Insecure Cryptographic Hash or Non-Cryptographic PRNG",
        "severity": "High",
        "confidence": "High",
        "languages": ["Python", "TypeScript", "JavaScript", "Java", "Go"],
        "pattern": re.compile(
            r"(?:hashlib\.(?:md5|sha1)\s*\(|crypto\.createHash\s*\(\s*['\"](?:md5|sha1)['\"]\)|Math\.random\s*\(\s*\).*(?:token|secret|key|id|session))",
            re.IGNORECASE,
        ),
        "description": "Weak hash algorithms (MD5/SHA1) or predictable Math.random() are used in a security-sensitive context.",
        "potentialImpact": "Passwords or session tokens can be cracked or predicted rapidly by offline or brute-force attackers.",
        "recommendedSolution": "Use Argon2id/scrypt/bcrypt for passwords and secrets.token_urlsafe / crypto.randomBytes for security tokens.",
        "suggestedCode": "import secrets, hashlib\nsalt = secrets.token_bytes(16)\ndigest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)",
        "referenceUrl": "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
    },
    {
        "id": "CWE-942",
        "scannerName": "CodeSentinel-SAST (CORS Guard)",
        "title": "Permissive Wildcard CORS Configuration",
        "severity": "High",
        "confidence": "High",
        "languages": ["Python", "TypeScript", "JavaScript", "Go", "Java"],
        "pattern": re.compile(
            r"(?:Access-Control-Allow-Origin['\",\s:]+['\"]\*['\"]|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])"
        ),
        "description": "CORS allows requests from any origin (*), which is dangerous especially when combined with credentials or authenticated endpoints.",
        "potentialImpact": "Malicious third-party websites can issue cross-origin API calls and potentially exfiltrate sensitive responses.",
        "recommendedSolution": "Configure an explicit list of trusted origins from environment configuration and avoid wildcard origins with credentials.",
        "suggestedCode": 'allow_origins=[os.environ["APP_URL"]]',
        "referenceUrl": "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny",
    },
    {
        "id": "CWE-209",
        "scannerName": "CodeSentinel-SAST (Info Exposure)",
        "title": "Sensitive Stack Trace or Debug Mode Exposure",
        "severity": "Medium",
        "confidence": "Medium",
        "languages": ["Python", "TypeScript", "JavaScript", "Dockerfile", "YAML"],
        "pattern": re.compile(r"(?:res\.(?:send|json)\s*\(\s*err\.stack|ENV\s+DEBUG\s*=\s*true|debug\s*=\s*True)"),
        "description": "Internal stack traces or production debug mode expose architecture details, file paths, and library versions.",
        "potentialImpact": "Assists attackers in fingerprinting dependencies, discovering internal paths, and crafting targeted exploits.",
        "recommendedSolution": "Log full error details server-side and return generic sanitized error messages to clients; disable DEBUG in containers.",
        "suggestedCode": 'logger.error("Internal request error", extra={"request_id": req_id})\nreturn JSONResponse({"error": "Internal server error"}, status_code=500)',
        "referenceUrl": "https://cwe.mitre.org/data/definitions/209.html",
    },
]


def _extract_snippet(lines: List[str], line_idx: int, radius: int = 2):
    start = max(0, line_idx - radius)
    end = min(len(lines) - 1, line_idx + radius)
    snippet = "\n".join(
        f"{k + 1} | {redact_secrets_in_text(lines[k])}" for k in range(start, end + 1)
    )
    return snippet, start + 1, end + 1


def run_security_scanner(files: List[Dict[str, Any]], ctx: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for file in files:
        if file.get("language") in ("Manifest", "JSON"):
            continue
        lines = str(file.get("content", "")).splitlines()
        file_path = str(file.get("path", ""))
        language = str(file.get("language", ""))

        for i, line in enumerate(lines):
            trimmed = line.strip()
            if not trimmed or trimmed.startswith("//") or trimmed.startswith("#") or trimmed.startswith("*"):
                continue

            for rule in _SECURITY_RULES:
                langs = rule["languages"]
                if langs and language not in langs:
                    continue
                if rule["pattern"].search(line):
                    snippet, start_line, end_line = _extract_snippet(lines, i)
                    fp = create_fingerprint([ctx["repoId"], rule["id"], file_path, str(i + 1)])
                    findings.append(
                        {
                            "id": f"fnd_{fp[:14]}",
                            "fingerprint": fp,
                            "category": "Security",
                            "title": rule["title"],
                            "description": rule["description"],
                            "severity": rule["severity"],
                            "confidence": rule["confidence"],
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
                            "scannerName": rule["scannerName"],
                            "vulnerabilityId": rule["id"],
                            "potentialImpact": rule["potentialImpact"],
                            "recommendedSolution": rule["recommendedSolution"],
                            "suggestedCode": rule["suggestedCode"],
                            "referenceUrl": rule["referenceUrl"],
                            "priorityScore": 0,
                        }
                    )
    return findings
