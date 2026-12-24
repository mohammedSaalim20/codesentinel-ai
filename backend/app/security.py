from __future__ import annotations

import hashlib
import os
import re
import secrets
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, Request

from .config import TOKEN_ENCRYPTION_KEY


# ---------------------------------------------------------------------------
# In-memory AES-256-GCM token vault (never written to disk)
# ---------------------------------------------------------------------------
@dataclass
class _EncryptedTokenRecord:
    nonce: bytes
    ciphertext: bytes
    created_at: float


_token_vault: Dict[str, _EncryptedTokenRecord] = {}
_TOKEN_TTL_SECONDS = 6 * 60 * 60  # 6 hours
_aesgcm = AESGCM(TOKEN_ENCRYPTION_KEY)


def store_encrypted_token(plaintext_token: str) -> str:
    clean = plaintext_token.strip()
    nonce = os.urandom(12)
    ciphertext = _aesgcm.encrypt(nonce, clean.encode("utf-8"), None)
    token_ref = f"tok_{secrets.token_hex(12)}"
    _token_vault[token_ref] = _EncryptedTokenRecord(
        nonce=nonce,
        ciphertext=ciphertext,
        created_at=time.time(),
    )
    return token_ref


def retrieve_decrypted_token(token_ref: Optional[str]) -> Optional[str]:
    if not token_ref:
        return None
    record = _token_vault.get(token_ref)
    if not record:
        return None
    if time.time() - record.created_at > _TOKEN_TTL_SECONDS:
        _token_vault.pop(token_ref, None)
        return None
    plaintext = _aesgcm.decrypt(record.nonce, record.ciphertext, None)
    return plaintext.decode("utf-8")


def delete_encrypted_token(token_ref: Optional[str]) -> None:
    if token_ref:
        _token_vault.pop(token_ref, None)


# ---------------------------------------------------------------------------
# URL & Path validation
# ---------------------------------------------------------------------------
_BLOCKED_HOST_PATTERNS = [
    re.compile(r"^localhost$", re.IGNORECASE),
    re.compile(r"^127\."),
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^169\.254\."),
    re.compile(r"^0\.0\.0\.0$"),
    re.compile(r"^::1$"),
    re.compile(r"\.local$", re.IGNORECASE),
    re.compile(r"\.internal$", re.IGNORECASE),
]

_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,100}$")
_SHORTHAND_REPO_RE = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$")


@dataclass
class ParsedGithubRepo:
    owner: str
    repo: str
    normalized_url: str


def parse_and_validate_github_url(raw_url: str) -> ParsedGithubRepo:
    if not isinstance(raw_url, str) or not raw_url.strip() or len(raw_url) > 400:
        raise ValueError("Invalid repository URL.")

    candidate = raw_url.strip()
    if _SHORTHAND_REPO_RE.match(candidate):
        candidate = f"https://github.com/{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme != "https":
        raise ValueError("Only HTTPS repository URLs are permitted.")

    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Malformed repository URL. Expected https://github.com/owner/repo")

    if any(p.match(host) for p in _BLOCKED_HOST_PATTERNS):
        raise ValueError("Blocked host: internal or private network addresses are prohibited.")

    if host not in ("github.com", "www.github.com"):
        raise ValueError("Currently only github.com URLs (or the built-in benchmark fixture) are supported.")

    path = re.sub(r"\.git$", "", parsed.path, flags=re.IGNORECASE)
    segments = [s for s in path.split("/") if s]
    if len(segments) < 2:
        raise ValueError("Repository URL must specify both owner and repository name.")

    owner, repo = segments[0], segments[1]
    if not _SAFE_NAME_RE.match(owner) or not _SAFE_NAME_RE.match(repo):
        raise ValueError("Repository owner or name contains unsupported characters.")

    return ParsedGithubRepo(
        owner=owner,
        repo=repo,
        normalized_url=f"https://github.com/{owner}/{repo}",
    )


def validate_safe_file_path(file_path: str) -> bool:
    if not file_path or len(file_path) > 400:
        return False
    if "\x00" in file_path or file_path.startswith("/") or file_path.startswith("\\"):
        return False
    parts = re.split(r"[\\/]", file_path)
    return all(p != ".." for p in parts)


# ---------------------------------------------------------------------------
# Secret redaction & prompt-injection fencing
# ---------------------------------------------------------------------------
_RE_AWS = re.compile(r"(AKIA[0-9A-Z]{4})[0-9A-Z]{12}")
_RE_GH = re.compile(r"(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9]{20,}")
_RE_STRIPE = re.compile(r"(sk_(?:live|test)_[A-Za-z0-9]{4})[A-Za-z0-9]{16,}")
_RE_GOOGLE = re.compile(r"(AIza[0-9A-Za-z\-_]{4})[0-9A-Za-z\-_]{25,}")
_RE_SLACK = re.compile(r"(xox[baprs]-[0-9A-Za-z]{4})[0-9A-Za-z-]{12,}")
_RE_ASSIGN = re.compile(
    r"((?:password|passwd|secret|api_key|apikey|token)\s*[:=]\s*['\"])([^'\"]{6,})(['\"])",
    re.IGNORECASE,
)


def _mask_assign(match: re.Match[str]) -> str:
    prefix, val, quote = match.group(1), match.group(2), match.group(3)
    visible = val[:3]
    stars = "*" * min(12, max(4, len(val) - 3))
    return f"{prefix}{visible}{stars}{quote}"


def redact_secrets_in_text(text: str) -> str:
    out = _RE_AWS.sub(r"\1************", text)
    out = _RE_GH.sub(r"\1****************", out)
    out = _RE_STRIPE.sub(r"\1****************", out)
    out = _RE_GOOGLE.sub(r"\1********************", out)
    out = _RE_SLACK.sub(r"\1************", out)
    out = _RE_ASSIGN.sub(_mask_assign, out)
    return out


def fence_untrusted_code(file_path: str, code: str) -> str:
    safe_path = re.sub(r"[^\w./\-@]", "_", file_path)
    redacted = redact_secrets_in_text(code[:8000])
    return f'<UNTRUSTED_REPOSITORY_FILE path="{safe_path}">\n{redacted}\n</UNTRUSTED_REPOSITORY_FILE>'


def create_fingerprint(parts: List[str]) -> str:
    return hashlib.sha256("::".join(parts).encode("utf-8")).hexdigest()[:24]


# ---------------------------------------------------------------------------
# Lightweight in-memory sliding-window rate limiter
# ---------------------------------------------------------------------------
_rate_buckets: Dict[str, Tuple[int, float]] = {}


def check_rate_limit(request: Request, max_requests: int = 180, window_seconds: float = 60.0) -> None:
    client_host = request.client.host if request.client else "unknown"
    bucket_key = f"{client_host}:{max_requests}:{window_seconds}"
    now = time.time()
    count, reset_at = _rate_buckets.get(bucket_key, (0, 0.0))
    if now > reset_at:
        _rate_buckets[bucket_key] = (1, now + window_seconds)
        return
    if count >= max_requests:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please wait briefly before retrying.",
        )
    _rate_buckets[bucket_key] = (count + 1, reset_at)
