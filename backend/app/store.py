from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .config import DATA_DIR, STORE_PATH
from .services.scoring import calculate_deterministic_scores

BENCHMARK_FIXTURE_ID = "fixture_vulnerable_shop"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def get_benchmark_fixture_repo() -> Dict[str, Any]:
    return {
        "id": BENCHMARK_FIXTURE_ID,
        "name": "vulnerable-commerce-api",
        "owner": "codesentinel-fixtures",
        "fullName": "codesentinel-fixtures/vulnerable-commerce-api",
        "url": "https://github.com/codesentinel-fixtures/vulnerable-commerce-api",
        "provider": "fixture",
        "defaultBranch": "main",
        "selectedBranch": "main",
        "latestCommitSha": "f4a9c2e81b7d304829c1a5f6b90311d8a7c0e214",
        "fileCount": 9,
        "sizeKb": 48,
        "languages": ["Python", "TypeScript", "SQL", "Dockerfile"],
        "isPrivate": False,
        "lastUpdated": utc_now_iso(),
    }


def _empty_store() -> Dict[str, Any]:
    return {
        "repositories": [],
        "scans": [],
        "auditDocs": [],
        "falsePositives": [],
        "auditLogs": [],
        "ingestTokens": [],
        "localUsers": [],
    }


def _load_store() -> Dict[str, Any]:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if STORE_PATH.exists():
            raw = json.loads(STORE_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                repos = [
                    r for r in (raw.get("repositories") or [])
                    if isinstance(r, dict) and r.get("id") != BENCHMARK_FIXTURE_ID
                ]
                raw_scans = raw.get("scans") if isinstance(raw.get("scans"), list) else []
                had_snippets = False
                clean_scans = []
                for scan in raw_scans:
                    if not isinstance(scan, dict):
                        continue
                    findings = scan.get("findings") if isinstance(scan.get("findings"), list) else []
                    new_findings = []
                    for f in findings:
                        if isinstance(f, dict):
                            if f.get("codeSnippet"):
                                had_snippets = True
                            new_f = dict(f)
                            new_f["codeSnippet"] = ""
                            new_findings.append(new_f)
                    new_scan = dict(scan)
                    new_scan["findings"] = new_findings
                    clean_scans.append(new_scan)

                loaded = {
                    "repositories": repos,
                    "scans": clean_scans,
                    "auditDocs": raw.get("auditDocs") if isinstance(raw.get("auditDocs"), list) else [],
                    "falsePositives": raw.get("falsePositives") if isinstance(raw.get("falsePositives"), list) else [],
                    "auditLogs": raw.get("auditLogs") if isinstance(raw.get("auditLogs"), list) else [],
                    "ingestTokens": raw.get("ingestTokens") if isinstance(raw.get("ingestTokens"), list) else [],
                    "localUsers": raw.get("localUsers") if isinstance(raw.get("localUsers"), list) else [],
                }
                if had_snippets:
                    _write_store(loaded)
                return loaded
    except Exception:
        pass
    return _empty_store()


def _write_store(data: Dict[str, Any]) -> None:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        # Zero-code-retention: strip tokenRef and codeSnippet before persisting
        sanitized = {
            "repositories": [
                {k: v for k, v in r.items() if k != "tokenRef"}
                for r in data.get("repositories", [])
                if r.get("id") != BENCHMARK_FIXTURE_ID
            ],
            "scans": [
                {
                    **s,
                    "findings": [{**f, "codeSnippet": ""} for f in s.get("findings", [])],
                }
                for s in data.get("scans", [])[:200]
            ],
            "auditDocs": data.get("auditDocs", [])[:150],
            "falsePositives": data.get("falsePositives", []),
            "auditLogs": data.get("auditLogs", [])[:500],
            "ingestTokens": data.get("ingestTokens", [])[:200],
            "localUsers": data.get("localUsers", [])[:500],
        }
        tmp_path = STORE_PATH.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")
        os.replace(tmp_path, STORE_PATH)
    except Exception:
        pass


_state: Dict[str, Any] = _load_store()


def _persist() -> None:
    _write_store(_state)


def add_audit_log(action: str, target: str, owner_uid: str) -> None:
    _state["auditLogs"].insert(
        0,
        {
            "id": f"log_{int(time.time() * 1000):x}_{secrets.token_hex(2)}",
            "action": action,
            "target": target,
            "timestamp": utc_now_iso(),
            "ownerUid": owner_uid,
        },
    )
    _state["auditLogs"] = _state["auditLogs"][:500]
    _persist()


def get_all_session_hydration_repos() -> List[Dict[str, Any]]:
    return list(_state["repositories"])


def get_persisted_repos(owner_uid: str) -> List[Dict[str, Any]]:
    user_repos = [r for r in _state["repositories"] if r.get("ownerUid") == owner_uid]
    return [get_benchmark_fixture_repo(), *user_repos]


def get_persisted_repo_by_id(repo_id: str, owner_uid: str) -> Optional[Dict[str, Any]]:
    if repo_id == BENCHMARK_FIXTURE_ID:
        return get_benchmark_fixture_repo()
    for r in _state["repositories"]:
        if r.get("id") == repo_id and r.get("ownerUid") == owner_uid:
            return r
    return None


def upsert_persisted_repo(repo: Dict[str, Any], owner_uid: str) -> None:
    if repo.get("id") == BENCHMARK_FIXTURE_ID:
        return
    scoped = {**repo, "ownerUid": owner_uid}
    for idx, existing in enumerate(_state["repositories"]):
        if existing.get("id") == scoped.get("id"):
            if existing.get("ownerUid") != owner_uid:
                raise PermissionError("Forbidden: repository belongs to a different account.")
            _state["repositories"][idx] = scoped
            _persist()
            return
    _state["repositories"].insert(0, scoped)
    _persist()


def delete_persisted_repo(repo_id: str, owner_uid: str) -> bool:
    if repo_id == BENCHMARK_FIXTURE_ID:
        return False
    before = len(_state["repositories"])
    _state["repositories"] = [
        r for r in _state["repositories"]
        if not (r.get("id") == repo_id and r.get("ownerUid") == owner_uid)
    ]
    if len(_state["repositories"]) == before:
        return False
    _state["scans"] = [
        s for s in _state["scans"]
        if not (s.get("repoId") == repo_id and s.get("ownerUid") == owner_uid)
    ]
    _state["falsePositives"] = [
        fp for fp in _state["falsePositives"]
        if not (fp.get("repoId") == repo_id and fp.get("ownerUid") == owner_uid)
    ]
    _persist()
    return True


def get_persisted_scans(owner_uid: str) -> List[Dict[str, Any]]:
    return [s for s in _state["scans"] if s.get("ownerUid") == owner_uid]


def get_persisted_scan_by_id(scan_id: str, owner_uid: str) -> Optional[Dict[str, Any]]:
    for s in _state["scans"]:
        if s.get("id") == scan_id and s.get("ownerUid") == owner_uid:
            return s
    return None


def upsert_persisted_scan(scan: Dict[str, Any], owner_uid: str) -> None:
    scoped = copy.deepcopy(scan)
    scoped["ownerUid"] = owner_uid
    for idx, existing in enumerate(_state["scans"]):
        if existing.get("id") == scoped.get("id"):
            if existing.get("ownerUid") != owner_uid:
                raise PermissionError("Forbidden: scan record belongs to a different account.")
            _state["scans"][idx] = scoped
            _persist()
            return
    _state["scans"].insert(0, scoped)
    _persist()


def get_all_persisted_findings(owner_uid: str) -> List[Dict[str, Any]]:
    seen: Dict[str, Dict[str, Any]] = {}
    for scan in _state["scans"]:
        if scan.get("ownerUid") != owner_uid:
            continue
        for f in scan.get("findings", []):
            key = f"{scan.get('id')}:{f.get('id')}"
            if key not in seen:
                seen[key] = f
    return list(seen.values())


def update_persisted_finding_status(
    finding_id: str,
    status: str,
    owner_uid: str,
    reason: Optional[str] = None,
) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    for scan in _state["scans"]:
        if scan.get("ownerUid") != owner_uid:
            continue
        findings = scan.get("findings", [])
        for idx, f in enumerate(findings):
            if f.get("id") == finding_id:
                updated = {**f, "status": status, "ownerUid": owner_uid}
                findings[idx] = updated
                scan["scores"] = calculate_deterministic_scores(findings)

                fp_val = updated.get("fingerprint")
                repo_id = updated.get("repoId")
                if status == "False Positive":
                    exists = any(
                        fp.get("ownerUid") == owner_uid
                        and fp.get("repoId") == repo_id
                        and fp.get("fingerprint") == fp_val
                        for fp in _state["falsePositives"]
                    )
                    if not exists:
                        _state["falsePositives"].insert(
                            0,
                            {
                                "id": f"fp_{int(time.time() * 1000):x}_{secrets.token_hex(2)}",
                                "repoId": repo_id,
                                "fingerprint": fp_val,
                                "reason": (reason or "").strip() or "Marked as False Positive during triage",
                                "createdAt": utc_now_iso(),
                                "ownerUid": owner_uid,
                            },
                        )
                else:
                    _state["falsePositives"] = [
                        fp for fp in _state["falsePositives"]
                        if not (
                            fp.get("ownerUid") == owner_uid
                            and fp.get("repoId") == repo_id
                            and fp.get("fingerprint") == fp_val
                        )
                    ]

                _persist()
                add_audit_log("finding.status_updated", f"{updated.get('id')} -> {status}", owner_uid)
                return updated, scan
    return None


def get_false_positive_fingerprints(repo_id: str, owner_uid: str) -> List[str]:
    return [
        str(fp.get("fingerprint"))
        for fp in _state["falsePositives"]
        if fp.get("ownerUid") == owner_uid and fp.get("repoId") == repo_id
    ]


def get_false_positives(owner_uid: str) -> List[Dict[str, Any]]:
    return [fp for fp in _state["falsePositives"] if fp.get("ownerUid") == owner_uid]


def get_audit_documents(owner_uid: str) -> List[Dict[str, Any]]:
    return [d for d in _state["auditDocs"] if d.get("ownerUid") == owner_uid]


def save_audit_document(doc: Dict[str, Any], owner_uid: str) -> None:
    _state["auditDocs"].insert(0, {**doc, "ownerUid": owner_uid})
    _state["auditDocs"] = _state["auditDocs"][:150]
    _persist()


def delete_audit_document(doc_id: str, owner_uid: str) -> bool:
    before = len(_state["auditDocs"])
    _state["auditDocs"] = [
        d for d in _state["auditDocs"]
        if not (d.get("id") == doc_id and d.get("ownerUid") == owner_uid)
    ]
    if len(_state["auditDocs"]) < before:
        _persist()
        return True
    return False


def get_audit_logs(owner_uid: str) -> List[Dict[str, Any]]:
    return [l for l in _state["auditLogs"] if l.get("ownerUid") == owner_uid]


# ---------------------------------------------------------------------------
# Ingest tokens (SHA-256 hashed with constant-time verification)
# ---------------------------------------------------------------------------
def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def list_ingest_tokens(owner_uid: str) -> List[Dict[str, Any]]:
    return [
        {k: v for k, v in t.items() if k != "tokenHash"}
        for t in _state["ingestTokens"]
        if t.get("ownerUid") == owner_uid
    ]


def create_ingest_token(
    label: str,
    owner_uid: str,
    repo_scope: Optional[str] = None,
) -> Dict[str, Any]:
    raw_secret = f"cs_push_{secrets.token_hex(24)}"
    meta = {
        "id": f"tok_{int(time.time() * 1000):x}_{secrets.token_hex(3)}",
        "label": (label or "").strip()[:80] or "CI/CD Runner Token",
        "prefix": f"{raw_secret[:14]}...",
        "repoScope": (repo_scope or "").strip()[:120] or "*",
        "createdAt": utc_now_iso(),
        "ownerUid": owner_uid,
    }
    _state["ingestTokens"].insert(
        0,
        {
            **meta,
            "tokenHash": _hash_token(raw_secret),
        },
    )
    _state["ingestTokens"] = _state["ingestTokens"][:200]
    _persist()
    add_audit_log("ingest_token.created", f"{meta['label']} (scope={meta['repoScope']})", owner_uid)
    return {"token": raw_secret, "meta": meta}


def revoke_ingest_token(token_id: str, owner_uid: str) -> bool:
    before = len(_state["ingestTokens"])
    _state["ingestTokens"] = [
        t for t in _state["ingestTokens"]
        if not (t.get("id") == token_id and t.get("ownerUid") == owner_uid)
    ]
    if len(_state["ingestTokens"]) < before:
        _persist()
        add_audit_log("ingest_token.revoked", token_id, owner_uid)
        return True
    return False


def verify_ingest_token(raw_token: str, repo_full_name: Optional[str] = None) -> Optional[Dict[str, Any]]:
    if not raw_token or not raw_token.startswith("cs_push_"):
        return None
    candidate_bytes = bytes.fromhex(_hash_token(raw_token))
    for stored in _state["ingestTokens"]:
        owner_uid = stored.get("ownerUid")
        stored_hash = stored.get("tokenHash", "")
        if not owner_uid or not stored_hash:
            continue
        try:
            stored_bytes = bytes.fromhex(stored_hash)
        except ValueError:
            continue
        if len(stored_bytes) == len(candidate_bytes) and hmac.compare_digest(stored_bytes, candidate_bytes):
            scope = stored.get("repoScope") or "*"
            if (
                scope != "*"
                and repo_full_name
                and scope.lower() != repo_full_name.strip().lower()
            ):
                return None
            stored["lastUsedAt"] = utc_now_iso()
            _persist()
            meta = {k: v for k, v in stored.items() if k != "tokenHash"}
            return meta
    return None


# ---------------------------------------------------------------------------
# Local accounts (username + scrypt salted password hash, compatible with Node's crypto.scryptSync)
# ---------------------------------------------------------------------------
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")


def _scrypt_hex(password: str, salt: str) -> str:
    # Matches Node.js crypto.scryptSync defaults: N=16384, r=8, p=1, dklen=64
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=64,
    )
    return derived.hex()


def _hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    return f"{salt}:{_scrypt_hex(password, salt)}"


def verify_password_hash(password: str, stored_hash: str) -> bool:
    parts = stored_hash.split(":")
    if len(parts) != 2:
        return False
    salt, key_hex = parts
    if not salt or not key_hex:
        return False
    try:
        derived_bytes = bytes.fromhex(_scrypt_hex(password, salt))
        key_bytes = bytes.fromhex(key_hex)
    except ValueError:
        return False
    if len(derived_bytes) != len(key_bytes):
        return False
    return hmac.compare_digest(derived_bytes, key_bytes)


def find_local_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    lower = username.strip().lower()
    for u in _state["localUsers"]:
        if u.get("usernameLower") == lower:
            return u
    return None


def find_local_user_by_uid(uid: str) -> Optional[Dict[str, Any]]:
    for u in _state["localUsers"]:
        if u.get("uid") == uid:
            return u
    return None


def create_local_user(username: str, password: str, display_name: Optional[str] = None) -> Dict[str, Any]:
    clean_user = username.strip()
    if not _USERNAME_RE.match(clean_user):
        raise ValueError(
            "Username must be 3–32 characters using only letters, numbers, dots, underscores, or hyphens."
        )
    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        raise ValueError("Password must be between 8 and 128 characters.")
    lower = clean_user.lower()
    if any(u.get("usernameLower") == lower for u in _state["localUsers"]):
        raise ValueError("That username is already taken. Please choose another username.")

    record = {
        "uid": f"local_{secrets.token_hex(12)}",
        "username": clean_user,
        "usernameLower": lower,
        "displayName": ((display_name or "").strip() or clean_user)[:80],
        "passwordHash": _hash_password(password),
        "createdAt": utc_now_iso(),
    }
    _state["localUsers"].append(record)
    _persist()
    add_audit_log("auth.local_registered", clean_user, record["uid"])
    return record


def verify_local_user_credentials(username: str, password: str) -> Optional[Dict[str, Any]]:
    if not isinstance(username, str) or not isinstance(password, str):
        return None
    user = find_local_user_by_username(username)
    if not user:
        _scrypt_hex(password, "codesentinel_dummy_salt_0000")
        return None
    if not verify_password_hash(password, user.get("passwordHash", "")):
        return None
    return user
