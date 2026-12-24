from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Dict, Optional

from fastapi import Depends, HTTPException, Request

from .config import FIREBASE_PROJECT_ID, SESSION_SECRET
from .store import find_local_user_by_uid

SESSION_PREFIX = "cs_sess_"
SESSION_TTL_SECONDS = 12 * 60 * 60

_revoked_jtis: Dict[str, float] = {}

_firebase_auth_mod = None


def _get_firebase_auth():
    global _firebase_auth_mod
    if _firebase_auth_mod is not None:
        return _firebase_auth_mod
    try:
        import firebase_admin
        from firebase_admin import auth as fb_auth

        if not firebase_admin._apps:
            options = {"projectId": FIREBASE_PROJECT_ID} if FIREBASE_PROJECT_ID else None
            firebase_admin.initialize_app(options=options)
        _firebase_auth_mod = fb_auth
        return _firebase_auth_mod
    except Exception:
        return None


@dataclass
class AuthenticatedUser:
    uid: str
    email: str
    name: str
    emailVerified: bool
    provider: str
    picture: Optional[str] = None
    username: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        data: Dict[str, object] = {
            "uid": self.uid,
            "email": self.email,
            "name": self.name,
            "emailVerified": self.emailVerified,
            "provider": self.provider,
        }
        if self.picture:
            data["picture"] = self.picture
        if self.username:
            data["username"] = self.username
        return data


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _sign_payload(payload_b64: str) -> str:
    digest = hmac.new(SESSION_SECRET, payload_b64.encode("utf-8"), hashlib.sha256).digest()
    return _b64url_encode(digest)


def _prune_revoked() -> None:
    now = time.time()
    expired = [jti for jti, exp in _revoked_jtis.items() if exp <= now]
    for jti in expired:
        _revoked_jtis.pop(jti, None)


def create_session_token(uid: str, username: str, name: str) -> str:
    now = time.time()
    payload = {
        "uid": uid,
        "username": username,
        "name": name,
        "jti": secrets.token_hex(12),
        "iat": int(now * 1000),
        "exp": int((now + SESSION_TTL_SECONDS) * 1000),
    }
    payload_b64 = _b64url_encode(json.dumps(payload).encode("utf-8"))
    sig = _sign_payload(payload_b64)
    return f"{SESSION_PREFIX}{payload_b64}.{sig}"


def verify_session_token(raw_token: str) -> Optional[AuthenticatedUser]:
    if not raw_token.startswith(SESSION_PREFIX):
        return None
    body = raw_token[len(SESSION_PREFIX):]
    if "." not in body:
        return None
    payload_b64, provided_sig = body.split(".", 1)
    if not payload_b64 or not provided_sig:
        return None

    expected_sig = _sign_payload(payload_b64)
    if not hmac.compare_digest(provided_sig.encode("utf-8"), expected_sig.encode("utf-8")):
        return None

    try:
        parsed = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        uid = parsed.get("uid")
        jti = parsed.get("jti")
        exp = parsed.get("exp")
        if not uid or not jti or not isinstance(exp, (int, float)):
            return None
        if time.time() * 1000 > exp:
            return None
        if jti in _revoked_jtis:
            return None

        record = find_local_user_by_uid(uid)
        if not record:
            return None

        return AuthenticatedUser(
            uid=record["uid"],
            email="",
            name=record["displayName"],
            emailVerified=True,
            provider="local",
            username=record["username"],
        )
    except Exception:
        return None


def revoke_session_token(raw_token: str) -> None:
    if not raw_token.startswith(SESSION_PREFIX):
        return
    body = raw_token[len(SESSION_PREFIX):]
    if "." not in body:
        return
    payload_b64, _ = body.split(".", 1)
    try:
        parsed = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        jti = parsed.get("jti")
        exp = parsed.get("exp")
        if jti and isinstance(exp, (int, float)):
            _revoked_jtis[jti] = exp / 1000.0
            _prune_revoked()
    except Exception:
        pass


def _map_firebase_provider(sign_in_provider: Optional[str]) -> str:
    if sign_in_provider == "microsoft.com":
        return "microsoft"
    if sign_in_provider == "apple.com":
        return "apple"
    return "google"


async def require_auth(request: Request) -> AuthenticatedUser:
    auth_header = request.headers.get("authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required. Please sign in.")

    token = auth_header[7:].strip()
    if not token or token.startswith("cs_push_"):
        raise HTTPException(status_code=401, detail="Valid sign-in token required.")

    if token.startswith(SESSION_PREFIX):
        local_user = verify_session_token(token)
        if not local_user:
            raise HTTPException(
                status_code=401,
                detail="Your session has expired or was signed out. Please sign in again.",
            )
        request.state.session_token = token
        return local_user

    fb_auth = _get_firebase_auth()
    if fb_auth is None:
        raise HTTPException(
            status_code=401,
            detail="Firebase Admin SDK is not available. Please sign in with a local account or install firebase-admin.",
        )

    try:
        decoded = fb_auth.verify_id_token(token)
        firebase_meta = decoded.get("firebase") or {}
        provider = _map_firebase_provider(firebase_meta.get("sign_in_provider"))
        email = decoded.get("email") or ""
        raw_name = decoded.get("name")
        name = (raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None) or (
            email.split("@")[0] if email else "User"
        )
        return AuthenticatedUser(
            uid=decoded["uid"],
            email=email,
            name=name,
            picture=decoded.get("picture") if isinstance(decoded.get("picture"), str) else None,
            emailVerified=bool(decoded.get("email_verified")),
            provider=provider,
        )
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Your SSO session has expired or is invalid. Please sign in again.",
        )
