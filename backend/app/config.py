from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

# Resolve repo root (parent of backend/)
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent

load_dotenv(PROJECT_ROOT / ".env")

PORT = int(os.getenv("PORT", "8000"))
APP_URL = os.getenv("APP_URL", "").rstrip("/")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
DATA_DIR = PROJECT_ROOT / "data"
STORE_PATH = DATA_DIR / "codesentinel-store.json"
DIST_DIR = PROJECT_ROOT / "dist"
FIREBASE_CONFIG_PATH = PROJECT_ROOT / "firebase-applet-config.json"


def read_firebase_project_id() -> str:
    env_pid = os.getenv("FIREBASE_PROJECT_ID", "").strip()
    if env_pid:
        return env_pid
    if FIREBASE_CONFIG_PATH.exists():
        data = json.loads(FIREBASE_CONFIG_PATH.read_text(encoding="utf-8"))
        pid = str(data.get("projectId") or "").strip()
        if pid:
            return pid
    return ""


def get_encryption_key() -> bytes:
    env_key = os.getenv("TOKEN_ENCRYPTION_KEY", "").strip()
    if len(env_key) == 64:
        try:
            return bytes.fromhex(env_key)
        except ValueError:
            pass
    return secrets.token_bytes(32)


def get_session_secret() -> bytes:
    env_secret = os.getenv("SESSION_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    return secrets.token_bytes(32)


TOKEN_ENCRYPTION_KEY = get_encryption_key()
SESSION_SECRET = get_session_secret()
FIREBASE_PROJECT_ID = read_firebase_project_id()
