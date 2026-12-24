from __future__ import annotations

import asyncio
import base64
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx

from ..config import GITHUB_TOKEN
from ..security import (
    parse_and_validate_github_url,
    retrieve_decrypted_token,
    store_encrypted_token,
    validate_safe_file_path,
)
from ..store import BENCHMARK_FIXTURE_ID, get_benchmark_fixture_repo, utc_now_iso

GITHUB_API_BASE = "https://api.github.com"
MAX_FILES_TO_SCAN = 55
MAX_FILE_BYTES = 180_000

EXT_TO_LANG: Dict[str, str] = {
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".java": "Java",
    ".go": "Go",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".php": "PHP",
    ".sql": "SQL",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".xml": "XML",
    ".tf": "Terraform",
    ".sh": "Shell",
    ".env": "Env",
    "Dockerfile": "Dockerfile",
}

DEPENDENCY_FILENAMES = {
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
}

_SKIP_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff2", ".pdf", ".zip")


def detect_language(file_path: str) -> str:
    base = file_path.rsplit("/", 1)[-1]
    if base == "Dockerfile" or base.startswith("Dockerfile."):
        return "Dockerfile"
    if base in DEPENDENCY_FILENAMES:
        return "Manifest"
    if "." not in base:
        return "Text"
    ext = "." + base.rsplit(".", 1)[-1].lower()
    return EXT_TO_LANG.get(ext, "Text")


def _should_scan_file(file_path: str, size: int) -> bool:
    if not validate_safe_file_path(file_path):
        return False
    if size <= 0 or size > MAX_FILE_BYTES:
        return False
    lower = file_path.lower()
    if (
        "node_modules/" in lower
        or "/dist/" in lower
        or "/build/" in lower
        or "/vendor/" in lower
        or ".min.js" in lower
        or ".min.css" in lower
        or "package-lock.json" in lower
        or "yarn.lock" in lower
        or "pnpm-lock.yaml" in lower
        or lower.endswith(_SKIP_EXTENSIONS)
    ):
        return False
    base = file_path.rsplit("/", 1)[-1]
    if base in DEPENDENCY_FILENAMES or base == "Dockerfile":
        return True
    if "." not in base:
        return False
    ext = "." + base.rsplit(".", 1)[-1].lower()
    return ext in EXT_TO_LANG


def _build_github_headers(token_ref: Optional[str] = None) -> Dict[str, str]:
    token = retrieve_decrypted_token(token_ref) or GITHUB_TOKEN
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CodeSentinel-AI-Analyzer",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


BENCHMARK_FIXTURE_REPO = get_benchmark_fixture_repo()

BENCHMARK_FIXTURE_BRANCHES: List[Dict[str, Any]] = [
    {"name": "main", "commitSha": "f4a9c2e81b7d304829c1a5f6b90311d8a7c0e214", "isDefault": True},
    {"name": "feature/checkout-v2", "commitSha": "9c18d7a42e5b61304f8a2291c6d4e0b1f7a38902", "isDefault": False},
    {"name": "release/v1.4", "commitSha": "3b7e91f02a4c8d65e1092ab4f8c3d7e21a5064b9", "isDefault": False},
]

BENCHMARK_FIXTURE_FILES: List[Dict[str, Any]] = [
    {
        "path": "app/main.py",
        "language": "Python",
        "size": 560,
        "content": '''from fastapi import FastAPI
from app.api.orders import router as orders_router
from app.db.session import get_db_connection
from app.services.auth import load_auth_policy

app = FastAPI(title="Commerce API")
app.include_router(orders_router, prefix="/api")

def bootstrap_app():
    conn = get_db_connection()
    policy = load_auth_policy("roles: []")
    return {"db": bool(conn), "policy": policy}

@app.get("/health")
def health_check():
    return bootstrap_app()
''',
    },
    {
        "path": "app/db/session.py",
        "language": "Python",
        "size": 520,
        "content": '''import sqlite3

def get_db_connection():
    conn = sqlite3.connect("orders.db")
    return conn

def fetch_order_items(cursor, order_id: int):
    cursor.execute(f"SELECT * FROM order_items WHERE order_id = {order_id}")
    return cursor.fetchall()

def close_connection(conn):
    if conn:
        conn.close()
''',
    },
    {
        "path": "app/api/orders.py",
        "language": "Python",
        "size": 2290,
        "content": '''import os
import pickle
import sqlite3
import subprocess
import time
import requests
from fastapi import APIRouter
from app.db.session import get_db_connection, fetch_order_items, close_connection
from app.services.auth import evaluate_discount_rule, hash_password

router = APIRouter()

JWT_SECRET = "fixture-demo-signing-key-not-production"
DATABASE_URL = "postgresql://shop_admin:DemoOnlyPass_99@db.internal:5432/shop"

def enrich_order_rows(cursor, rows):
    enriched = []
    for row in rows:
        time.sleep(0.05)
        items = fetch_order_items(cursor, row[0])
        enriched.append({"order": row, "items": items})
    return enriched

@router.get("/orders/search")
async def search_orders(customer_email: str, status: str = "open"):
    conn = get_db_connection()
    cursor = conn.cursor()
    query = f"SELECT * FROM orders WHERE email = '{customer_email}' AND status = '{status}'"
    cursor.execute(query)
    rows = cursor.fetchall()
    enriched = enrich_order_rows(cursor, rows)
    close_connection(conn)
    return {"orders": enriched}

@router.post("/orders/export")
def export_report(filename: str, filter_arg: str):
    report_path = open("/var/reports/" + filename, "r").read()
    os.system(f"gzip -c /var/reports/{filename} > /tmp/{filter_arg}.gz")
    subprocess.run(f"echo Exported {filename}", shell=True)
    return {"bytes": len(report_path)}

@router.post("/orders/import-session")
def restore_cart(payload_hex: str, webhook_url: str, coupon_expr: str = "0"):
    try:
        cart = pickle.loads(bytes.fromhex(payload_hex))
        discount = evaluate_discount_rule(coupon_expr)
        sig = hash_password(payload_hex)
        resp = requests.get(webhook_url)
        return {"cart": cart, "discount": discount, "sig": sig, "status": resp.status_code}
    except:
        pass
''',
    },
    {
        "path": "app/services/auth.py",
        "language": "Python",
        "size": 1320,
        "content": '''import hashlib
import logging
import yaml

logger = logging.getLogger(__name__)

# Synthetic test fixture patterns (non-real placeholders)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
STRIPE_TEST_KEY = "sk_test_51FixtureNotARealKey0000000000000"

def normalize_secret_input(value: str) -> str:
    return value.strip()

def hash_password(password: str) -> str:
    clean = normalize_secret_input(password)
    logger.info(f"Hashing password for login attempt: {password}")
    return hashlib.md5(clean.encode()).hexdigest()

def load_auth_policy(policy_yaml: str):
    return yaml.load(policy_yaml)

def evaluate_discount_rule(rule_expr: str):
    return eval(rule_expr)
''',
    },
    {
        "path": "frontend/src/ProductPreview.tsx",
        "language": "TypeScript",
        "size": 1790,
        "content": '''import React from 'react';
import fs from 'fs';

interface ReviewProps {
  htmlBio: string;
  items: { id: string; tags: string[] }[];
  allTags: string[];
}

export function formatTagMatches(items: ReviewProps['items'], allTags: string[]) {
  const matched: string[] = [];
  for (let i = 0; i < items.length; i++) {
    for (let j = 0; j < items[i].tags.length; j++) {
      for (let k = 0; k < allTags.length; k++) {
        if (items[i].tags[j] === allTags[k]) {
          matched.push(items[i].id);
        }
      }
    }
  }
  return matched;
}

export async function loadActiveUsers() {
  const resp = await fetch('/api/users');
  return resp.json();
}

export function ProductPreview({ htmlBio, items, allTags }: ReviewProps) {
  const matched = formatTagMatches(items, allTags);
  const token = Math.random().toString(36).substring(2);
  console.log("Generated session token:", token);

  return (
    <div>
      <div dangerouslySetInnerHTML={{ __html: htmlBio }} />
      <span>{matched.length}</span>
    </div>
  );
}

export async function readCatalogSync(fileName: string) {
  await loadActiveUsers();
  const raw = fs.readFileSync("./uploads/" + fileName, "utf-8");
  return JSON.parse(raw);
}
''',
    },
    {
        "path": "server/expressApp.ts",
        "language": "TypeScript",
        "size": 1290,
        "content": '''import express from 'express';
import { exec } from 'child_process';

const app = express();

function applyCorsHeaders(res: express.Response) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

app.use((req, res, next) => {
  applyCorsHeaders(res);
  next();
});

app.get('/api/ping', (req, res) => {
  const host = String(req.query.host || '');
  exec('ping -c 1 ' + host, (err, stdout) => {
    if (err) {
      res.status(500).send(err.stack);
      return;
    }
    res.send(stdout);
  });
});

app.get('/api/users', async (req, res) => {
  try {
    const users = await db.users.findAll();
    for (const u of users) {
      u.orders = await db.orders.findMany({ where: { userId: u.id } });
    }
    res.json(users);
  } catch (e) {}
});
''',
    },
    {
        "path": "requirements.txt",
        "language": "Manifest",
        "size": 190,
        "content": '''fastapi==0.100.0
django==3.2.12
pyyaml==5.3.1
requests==2.25.0
urllib3==1.26.4
jinja2==2.11.3
pillow==9.0.0
''',
    },
    {
        "path": "package.json",
        "language": "Manifest",
        "size": 320,
        "content": '''{
  "name": "vulnerable-commerce-web",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "4.17.15",
    "express": "4.17.1",
    "axios": "0.21.1",
    "jsonwebtoken": "8.5.1",
    "minimist": "1.2.5"
  }
}
''',
    },
    {
        "path": "Dockerfile",
        "language": "Dockerfile",
        "size": 240,
        "content": '''FROM python:3.9-slim
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
ENV DEBUG=true
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
''',
    },
]

_connected_repos: Dict[str, Dict[str, Any]] = {
    BENCHMARK_FIXTURE_ID: BENCHMARK_FIXTURE_REPO,
}


def get_connected_repo_by_id(repo_id: str, owner_uid: Optional[str] = None) -> Optional[Dict[str, Any]]:
    if repo_id == BENCHMARK_FIXTURE_ID:
        return get_benchmark_fixture_repo()
    repo = _connected_repos.get(repo_id)
    if not repo:
        return None
    if owner_uid and repo.get("ownerUid") != owner_uid:
        return None
    return repo


def register_repo_in_session(repo: Dict[str, Any]) -> None:
    if repo.get("id") == BENCHMARK_FIXTURE_ID:
        return
    _connected_repos[repo["id"]] = repo


def remove_repo_from_session(repo_id: str, owner_uid: Optional[str] = None) -> bool:
    if repo_id == BENCHMARK_FIXTURE_ID:
        return False
    existing = _connected_repos.get(repo_id)
    if not existing:
        return False
    if owner_uid and existing.get("ownerUid") != owner_uid:
        return False
    _connected_repos.pop(repo_id, None)
    return True


async def connect_repository(
    url: str,
    owner_uid: str,
    access_token: Optional[str] = None,
    branch: Optional[str] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    if (
        "codesentinel-fixtures/vulnerable-commerce-api" in url
        or url.strip().lower() == "fixture"
    ):
        fixture = get_benchmark_fixture_repo()
        _connected_repos[BENCHMARK_FIXTURE_ID] = fixture
        return fixture, BENCHMARK_FIXTURE_BRANCHES

    parsed = parse_and_validate_github_url(url)
    owner, repo, normalized_url = parsed.owner, parsed.repo, parsed.normalized_url
    token_ref = store_encrypted_token(access_token) if access_token and access_token.strip() else None
    headers = _build_github_headers(token_ref)

    async with httpx.AsyncClient(timeout=20.0) as client:
        repo_resp = await client.get(f"{GITHUB_API_BASE}/repos/{owner}/{repo}", headers=headers)
        if not repo_resp.is_success:
            if repo_resp.status_code == 404:
                raise ValueError(
                    "Repository not found on GitHub. If private, provide a GitHub Personal Access Token with repo read permissions."
                )
            if repo_resp.status_code in (401, 403):
                raise ValueError(
                    f"GitHub API authorization or rate limit error ({repo_resp.status_code}). Provide a Personal Access Token for private repos or higher rate limits."
                )
            raise ValueError(f"GitHub API returned {repo_resp.status_code}: {repo_resp.text[:160]}")

        repo_data = repo_resp.json()
        branches_resp, langs_resp = await asyncio.gather(
            client.get(f"{GITHUB_API_BASE}/repos/{owner}/{repo}/branches?per_page=30", headers=headers),
            client.get(f"{GITHUB_API_BASE}/repos/{owner}/{repo}/languages", headers=headers),
        )

        branches: List[Dict[str, Any]] = []
        default_branch = repo_data.get("default_branch") or "main"
        if branches_resp.is_success:
            for b in branches_resp.json():
                branches.append(
                    {
                        "name": b["name"],
                        "commitSha": b["commit"]["sha"],
                        "isDefault": b["name"] == default_branch,
                    }
                )

        selected_branch = (
            (branch.strip() if branch else "")
            or next((b["name"] for b in branches if b["isDefault"]), "")
            or default_branch
        )

        latest_commit_sha = next((b["commitSha"] for b in branches if b["name"] == selected_branch), "")
        if not latest_commit_sha:
            ref_resp = await client.get(
                f"{GITHUB_API_BASE}/repos/{owner}/{repo}/commits/{quote(selected_branch, safe='')}",
                headers=headers,
            )
            latest_commit_sha = ref_resp.json().get("sha", "HEAD") if ref_resp.is_success else "HEAD"

        languages: List[str] = []
        if langs_resp.is_success:
            languages = list(langs_resp.json().keys())[:12]
        elif repo_data.get("language"):
            languages = [repo_data["language"]]

        file_count = 0
        try:
            tree_resp = await client.get(
                f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/trees/{quote(latest_commit_sha, safe='')}?recursive=1",
                headers=headers,
            )
            if tree_resp.is_success:
                file_count = sum(1 for item in (tree_resp.json().get("tree") or []) if item.get("type") == "blob")
        except Exception:
            file_count = 0

    uid_tag = hashlib.sha256(owner_uid.encode("utf-8")).hexdigest()[:8]
    repo_id = re.sub(r"[^a-zA-Z0-9_-]", "_", f"gh_{uid_tag}_{owner}_{repo}")[:110]
    repository = {
        "id": repo_id,
        "name": repo_data["name"],
        "owner": repo_data["owner"]["login"],
        "fullName": repo_data["full_name"],
        "url": normalized_url,
        "provider": "github",
        "defaultBranch": default_branch,
        "selectedBranch": selected_branch,
        "latestCommitSha": latest_commit_sha,
        "fileCount": file_count,
        "sizeKb": repo_data.get("size", 0),
        "languages": languages,
        "isPrivate": bool(repo_data.get("private")),
        "lastUpdated": repo_data.get("updated_at") or utc_now_iso(),
        "tokenRef": token_ref,
        "ownerUid": owner_uid,
    }
    _connected_repos[repo_id] = repository
    return repository, branches


async def list_repository_branches(repo: Dict[str, Any]) -> List[Dict[str, Any]]:
    if repo.get("provider") == "fixture":
        return BENCHMARK_FIXTURE_BRANCHES
    headers = _build_github_headers(repo.get("tokenRef"))
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{repo['owner']}/{repo['name']}/branches?per_page=40",
            headers=headers,
        )
        if not resp.is_success:
            return [
                {
                    "name": repo.get("selectedBranch") or repo.get("defaultBranch") or "main",
                    "commitSha": repo.get("latestCommitSha") or "HEAD",
                    "isDefault": True,
                }
            ]
        default_branch = repo.get("defaultBranch") or "main"
        return [
            {
                "name": b["name"],
                "commitSha": b["commit"]["sha"],
                "isDefault": b["name"] == default_branch,
            }
            for b in resp.json()
        ]


async def fetch_repository_files(
    repo: Dict[str, Any],
    branch: str,
    scan_mode: str = "full",
    commit_sha: Optional[str] = None,
    base_commit_sha: Optional[str] = None,
    pr_number: Optional[int] = None,
) -> Tuple[List[Dict[str, Any]], str, int]:
    if repo.get("provider") == "fixture":
        files = [dict(f) for f in (BENCHMARK_FIXTURE_FILES[:4] if scan_mode in ("incremental", "pr") else BENCHMARK_FIXTURE_FILES)]
        resolved = commit_sha or BENCHMARK_FIXTURE_REPO["latestCommitSha"]
        return files, resolved, len(BENCHMARK_FIXTURE_FILES)

    headers = _build_github_headers(repo.get("tokenRef"))
    owner, name = repo["owner"], repo["name"]
    resolved_sha = (commit_sha or "").strip() or branch

    async with httpx.AsyncClient(timeout=25.0) as client:
        commit_resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{owner}/{name}/commits/{quote(resolved_sha, safe='')}",
            headers=headers,
        )
        if commit_resp.is_success:
            resolved_sha = commit_resp.json().get("sha", resolved_sha)

        candidates: List[Dict[str, Any]] = []
        if scan_mode == "pr" and pr_number:
            pr_resp = await client.get(
                f"{GITHUB_API_BASE}/repos/{owner}/{name}/pulls/{pr_number}/files?per_page=100",
                headers=headers,
            )
            if not pr_resp.is_success:
                raise ValueError(f"Unable to fetch Pull Request #{pr_number} files ({pr_resp.status_code}).")
            for f in pr_resp.json():
                if f.get("status") != "removed" and _should_scan_file(f["filename"], 1000):
                    candidates.append({"path": f["filename"], "size": max(500, int(f.get("changes", 1)) * 40)})
        elif scan_mode == "incremental" and base_commit_sha:
            diff_resp = await client.get(
                f"{GITHUB_API_BASE}/repos/{owner}/{name}/compare/{quote(base_commit_sha, safe='')}...{quote(resolved_sha, safe='')}",
                headers=headers,
            )
            if diff_resp.is_success:
                for f in diff_resp.json().get("files") or []:
                    if f.get("status") != "removed" and _should_scan_file(f["filename"], 1000):
                        candidates.append({"path": f["filename"], "size": max(500, int(f.get("changes", 1)) * 40)})

        if not candidates:
            tree_resp = await client.get(
                f"{GITHUB_API_BASE}/repos/{owner}/{name}/git/trees/{quote(resolved_sha, safe='')}?recursive=1",
                headers=headers,
            )
            if not tree_resp.is_success:
                raise ValueError(f"Failed to fetch repository file tree ({tree_resp.status_code}).")
            for item in tree_resp.json().get("tree") or []:
                if item.get("type") == "blob" and _should_scan_file(item["path"], int(item.get("size") or 100)):
                    candidates.append(
                        {"path": item["path"], "size": int(item.get("size") or 100), "sha": item.get("sha")}
                    )

        total_discovered = len(candidates)

        def _sort_key(item: Dict[str, Any]):
            base = item["path"].rsplit("/", 1)[-1]
            is_dep = 0 if (base in DEPENDENCY_FILENAMES or base == "Dockerfile") else 1
            return (is_dep, len(item["path"]))

        candidates.sort(key=_sort_key)
        selected = candidates[:MAX_FILES_TO_SCAN]

        async def _fetch_blob(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            try:
                if item.get("sha"):
                    url = f"{GITHUB_API_BASE}/repos/{owner}/{name}/git/blobs/{item['sha']}"
                else:
                    encoded_path = "/".join(quote(seg, safe="") for seg in item["path"].split("/"))
                    url = f"{GITHUB_API_BASE}/repos/{owner}/{name}/contents/{encoded_path}?ref={quote(resolved_sha, safe='')}"
                r = await client.get(url, headers=headers)
                if not r.is_success:
                    return None
                data = r.json()
                raw_content = data.get("content")
                if not raw_content:
                    return None
                if data.get("encoding") == "base64":
                    content = base64.b64decode(raw_content.replace("\n", "")).decode("utf-8", errors="ignore")
                else:
                    content = str(raw_content)
                if "\x00" in content:
                    return None
                return {
                    "path": item["path"],
                    "content": content[:MAX_FILE_BYTES],
                    "size": int(data.get("size") or len(content)),
                    "language": detect_language(item["path"]),
                }
            except Exception:
                return None

        files: List[Dict[str, Any]] = []
        for i in range(0, len(selected), 8):
            batch = selected[i : i + 8]
            fetched = await asyncio.gather(*(_fetch_blob(item) for item in batch))
            for f in fetched:
                if f:
                    files.append(f)

    return files, resolved_sha, total_discovered
