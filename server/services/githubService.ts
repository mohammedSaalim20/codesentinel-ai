import crypto from 'crypto';
import {
  BranchInfo,
  RepoFile,
  RepositoryInfo,
} from '../../shared/types.ts';
import {
  parseAndValidateGithubUrl,
  retrieveDecryptedToken,
  storeEncryptedToken,
  validateSafeFilePath,
} from '../security.ts';

const GITHUB_API_BASE = 'https://api.github.com';
const MAX_FILES_TO_SCAN = 55;
const MAX_FILE_BYTES = 180_000;

const EXT_TO_LANG: Record<string, string> = {
  '.py': 'Python',
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.js': 'JavaScript',
  '.jsx': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.java': 'Java',
  '.go': 'Go',
  '.rs': 'Rust',
  '.rb': 'Ruby',
  '.php': 'PHP',
  '.sql': 'SQL',
  '.yml': 'YAML',
  '.yaml': 'YAML',
  '.json': 'JSON',
  '.toml': 'TOML',
  '.xml': 'XML',
  '.tf': 'Terraform',
  '.sh': 'Shell',
  '.env': 'Env',
  'Dockerfile': 'Dockerfile',
};

const DEPENDENCY_FILENAMES = new Set([
  'package.json',
  'requirements.txt',
  'pyproject.toml',
  'go.mod',
  'Cargo.toml',
  'pom.xml',
]);

export function detectLanguage(filePath: string): string {
  const base = filePath.split('/').pop() || '';
  if (base === 'Dockerfile' || base.startsWith('Dockerfile.')) return 'Dockerfile';
  if (DEPENDENCY_FILENAMES.has(base)) return 'Manifest';
  const dotIdx = base.lastIndexOf('.');
  if (dotIdx === -1) return 'Text';
  const ext = base.slice(dotIdx).toLowerCase();
  return EXT_TO_LANG[ext] || 'Text';
}

function shouldScanFile(filePath: string, size: number): boolean {
  if (!validateSafeFilePath(filePath)) return false;
  if (size <= 0 || size > MAX_FILE_BYTES) return false;

  const lower = filePath.toLowerCase();
  if (
    lower.includes('node_modules/') ||
    lower.includes('/dist/') ||
    lower.includes('/build/') ||
    lower.includes('/vendor/') ||
    lower.includes('.min.js') ||
    lower.includes('.min.css') ||
    lower.includes('package-lock.json') ||
    lower.includes('yarn.lock') ||
    lower.includes('pnpm-lock.yaml') ||
    lower.endsWith('.png') ||
    lower.endsWith('.jpg') ||
    lower.endsWith('.jpeg') ||
    lower.endsWith('.gif') ||
    lower.endsWith('.svg') ||
    lower.endsWith('.woff2') ||
    lower.endsWith('.pdf') ||
    lower.endsWith('.zip')
  ) {
    return false;
  }

  const base = filePath.split('/').pop() || '';
  if (DEPENDENCY_FILENAMES.has(base) || base === 'Dockerfile') return true;

  const dotIdx = base.lastIndexOf('.');
  if (dotIdx === -1) return false;
  const ext = base.slice(dotIdx).toLowerCase();
  return ext in EXT_TO_LANG;
}

function buildGithubHeaders(tokenRef?: string): Record<string, string> {
  const token = retrieveDecryptedToken(tokenRef) || process.env.GITHUB_TOKEN?.trim();
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'CodeSentinel-AI-Analyzer',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

// Built-in Safe Vulnerable Benchmark Fixture (contains ZERO real secrets or live credentials)
export const BENCHMARK_FIXTURE_REPO: RepositoryInfo = {
  id: 'fixture_vulnerable_shop',
  name: 'vulnerable-commerce-api',
  owner: 'codesentinel-fixtures',
  fullName: 'codesentinel-fixtures/vulnerable-commerce-api',
  url: 'https://github.com/codesentinel-fixtures/vulnerable-commerce-api',
  provider: 'fixture',
  defaultBranch: 'main',
  selectedBranch: 'main',
  latestCommitSha: 'f4a9c2e81b7d304829c1a5f6b90311d8a7c0e214',
  fileCount: 9,
  sizeKb: 48,
  languages: ['Python', 'TypeScript', 'SQL', 'Dockerfile'],
  isPrivate: false,
  lastUpdated: new Date().toISOString(),
};

export const BENCHMARK_FIXTURE_BRANCHES: BranchInfo[] = [
  { name: 'main', commitSha: 'f4a9c2e81b7d304829c1a5f6b90311d8a7c0e214', isDefault: true },
  { name: 'feature/checkout-v2', commitSha: '9c18d7a42e5b61304f8a2291c6d4e0b1f7a38902', isDefault: false },
  { name: 'release/v1.4', commitSha: '3b7e91f02a4c8d65e1092ab4f8c3d7e21a5064b9', isDefault: false },
];

export const BENCHMARK_FIXTURE_FILES: RepoFile[] = [
  {
    path: 'app/main.py',
    language: 'Python',
    size: 560,
    content: `from fastapi import FastAPI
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
`,
  },
  {
    path: 'app/db/session.py',
    language: 'Python',
    size: 520,
    content: `import sqlite3

def get_db_connection():
    conn = sqlite3.connect("orders.db")
    return conn

def fetch_order_items(cursor, order_id: int):
    cursor.execute(f"SELECT * FROM order_items WHERE order_id = {order_id}")
    return cursor.fetchall()

def close_connection(conn):
    if conn:
        conn.close()
`,
  },
  {
    path: 'app/api/orders.py',
    language: 'Python',
    size: 2290,
    content: `import os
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
`,
  },
  {
    path: 'app/services/auth.py',
    language: 'Python',
    size: 1320,
    content: `import hashlib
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
`,
  },
  {
    path: 'frontend/src/ProductPreview.tsx',
    language: 'TypeScript',
    size: 1790,
    content: `import React from 'react';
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
`,
  },
  {
    path: 'server/expressApp.ts',
    language: 'TypeScript',
    size: 1290,
    content: `import express from 'express';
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
`,
  },
  {
    path: 'requirements.txt',
    language: 'Manifest',
    size: 190,
    content: `fastapi==0.100.0
django==3.2.12
pyyaml==5.3.1
requests==2.25.0
urllib3==1.26.4
jinja2==2.11.3
pillow==9.0.0
`,
  },
  {
    path: 'package.json',
    language: 'Manifest',
    size: 320,
    content: `{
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
`,
  },
  {
    path: 'Dockerfile',
    language: 'Dockerfile',
    size: 240,
    content: `FROM python:3.9-slim
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
ENV DEBUG=true
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
`,
  },
];

const connectedRepos = new Map<string, RepositoryInfo>([
  [BENCHMARK_FIXTURE_REPO.id, BENCHMARK_FIXTURE_REPO],
]);

export function getConnectedRepos(ownerUid?: string): RepositoryInfo[] {
  const list = Array.from(connectedRepos.values());
  if (!ownerUid) return list;
  return list.filter((r) => r.id === BENCHMARK_FIXTURE_REPO.id || r.ownerUid === ownerUid);
}

export function getConnectedRepoById(repoId: string, ownerUid?: string): RepositoryInfo | undefined {
  if (repoId === BENCHMARK_FIXTURE_REPO.id) return BENCHMARK_FIXTURE_REPO;
  const repo = connectedRepos.get(repoId);
  if (!repo) return undefined;
  if (ownerUid && repo.ownerUid !== ownerUid) return undefined;
  return repo;
}

export function registerRepoInSession(repo: RepositoryInfo): void {
  if (repo.id === BENCHMARK_FIXTURE_REPO.id) return;
  connectedRepos.set(repo.id, repo);
}

export function removeRepoFromSession(repoId: string, ownerUid?: string): boolean {
  if (repoId === BENCHMARK_FIXTURE_REPO.id) return false;
  const existing = connectedRepos.get(repoId);
  if (!existing) return false;
  if (ownerUid && existing.ownerUid !== ownerUid) return false;
  return connectedRepos.delete(repoId);
}

export async function connectRepository(params: {
  url: string;
  accessToken?: string;
  branch?: string;
  ownerUid: string;
}): Promise<{ repository: RepositoryInfo; branches: BranchInfo[] }> {
  if (
    params.url.includes('codesentinel-fixtures/vulnerable-commerce-api') ||
    params.url.trim().toLowerCase() === 'fixture'
  ) {
    connectedRepos.set(BENCHMARK_FIXTURE_REPO.id, BENCHMARK_FIXTURE_REPO);
    return {
      repository: BENCHMARK_FIXTURE_REPO,
      branches: BENCHMARK_FIXTURE_BRANCHES,
    };
  }

  const { owner, repo, normalizedUrl } = parseAndValidateGithubUrl(params.url);
  const tokenRef = params.accessToken?.trim()
    ? storeEncryptedToken(params.accessToken.trim())
    : undefined;
  const headers = buildGithubHeaders(tokenRef);

  const repoResp = await fetch(`${GITHUB_API_BASE}/repos/${owner}/${repo}`, { headers });
  if (!repoResp.ok) {
    const errText = await repoResp.text().catch(() => '');
    if (repoResp.status === 404) {
      throw new Error(
        'Repository not found on GitHub. If private, provide a GitHub Personal Access Token with repo read permissions.',
      );
    }
    if (repoResp.status === 401 || repoResp.status === 403) {
      throw new Error(
        `GitHub API authorization or rate limit error (${repoResp.status}). Provide a Personal Access Token for private repos or higher rate limits.`,
      );
    }
    throw new Error(`GitHub API returned ${repoResp.status}: ${errText.slice(0, 160)}`);
  }

  const repoData = (await repoResp.json()) as {
    name: string;
    full_name: string;
    owner: { login: string };
    default_branch: string;
    size: number;
    private: boolean;
    updated_at: string;
    language?: string;
  };

  const [branchesResp, langsResp] = await Promise.all([
    fetch(`${GITHUB_API_BASE}/repos/${owner}/${repo}/branches?per_page=30`, { headers }),
    fetch(`${GITHUB_API_BASE}/repos/${owner}/${repo}/languages`, { headers }),
  ]);

  let branches: BranchInfo[] = [];
  if (branchesResp.ok) {
    const rawBranches = (await branchesResp.json()) as {
      name: string;
      commit: { sha: string };
    }[];
    branches = rawBranches.map((b) => ({
      name: b.name,
      commitSha: b.commit.sha,
      isDefault: b.name === repoData.default_branch,
    }));
  }

  const selectedBranch =
    params.branch?.trim() ||
    branches.find((b) => b.isDefault)?.name ||
    repoData.default_branch ||
    'main';

  let latestCommitSha =
    branches.find((b) => b.name === selectedBranch)?.commitSha || '';

  if (!latestCommitSha) {
    const refResp = await fetch(
      `${GITHUB_API_BASE}/repos/${owner}/${repo}/commits/${encodeURIComponent(selectedBranch)}`,
      { headers },
    );
    if (refResp.ok) {
      const refData = (await refResp.json()) as { sha: string };
      latestCommitSha = refData.sha;
    } else {
      latestCommitSha = 'HEAD';
    }
  }

  let languages: string[] = [];
  if (langsResp.ok) {
    const langMap = (await langsResp.json()) as Record<string, number>;
    languages = Object.keys(langMap).slice(0, 12);
  } else if (repoData.language) {
    languages = [repoData.language];
  }

  let fileCount = 0;
  try {
    const treeResp = await fetch(
      `${GITHUB_API_BASE}/repos/${owner}/${repo}/git/trees/${encodeURIComponent(latestCommitSha)}?recursive=1`,
      { headers },
    );
    if (treeResp.ok) {
      const treeData = (await treeResp.json()) as { tree?: { type: string }[] };
      fileCount = (treeData.tree || []).filter((item) => item.type === 'blob').length;
    }
  } catch {
    fileCount = 0;
  }

  const uidTag = crypto.createHash('sha256').update(params.ownerUid).digest('hex').slice(0, 8);
  const repoId = `gh_${uidTag}_${owner}_${repo}`.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 110);
  const repository: RepositoryInfo = {
    id: repoId,
    name: repoData.name,
    owner: repoData.owner.login,
    fullName: repoData.full_name,
    url: normalizedUrl,
    provider: 'github',
    defaultBranch: repoData.default_branch || 'main',
    selectedBranch,
    latestCommitSha,
    fileCount,
    sizeKb: repoData.size || 0,
    languages,
    isPrivate: Boolean(repoData.private),
    lastUpdated: repoData.updated_at || new Date().toISOString(),
    tokenRef,
    ownerUid: params.ownerUid,
  };

  connectedRepos.set(repoId, repository);
  return { repository, branches };
}

export async function listRepositoryBranches(repo: RepositoryInfo): Promise<BranchInfo[]> {
  if (repo.provider === 'fixture') {
    return BENCHMARK_FIXTURE_BRANCHES;
  }
  const headers = buildGithubHeaders(repo.tokenRef);
  const resp = await fetch(
    `${GITHUB_API_BASE}/repos/${repo.owner}/${repo.name}/branches?per_page=40`,
    { headers },
  );
  if (!resp.ok) {
    return [
      {
        name: repo.selectedBranch || repo.defaultBranch,
        commitSha: repo.latestCommitSha,
        isDefault: true,
      },
    ];
  }
  const raw = (await resp.json()) as { name: string; commit: { sha: string } }[];
  return raw.map((b) => ({
    name: b.name,
    commitSha: b.commit.sha,
    isDefault: b.name === repo.defaultBranch,
  }));
}

export async function fetchRepositoryFiles(params: {
  repo: RepositoryInfo;
  branch: string;
  commitSha?: string;
  scanMode: 'full' | 'incremental' | 'pr';
  baseCommitSha?: string;
  prNumber?: number;
}): Promise<{ files: RepoFile[]; resolvedCommitSha: string; totalDiscovered: number }> {
  if (params.repo.provider === 'fixture') {
    const files =
      params.scanMode === 'incremental' || params.scanMode === 'pr'
        ? BENCHMARK_FIXTURE_FILES.slice(0, 4)
        : BENCHMARK_FIXTURE_FILES;
    return {
      files,
      resolvedCommitSha: params.commitSha || BENCHMARK_FIXTURE_REPO.latestCommitSha,
      totalDiscovered: BENCHMARK_FIXTURE_FILES.length,
    };
  }

  const headers = buildGithubHeaders(params.repo.tokenRef);
  const { owner, name } = params.repo;

  let resolvedSha = params.commitSha?.trim() || params.branch;
  const commitResp = await fetch(
    `${GITHUB_API_BASE}/repos/${owner}/${name}/commits/${encodeURIComponent(resolvedSha)}`,
    { headers },
  );
  if (commitResp.ok) {
    const commitData = (await commitResp.json()) as { sha: string };
    resolvedSha = commitData.sha;
  }

  let candidatePaths: { path: string; size: number; sha?: string }[] = [];

  if (params.scanMode === 'pr' && params.prNumber) {
    const prResp = await fetch(
      `${GITHUB_API_BASE}/repos/${owner}/${name}/pulls/${params.prNumber}/files?per_page=100`,
      { headers },
    );
    if (!prResp.ok) {
      throw new Error(`Unable to fetch Pull Request #${params.prNumber} files (${prResp.status}).`);
    }
    const prFiles = (await prResp.json()) as {
      filename: string;
      status: string;
      changes: number;
    }[];
    candidatePaths = prFiles
      .filter((f) => f.status !== 'removed' && shouldScanFile(f.filename, 1000))
      .map((f) => ({ path: f.filename, size: Math.max(500, f.changes * 40) }));
  } else if (params.scanMode === 'incremental' && params.baseCommitSha) {
    const diffResp = await fetch(
      `${GITHUB_API_BASE}/repos/${owner}/${name}/compare/${encodeURIComponent(params.baseCommitSha)}...${encodeURIComponent(resolvedSha)}`,
      { headers },
    );
    if (diffResp.ok) {
      const diffData = (await diffResp.json()) as {
        files?: { filename: string; status: string; changes: number }[];
      };
      candidatePaths = (diffData.files || [])
        .filter((f) => f.status !== 'removed' && shouldScanFile(f.filename, 1000))
        .map((f) => ({ path: f.filename, size: Math.max(500, f.changes * 40) }));
    }
  }

  if (candidatePaths.length === 0) {
    const treeResp = await fetch(
      `${GITHUB_API_BASE}/repos/${owner}/${name}/git/trees/${encodeURIComponent(resolvedSha)}?recursive=1`,
      { headers },
    );
    if (!treeResp.ok) {
      throw new Error(`Failed to fetch repository file tree (${treeResp.status}).`);
    }
    const treeData = (await treeResp.json()) as {
      tree?: { path: string; type: string; size?: number; sha: string }[];
    };
    const blobs = (treeData.tree || []).filter((item) => item.type === 'blob');
    candidatePaths = blobs
      .filter((b) => shouldScanFile(b.path, b.size || 100))
      .map((b) => ({ path: b.path, size: b.size || 100, sha: b.sha }));
  }

  const totalDiscovered = candidatePaths.length;

  candidatePaths.sort((a, b) => {
    const aBase = a.path.split('/').pop() || '';
    const bBase = b.path.split('/').pop() || '';
    const aIsDep = DEPENDENCY_FILENAMES.has(aBase) || aBase === 'Dockerfile' ? 0 : 1;
    const bIsDep = DEPENDENCY_FILENAMES.has(bBase) || bBase === 'Dockerfile' ? 0 : 1;
    if (aIsDep !== bIsDep) return aIsDep - bIsDep;
    return a.path.length - b.path.length;
  });

  const selected = candidatePaths.slice(0, MAX_FILES_TO_SCAN);
  const files: RepoFile[] = [];

  for (let i = 0; i < selected.length; i += 8) {
    const batch = selected.slice(i, i + 8);
    const fetched = await Promise.all(
      batch.map(async (item) => {
        try {
          const url = item.sha
            ? `${GITHUB_API_BASE}/repos/${owner}/${name}/git/blobs/${item.sha}`
            : `${GITHUB_API_BASE}/repos/${owner}/${name}/contents/${item.path
                .split('/')
                .map(encodeURIComponent)
                .join('/')}?ref=${encodeURIComponent(resolvedSha)}`;
          const r = await fetch(url, { headers });
          if (!r.ok) return null;
          const data = (await r.json()) as { content?: string; encoding?: string; size?: number };
          if (!data.content) return null;
          const content =
            data.encoding === 'base64'
              ? Buffer.from(data.content.replace(/\n/g, ''), 'base64').toString('utf8')
              : data.content;
          if (content.includes('\u0000')) return null;
          return {
            path: item.path,
            content: content.slice(0, MAX_FILE_BYTES),
            size: data.size || content.length,
            language: detectLanguage(item.path),
          } as RepoFile;
        } catch {
          return null;
        }
      }),
    );

    for (const f of fetched) {
      if (f) files.push(f);
    }
  }

  return { files, resolvedCommitSha: resolvedSha, totalDiscovered };
}
