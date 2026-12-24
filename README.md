# CodeSentinel AI

**CodeSentinel AI** is a full-stack code security, quality, performance, dependency, and architecture analysis platform designed to run **100% free** using local persistent storage, live **OSV.dev** vulnerability lookups, free-tier **Gemini API** models, and **Firebase Google Authentication** for strict per-user data isolation.

It combines automated static analysis, interactive **Plotly.js** dashboards, a visual **Architecture & Call Graph Map** with actionable improvement suggestions, a **Zero-Pull CI/CD** ingestion mode, and an AI-assisted triage and remediation workspace — all under a strict **Zero Source-Code Retention** policy.

---

## Core Design Principles

- **100% Free Stack**: No paid subscriptions or paid databases required. Uses local JSON storage (`data/codesentinel-store.json`), free-tier Gemini models, public OSV.dev advisories, and free Firebase Google Sign-In.
- **Zero Source-Code Retention**: Repository contents and raw `codeSnippet` values are **never** stored on disk or persisted after a scan finishes. Only metadata (file paths, line numbers, severity, remediation guidance, health scores, structural graphs, and SHA-256 token hashes) is saved.
- **Zero-Pull CI/CD Mode**: Run scanners (Semgrep, Gitleaks, OSV-Scanner, Bandit, Trivy, CodeQL) inside your own GitHub Actions runner or local machine, strip snippets with `jq`, and push only finding metadata using a scoped `cs_push_*` token so untrusted code never touches this server.
- **Strict Per-User Isolation**: Every account signs in with Google. All API requests, live progress streams, and report exports verify the signed Firebase ID token on the server and isolate repositories, scans, findings, false-positive rules, audit documents, logs, and CI/CD tokens by verified user ID.

---

## UI Snapshots

> *Illustrative dark-theme UI previews of the primary CodeSentinel AI views.*

### Analytics & Deterministic Health Dashboard
![CodeSentinel AI Analytics Dashboard](./src/assets/images/readme_analytics_dashboard_1798112949975.jpg)

### Architecture Map, Call Graph & Improvements
![CodeSentinel AI Architecture Map](./src/assets/images/readme_architecture_map_1798112949803.jpg)

### Finding Explorer & Triage Workflow
![CodeSentinel AI Finding Explorer](./src/assets/images/readme_finding_explorer_1798112952027.jpg)

### Zero-Pull CI/CD Results Ingestion
![CodeSentinel AI Zero-Pull CI/CD](./src/assets/images/readme_zeropull_cicd_1798112951358.jpg)

---

## Key Features & Functionality

### 1. Google Authentication & Workspace Isolation
- Powered by Firebase Authentication (`GoogleAuthProvider` with `signInWithPopup`).
- Server-side ID token verification on every protected route via `firebase-admin/auth` (`verifyIdToken`) — requires **no IAM setup**.
- All API calls, file uploads, live Server-Sent Events (SSE) progress streams, and report downloads send the token in the `Authorization: Bearer` header (never in URL query strings).
- Switching accounts or signing out clears all browser workspace state immediately.

### 2. Repository Connection & 12-Stage Scan Pipeline
- Connect public or private **GitHub** repositories (optional Personal Access Token encrypted in server memory with **AES-256-GCM** and never persisted in plaintext).
- Select default, `main`, `master`, custom branches, or a specific commit SHA.
- Scan modes: **Full**, **Incremental**, **Pull Request**, and **CI Push** (Zero-Pull).
- Includes a built-in safe benchmark fixture (`codesentinel-fixtures/vulnerable-commerce-api`) so every user can test scans immediately without exposing a real repository.
- Live 12-stage progress tracking streamed in real time over authenticated SSE with cancel support.

### 3. Modular Static Analysis Engine
- **Security Scanner (`securityScanner.ts`)**: SQL injection, XSS, command injection, RCE/`eval`, insecure deserialization, path traversal, SSRF, weak cryptography, permissive CORS, and debug/stack-trace exposure.
- **Secrets Scanner (`secretsScanner.ts`)**: Detects exposed API keys, cloud credentials, GitHub PATs, private keys, DB URIs with passwords, and signing secrets with automatic redaction.
- **Code Quality & Reliability Scanner (`qualityScanner.ts`)**: Cyclomatic complexity, swallowed/broad exceptions, sensitive logging, unmanaged resources, and duplicate patterns.
- **Performance Scanner (`performanceScanner.ts`)**: Statically identifies N+1 DB queries inside loops, nested loops, blocking calls inside `async` functions, and unbounded queries (explicitly distinguished from runtime-measured latency).
- **Dependency Scanner (`dependencyScanner.ts`)**: Parses `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, and `Cargo.toml` and queries the live **OSV.dev** API (`https://api.osv.dev/v1/querybatch`) for real CVEs/GHSAs and patched versions.

### 4. Interactive Architecture Map & Improvement Suggestions
Displays the current **repository name**, **branch**, and **short commit SHA** at the top of the workspace across four interactive views:
- **File Connections**: Pan-and-zoom layered dependency graph (Entry Point, API/Routes, Services, Data/DB, Utilities, Config) showing imports, HTTP calls, and config links.
- **Function Calls**: File swimlane call graph tracing intra-file calls, async calls, cross-file calls, and HTTP route handlers.
- **Layout Tree**: Expandable folder hierarchy with per-file function counts, lines of code, coupling counts, and issue totals.
- **Improvements**: Filterable, prioritized (`High` / `Medium` / `Low`) structural and workflow recommendations generated deterministically from the analyzed graph and findings — covering circular dependencies, layering violations, hotspot hub files, high fan-in testing priority, API contracts, large/issue-dense functions, unused helpers, standalone modules, performance bottlenecks, pre-commit/Zero-Pull CI gates, dependency patching, and container hardening. Each suggestion links straight back to the affected files and function call graphs.

### 5. Deterministic Risk Scoring (0–100)
Transparent, non-AI mathematical scoring across four weighted pillars:
- **Security** (35%)
- **Dependency Health** (25%)
- **Reliability / Code Quality** (20%)
- **Performance** (20%)

Track score trends across commits and compare previous scans per repository.

### 6. Unified Finding Explorer & Triage Workflow
- Standard finding schema with ID, fingerprint, category, severity (`Critical`, `High`, `Medium`, `Low`, `Informational`), confidence, file path, line range, scanner name, vulnerability ID, potential impact, and remediation guidance.
- Search, filter by severity/category/status, sort, and jump directly from any Architecture Map file to its filtered findings.
- Manage triage statuses: **Open**, **In Progress**, **Fixed**, **Accepted Risk**, and **False Positive** (fingerprints marked False Positive are suppressed automatically on future scans for that user/repo).

### 7. Zero-Pull CI/CD Results Ingestion
- Generate and revoke scoped ingest tokens (`cs_push_*`) stored only as **SHA-256 hashes** and verified with constant-time comparison (`crypto.timingSafeEqual`).
- Ready-to-copy **GitHub Actions YAML** and **CLI `curl` snippets** running Semgrep, Gitleaks, and OSV-Scanner locally with `jq` snippet stripping.
- In-app `.sarif` / `.json` report uploader plus a 1-click **Sample SARIF** simulation to test the Zero-Pull pipeline instantly.

### 8. Analytics Dashboard & Report Exports
- Interactive **Plotly.js** charts: Severity Distribution, Category Breakdown, Health Score Trend, File Risk Heatmap, and Complexity vs. Issues Scatter.
- Downloadable authenticated reports in **PDF**, **HTML**, **CSV**, and **JSON** formats.

### 9. Free-Tier Gemini AI Security Lab
- **Context-Aware Code Review & Remediation**: `gemini-4-hydrogen` (with optional static-only toggle).
- **Quick Finding Triage**: Low-latency explanations via `gemini-3.1-flash-lite`.
- **Security Architect Chat**: Multi-turn chat grounded in your active scan findings (`gemini-4-hydrogen` or `gemini-3.1-flash-lite`).
- **Document & Compliance Audit**: Upload `.pdf`, `.docx`, `.xlsx`, `.pptx`, `.txt`, or `.md` files for control extraction and risk summarization (`gemini-4-hydrogen`).
- **Smart Semantic Search**: Cosine-similarity search across findings and audited documents (`gemini-embedding-2`).
- **Web-Grounded Security Research**: Live CVE and advisory research using `gemini-4-hydrogen` with Google Search grounding.

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | React 19, TypeScript, Vite 8, Tailwind CSS 4, Plotly.js (`plotly.js-dist-min`), Lucide Icons, Motion |
| **Backend** | Python 3.12+, FastAPI, Uvicorn, Pydantic, HTTPX, ReportLab (PDF), `cryptography` |
| **Auth & Security Rules** | Firebase Auth (Google Sign-In) + local `scrypt`/HMAC accounts, `firebase-admin` (`verify_id_token`), hardened `firestore.rules` |
| **AI & Advisories** | `google-genai` Python SDK (free-tier Gemini models), live **OSV.dev** batch API |
| **Persistence** | Local metadata-only JSON store (`data/codesentinel-store.json`) + optional Firestore user profile sync |

---

## Requirements & Running Locally

### Prerequisites
- **Python 3.11+** (tested with 3.12) and `pip` (or `uv`)
- **Node.js 20+** and `npm` (for the React + Vite frontend)
- A free **Gemini API key** from Google AI Studio (optional if you only use static scanning, Zero-Pull ingestion, and Architecture Maps)
- A **Firebase project** with Google Sign-In enabled (already configured in `firebase-applet-config.json` in this workspace)

### 1. Install Dependencies

**Python backend:**
```bash
python -m venv backend/.venv
# Windows PowerShell:
backend\.venv\Scripts\activate
# macOS / Linux:
# source backend/.venv/bin/activate

pip install -r backend/requirements.txt
```

**Frontend:**
```bash
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` and fill in the values you need:
```bash
cp .env.example .env
```

| Variable | Required | Description |
| --- | --- | --- |
| `GEMINI_API_KEY` | For AI features | Server-side Gemini API key (free tier supported). Never exposed to the browser. |
| `APP_URL` | Optional | Public base URL of the app (used when generating Zero-Pull CI/CD workflow snippets). |
| `TOKEN_ENCRYPTION_KEY` | Optional | 64-character hex string (32 bytes) used to encrypt in-memory GitHub PATs with AES-256-GCM. |
| `SESSION_SECRET` | Optional | Secret key used to sign local username/password session tokens (`cs_sess_*`). |
| `GITHUB_TOKEN` | Optional | Default server-side GitHub Personal Access Token to raise GitHub API rate limits. |
| `PORT` | Optional | Backend server port (defaults to `8000`). |

### 3. Firebase Google Auth Configuration
- Ensure `firebase-applet-config.json` contains your Firebase web config (`projectId`, `apiKey`, `authDomain`, `firestoreDatabaseId`, etc.).
- In the Firebase Console, verify **Authentication → Sign-in method → Google** is enabled and add your local/deployed domain (e.g., `localhost`) under **Authorized domains**.
- Review `firestore.rules` before sharing the app broadly.

### 4. Start in Development Mode
Run the Python FastAPI backend (port **8000**) and Vite frontend (port **5173**) in two terminals. Vite automatically proxies `/api/*` requests to `http://127.0.0.1:8000`:

**Terminal 1 — Python FastAPI backend:**
```bash
backend\.venv\Scripts\uvicorn.exe app.main:app --app-dir backend --reload --host 0.0.0.0 --port 8000
# Or if the venv is activated:
npm run dev:backend
```

**Terminal 2 — React + Vite frontend:**
```bash
npm run dev
```

Interactive FastAPI OpenAPI docs are available at `http://localhost:8000/docs`.

### 5. Type-Check, Build & Run Production
```bash
# TypeScript validation (frontend)
npm run lint

# Build client bundle into dist/
npm run build

# Start FastAPI server (serves both /api and built dist/ SPA)
npm start
```

### Available npm Scripts
| Script | Purpose |
| --- | --- |
| `npm run dev` | Starts Vite dev server with `/api` proxy to FastAPI on port 8000 |
| `npm run dev:backend` | Starts FastAPI with hot reload (`uvicorn app.main:app --app-dir backend --reload`) |
| `npm run build` | Compiles frontend assets to `dist/` with Vite |
| `npm start` | Starts the Python FastAPI production server on port 8000 |
| `npm run dev:legacy-node` | Starts the legacy Node.js/Express backend (`tsx server.ts`) |
| `npm run preview` | Previews the built Vite bundle |
| `npm run lint` | Runs `tsc --noEmit` across the frontend codebase |
| `npm run clean` | Removes `dist` and `server.js` |

---

## API Overview

| Auth | Method & Route | Description |
| --- | --- | --- |
| Public | `GET /api/health` | Basic server status (no user/repo counts leaked) |
| `cs_push_*` Token | `POST /api/ingest/results` | External CI/CD runner push endpoint (SARIF/JSON, snippets stripped) |
| Google Bearer | `GET /api/auth/me` | Returns verified signed-in user info |
| Google Bearer | `GET /api/repositories` | Lists user-owned repos + built-in benchmark fixture |
| Google Bearer | `POST /api/repositories/connect` | Connects a public/private GitHub repo (namespaced per user) |
| Google Bearer | `GET /api/repositories/:repoId/branches` | Lists branches for a connected repo |
| Google Bearer | `DELETE /api/repositories/:repoId` | Deletes a user-owned repo and its scans/suppressions |
| Google Bearer | `GET /api/scans` | Lists scans owned by the signed-in user |
| Google Bearer | `POST /api/scans` | Starts a scan pipeline job |
| Google Bearer | `GET /api/scans/:scanId/progress` | Real-time SSE scan stage progress stream |
| Google Bearer | `POST /api/scans/:scanId/cancel` | Cancels an active scan job |
| Google Bearer | `GET /api/scans/:scanId/architecture` | Returns layout tree, file edges, call graph, and improvement suggestions |
| Google Bearer | `GET /api/findings` | Lists filtered/sorted findings for the user |
| Google Bearer | `PATCH /api/findings/:findingId/status` | Updates triage status and recalculates deterministic scores |
| Google Bearer | `GET /api/analytics/overview` | Returns active scan scores, commit trend history, and recurring issues |
| Google Bearer | `GET /api/reports/:scanId/download?format=` | Downloads `pdf`, `html`, `csv`, or `json` report |
| Google Bearer | `GET /api/cicd/workflow` | Generates GitHub Actions YAML & CLI Zero-Pull snippets |
| Google Bearer | `GET/POST/DELETE /api/ingest/tokens` | Manage scoped SHA-256 hashed CI/CD ingest tokens |
| Google Bearer | `POST /api/ingest/upload` | In-app `.sarif`/`.json` uploader or sample SARIF run |
| Google Bearer | `POST /api/ai/quick-triage` | Fast finding triage (`gemini-3.1-flash-lite`) |
| Google Bearer | `POST /api/ai/chat` | Scan-grounded Security Architect chat |
| Google Bearer | `GET/DELETE /api/ai/documents` | List or delete analyzed document summaries |
| Google Bearer | `POST /api/ai/analyze-document` | Upload and audit PDF/DOCX/XLSX/PPTX/TXT/MD docs |
| Google Bearer | `POST /api/ai/semantic-search` | Cosine-similarity search across findings and docs |
| Google Bearer | `POST /api/ai/research` | Web-grounded CVE & security research |
| Google Bearer | `GET /api/audit-logs` | Per-user activity audit log |

---

## Project Layout

```text
.
├── backend/                          # Python FastAPI backend (primary)
│   ├── requirements.txt              # Python dependencies
│   └── app/
│       ├── main.py                   # FastAPI app, API routes, SSE, static SPA serving
│       ├── config.py                 # Env & firebase-applet-config.json settings
│       ├── auth.py                   # Firebase ID token verification + local cs_sess_* sessions
│       ├── security.py               # Rate limiter, URL validation, AES-256-GCM token vault
│       ├── store.py                  # Metadata-only local JSON store with ownerUid isolation
│       ├── scanners/
│       │   ├── security_scanner.py   # SAST security vulnerability rules
│       │   ├── secrets_scanner.py    # Secret & credential detection with redaction
│       │   ├── quality_scanner.py    # Code quality, complexity & reliability checks
│       │   ├── performance_scanner.py# Static N+1, loop, async-blocking & query checks
│       │   └── dependency_scanner.py # Manifest parsing + live OSV.dev CVE batch lookup
│       └── services/
│           ├── architecture_analyzer.py # File graph, function call graph, layout tree & suggestions
│           ├── gemini_service.py     # Free-tier Gemini API integration (google-genai SDK)
│           ├── github_service.py     # GitHub API integration + safe benchmark fixture
│           ├── ingest_service.py     # Zero-Pull SARIF/JSON normalization & workflow generators
│           ├── report_service.py     # PDF (ReportLab), HTML, CSV, and JSON report builders
│           ├── scan_pipeline.py      # 12-stage async scan orchestrator & SSE emitter
│           └── scoring.py            # Deterministic 0–100 health score engine
├── shared/
│   └── types.ts                      # Shared TypeScript interfaces (Scans, Findings, Graphs, etc.)
├── server.ts                         # Legacy Node.js/Express entrypoint (backup)
├── server/                           # Legacy Node.js/Express backend modules (backup)
├── src/
│   ├── main.tsx                      # App root wrapped in AuthProvider + AuthGate
│   ├── App.tsx                       # Shell, navigation, account footer, authenticated SSE
│   ├── firebase.ts                   # Firebase SDK init, Google Auth, Firestore profile sync
│   ├── contexts/AuthContext.tsx      # Session state & API Bearer token provider
│   ├── services/api.ts               # Typed API client, Bearer auth, streaming SSE, blob downloads
│   ├── assets/images/                # README UI preview snapshots
│   └── components/
│       ├── AuthGate.tsx              # Google Sign-In screen
│       ├── AnalyticsDashboard.tsx    # KPI scores, Plotly charts & report export actions
│       ├── RepositoryManager.tsx     # Repo connection, branch selector & live scan stages
│       ├── ZeroPullWorkspace.tsx     # Ingest tokens, SARIF uploader & CI/CD YAML templates
│       ├── ArchitectureExplorer.tsx  # File graph, function calls, layout tree & Improvements tab
│       ├── FindingExplorer.tsx       # Search/filter/triage findings & CSV export
│       ├── AiSecurityWorkspace.tsx   # Chat, doc audit, semantic search & web research
│       └── PlotlyChart.tsx           # Reusable responsive Plotly wrapper
├── firebase-applet-config.json       # Firebase web app configuration
├── firebase-blueprint.json           # Firestore entity blueprint
├── firestore.rules                   # Hardened per-owner Firestore security rules
├── .env.example                      # Environment variable template
├── vite.config.ts                    # Vite config with /api proxy to FastAPI (port 8000)
└── package.json                      # Frontend dependencies & npm scripts
```

---

## Security Safeguards Summary

- **Zero Source-Code Retention**: Transient source content is wiped from memory immediately after scanning and never written to disk.
- **No Plaintext Secrets**: Optional GitHub PATs are encrypted in memory with AES-256-GCM; CI/CD ingest tokens are stored only as SHA-256 hashes and verified with constant-time comparison (`hmac.compare_digest`).
- **Authenticated Everything**: User endpoints verify Firebase Google ID tokens via `Authorization: Bearer` headers; tokens are never passed in URLs.
- **Per-User Namespacing**: Repository IDs, scans, findings, suppressions, documents, tokens, and logs are strictly isolated per authenticated UID.
- **Strict Input Handling**: Safe file path checks, repository URL validation, rate limiting, security response headers, and snippet stripping during SARIF ingestion.
