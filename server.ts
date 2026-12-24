import 'dotenv/config';
import express from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import { createServer as createViteServer } from 'vite';
import {
  FindingStatus,
  ScanMode,
} from './shared/types.ts';
import {
  apiRateLimiter,
  securityHeadersMiddleware,
} from './server/security.ts';
import {
  createSessionToken,
  requireAuth,
  revokeSessionToken,
} from './server/middleware/auth.ts';
import {
  BENCHMARK_FIXTURE_FILES,
  connectRepository,
  getConnectedRepoById,
  listRepositoryBranches,
  registerRepoInSession,
  removeRepoFromSession,
} from './server/services/githubService.ts';
import {
  buildArchitectureFromMetadata,
  buildArchitectureGraph,
  generateArchitectureSuggestions,
} from './server/services/architectureAnalyzer.ts';
import {
  cancelScanJob,
  getScanJob,
  listScanJobs,
  scanEventBus,
  startScanPipeline,
  updateFindingStatusInMemory,
} from './server/services/scanPipeline.ts';
import {
  addAuditLog,
  createIngestToken,
  createLocalUser,
  deleteAuditDocument,
  deletePersistedRepo,
  getAllPersistedFindings,
  getAllSessionHydrationRepos,
  getAuditDocuments,
  getAuditLogs,
  getFalsePositiveFingerprints,
  getFalsePositives,
  getPersistedRepoById,
  getPersistedRepos,
  getPersistedScanById,
  getPersistedScans,
  listIngestTokens,
  revokeIngestToken,
  saveAuditDocument,
  updatePersistedFindingStatus,
  upsertPersistedRepo,
  verifyIngestToken,
  verifyLocalUserCredentials,
} from './server/services/storeService.ts';
import {
  buildZeroPullCliSnippet,
  buildZeroPullWorkflowYaml,
  createSampleZeroPullSarif,
  ingestZeroPullResults,
  IngestResultsPayload,
  SarifDocument,
} from './server/services/ingestService.ts';
import {
  generateCsvReport,
  generateHtmlReport,
  generateJsonReport,
  generatePdfReportBuffer,
} from './server/services/reportService.ts';
import {
  analyzeUploadedDocument,
  formatGeminiError,
  quickTriageWithFlashLite,
  runFreeWebGroundedResearch,
  runSecurityChat,
  semanticSearchWithEmbeddings,
  SUPPORTED_DOC_MIMES,
} from './server/ai/geminiService.ts';

const PORT = Number(process.env.PORT) || 3000;
const VALID_STATUSES = new Set<FindingStatus>([
  'Open',
  'In Progress',
  'Fixed',
  'Accepted Risk',
  'False Positive',
]);

// Hydrate session repository registry from local persistent store on startup
for (const repo of getAllSessionHydrationRepos()) {
  registerRepoInSession(repo);
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 }, // 15 MB limit
});

function getMergedScans(ownerUid: string) {
  const map = new Map<string, ReturnType<typeof getPersistedScans>[number]>();
  for (const s of getPersistedScans(ownerUid)) map.set(s.id, s);
  for (const s of listScanJobs(ownerUid)) map.set(s.id, s);
  return Array.from(map.values()).sort(
    (a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime(),
  );
}

function getMergedScanById(scanId: string, ownerUid: string) {
  return getScanJob(scanId, ownerUid) || getPersistedScanById(scanId, ownerUid);
}

async function bootstrap() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(securityHeadersMiddleware);
  app.use(express.json({ limit: '4mb' }));
  app.use('/api', apiRateLimiter(180, 60_000));

  // Public health probe (no user or repository counts exposed)
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      mode: '100% Free Local + Google Auth Isolation',
    });
  });

  // External CI/CD Runner Push Endpoint (authenticated via per-user Bearer cs_push_... token)
  app.post('/api/ingest/results', apiRateLimiter(60, 60_000), (req, res) => {
    try {
      const authHeader = req.headers.authorization || '';
      const rawToken = authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : String(req.headers['x-codesentinel-token'] || '').trim();

      const body = req.body as Record<string, unknown>;
      const isRawSarif = Array.isArray(body?.runs);

      const repoFullName = String(
        (isRawSarif ? req.headers['x-repo-name'] : body?.repoFullName) ||
          req.headers['x-repo-name'] ||
          '',
      ).trim();

      if (!repoFullName) {
        res.status(400).json({
          error: 'Repository name is required (provide repoFullName in JSON body or X-Repo-Name header).',
        });
        return;
      }

      const verifiedToken = verifyIngestToken(rawToken, repoFullName);
      if (!verifiedToken) {
        res.status(401).json({
          error: 'Invalid, revoked, or out-of-scope ingest token. Generate a token in Zero-Pull CI/CD settings.',
        });
        return;
      }

      const payload: IngestResultsPayload = isRawSarif
        ? {
            repoFullName,
            branch: String(req.headers['x-repo-branch'] || 'main'),
            commitSha: String(req.headers['x-commit-sha'] || ''),
            sarif: body as unknown as SarifDocument,
          }
        : {
            repoFullName,
            branch: typeof body.branch === 'string' ? body.branch : String(req.headers['x-repo-branch'] || 'main'),
            commitSha: typeof body.commitSha === 'string' ? body.commitSha : String(req.headers['x-commit-sha'] || ''),
            repoUrl: typeof body.repoUrl === 'string' ? body.repoUrl : undefined,
            languages: Array.isArray(body.languages) ? (body.languages as string[]) : undefined,
            filesScanned: typeof body.filesScanned === 'number' ? body.filesScanned : undefined,
            sarif: body.sarif as SarifDocument | undefined,
            sarifReports: Array.isArray(body.sarifReports) ? (body.sarifReports as SarifDocument[]) : undefined,
            findings: Array.isArray(body.findings) ? (body.findings as IngestResultsPayload['findings']) : undefined,
            dependencies: Array.isArray(body.dependencies)
              ? (body.dependencies as IngestResultsPayload['dependencies'])
              : undefined,
            architecture:
              body.architecture && typeof body.architecture === 'object'
                ? (body.architecture as IngestResultsPayload['architecture'])
                : undefined,
          };

      const result = ingestZeroPullResults(
        payload,
        `token:${verifiedToken.label}`,
        verifiedToken.ownerUid,
      );
      res.status(201).json({
        ingested: true,
        scan: result.scan,
        repository: result.repository,
        scanners: result.scanners,
        zeroCodeRetention: true,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to ingest CI/CD scan results.',
      });
    }
  });

  // System-based Username & Password Authentication (no SSO required)
  const authRateLimiter = apiRateLimiter(20, 60_000);

  app.post('/api/auth/register', authRateLimiter, (req, res) => {
    try {
      const { username, password, displayName } = req.body as {
        username?: string;
        password?: string;
        displayName?: string;
      };
      if (typeof username !== 'string' || typeof password !== 'string') {
        res.status(400).json({ error: 'Username and password are required.' });
        return;
      }

      const user = createLocalUser({ username, password, displayName });
      const token = createSessionToken({
        uid: user.uid,
        username: user.username,
        name: user.displayName,
      });

      res.status(201).json({
        token,
        user: {
          uid: user.uid,
          email: '',
          name: user.displayName,
          emailVerified: true,
          provider: 'local',
          username: user.username,
        },
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to create account.',
      });
    }
  });

  app.post('/api/auth/login', authRateLimiter, (req, res) => {
    const { username, password } = req.body as {
      username?: string;
      password?: string;
    };
    if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password) {
      res.status(400).json({ error: 'Username and password are required.' });
      return;
    }

    const user = verifyLocalUserCredentials(username, password);
    if (!user) {
      res.status(401).json({ error: 'Invalid username or password.' });
      return;
    }

    const token = createSessionToken({
      uid: user.uid,
      username: user.username,
      name: user.displayName,
    });
    addAuditLog('auth.local_login', user.username, user.uid);

    res.json({
      token,
      user: {
        uid: user.uid,
        email: '',
        name: user.displayName,
        emailVerified: true,
        provider: 'local',
        username: user.username,
      },
    });
  });

  // Require verified SSO ID token or signed local session token for ALL routes below
  app.use('/api', requireAuth);

  app.get('/api/auth/me', (req, res) => {
    res.json({ user: req.authUser });
  });

  app.post('/api/auth/logout', (req, res) => {
    if (req.sessionToken) {
      revokeSessionToken(req.sessionToken);
    }
    res.json({ signedOut: true });
  });

  // ---------------------------------------------------------------------------
  // REPOSITORY ENDPOINTS
  // ---------------------------------------------------------------------------
  app.get('/api/repositories', (req, res) => {
    const uid = req.authUser!.uid;
    const repos = getPersistedRepos(uid).map(({ tokenRef: _t, ...rest }) => rest);
    res.json({ repositories: repos });
  });

  app.post('/api/repositories/connect', async (req, res) => {
    try {
      const uid = req.authUser!.uid;
      const { url, accessToken, branch } = req.body as {
        url?: string;
        accessToken?: string;
        branch?: string;
      };
      if (!url || typeof url !== 'string') {
        res.status(400).json({ error: 'Repository URL is required.' });
        return;
      }

      const { repository, branches } = await connectRepository({
        url,
        accessToken,
        branch,
        ownerUid: uid,
      });
      upsertPersistedRepo(repository, uid);
      addAuditLog('repository.connected', `${repository.fullName} (${repository.selectedBranch})`, uid);

      const { tokenRef: _secretRef, ...safeRepo } = repository;
      res.status(201).json({ repository: safeRepo, branches });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to connect repository.',
      });
    }
  });

  app.get('/api/repositories/:repoId', (req, res) => {
    const uid = req.authUser!.uid;
    const repo =
      getConnectedRepoById(req.params.repoId, uid) ||
      getPersistedRepoById(req.params.repoId, uid);
    if (!repo) {
      res.status(404).json({ error: 'Repository not found.' });
      return;
    }
    const { tokenRef: _t, ...safeRepo } = repo;
    res.json({ repository: safeRepo });
  });

  app.get('/api/repositories/:repoId/branches', async (req, res) => {
    const uid = req.authUser!.uid;
    const repo =
      getConnectedRepoById(req.params.repoId, uid) ||
      getPersistedRepoById(req.params.repoId, uid);
    if (!repo) {
      res.status(404).json({ error: 'Repository not found.' });
      return;
    }
    const branches = await listRepositoryBranches(repo);
    res.json({ branches });
  });

  app.delete('/api/repositories/:repoId', (req, res) => {
    const uid = req.authUser!.uid;
    const { repoId } = req.params;
    const removed = deletePersistedRepo(repoId, uid);
    if (!removed) {
      res.status(400).json({ error: 'Repository cannot be deleted or was not found.' });
      return;
    }
    removeRepoFromSession(repoId, uid);
    addAuditLog('repository.deleted', repoId, uid);
    res.json({ deleted: true, repoId });
  });

  // ---------------------------------------------------------------------------
  // SCAN EXECUTION & REAL-TIME SSE MONITORING
  // ---------------------------------------------------------------------------
  app.get('/api/scans', (req, res) => {
    const uid = req.authUser!.uid;
    const repoId = typeof req.query.repoId === 'string' ? req.query.repoId : undefined;
    let scans = getMergedScans(uid);
    if (repoId) {
      scans = scans.filter((s) => s.repoId === repoId);
    }
    res.json({ scans });
  });

  app.post('/api/scans', (req, res) => {
    const uid = req.authUser!.uid;
    const {
      repoId,
      branch,
      commitSha,
      scanMode = 'full',
      prNumber,
      baseCommitSha,
      aiEnabled = true,
    } = req.body as {
      repoId?: string;
      branch?: string;
      commitSha?: string;
      scanMode?: ScanMode;
      prNumber?: number;
      baseCommitSha?: string;
      aiEnabled?: boolean;
    };

    if (!repoId) {
      res.status(400).json({ error: 'repoId is required to initiate a scan.' });
      return;
    }

    const repo =
      getConnectedRepoById(repoId, uid) ||
      getPersistedRepoById(repoId, uid);

    if (!repo) {
      res.status(404).json({ error: 'Repository not found. Connect the repository first.' });
      return;
    }

    const validMode: ScanMode =
      scanMode === 'incremental' || scanMode === 'pr' ? scanMode : 'full';
    const suppressedFingerprints = getFalsePositiveFingerprints(repo.id, uid);

    const job = startScanPipeline({
      repo,
      branch: branch?.trim() || repo.selectedBranch || repo.defaultBranch,
      commitSha: commitSha?.trim() || undefined,
      scanMode: validMode,
      prNumber: typeof prNumber === 'number' && prNumber > 0 ? prNumber : undefined,
      baseCommitSha: baseCommitSha?.trim() || undefined,
      aiEnabled: Boolean(aiEnabled),
      suppressedFingerprints,
      ownerUid: uid,
    });

    addAuditLog('scan.started', `${repo.fullName} (${validMode}, ai=${Boolean(aiEnabled)})`, uid);
    res.status(202).json({ scan: job });
  });

  app.get('/api/scans/:scanId', (req, res) => {
    const scan = getMergedScanById(req.params.scanId, req.authUser!.uid);
    if (!scan) {
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }
    res.json({ scan });
  });

  app.get('/api/scans/:scanId/architecture', (req, res) => {
    const scan = getMergedScanById(req.params.scanId, req.authUser!.uid);
    if (!scan) {
      // Fall back to safe benchmark fixture layout when no scan exists yet
      if (req.params.scanId === 'fixture') {
        const graph = buildArchitectureGraph(BENCHMARK_FIXTURE_FILES, []);
        res.json({
          architecture: graph,
          source: 'fixture-preview',
          repoFullName: 'codesentinel-fixtures/vulnerable-commerce-api',
          branch: 'main',
          commitSha: 'f4a9c2e81b7d304829c1a5f6b90311d8a7c0e214',
        });
        return;
      }
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }

    if (scan.architecture && scan.architecture.files.length > 0) {
      const suggestions =
        scan.architecture.suggestions && scan.architecture.suggestions.length > 0
          ? scan.architecture.suggestions
          : generateArchitectureSuggestions({
              files: scan.architecture.files,
              fileEdges: scan.architecture.fileEdges,
              functions: scan.architecture.functions,
              callEdges: scan.architecture.callEdges,
              findings: scan.findings,
              externalPackages: scan.architecture.externalPackages,
            });
      res.json({
        architecture: { ...scan.architecture, suggestions },
        source: 'scan-metadata',
        repoFullName: scan.repoFullName,
        branch: scan.branch,
        commitSha: scan.commitSha,
      });
      return;
    }

    // For older persisted fixture scans (pre-architecture feature), compute fresh graph lazily
    if (scan.repoId === 'fixture_vulnerable_shop') {
      const graph = buildArchitectureGraph(BENCHMARK_FIXTURE_FILES, scan.findings);
      res.json({
        architecture: graph,
        source: 'fixture-analysis',
        repoFullName: scan.repoFullName,
        branch: scan.branch,
        commitSha: scan.commitSha,
      });
      return;
    }

    // For Zero-Pull CI/CD scans without source access, return a clean metadata-only directory/layer map
    const fallback = buildArchitectureFromMetadata(
      scan.fileMetrics,
      scan.findings,
      scan.dependencies,
    );
    res.json({
      architecture: fallback,
      source: 'metadata-only',
      repoFullName: scan.repoFullName,
      branch: scan.branch,
      commitSha: scan.commitSha,
    });
  });

  app.post('/api/scans/:scanId/cancel', (req, res) => {
    const uid = req.authUser!.uid;
    const ok = cancelScanJob(req.params.scanId, uid);
    if (!ok) {
      res.status(400).json({ error: 'Scan is not active or cannot be cancelled.' });
      return;
    }
    addAuditLog('scan.cancelled', req.params.scanId, uid);
    res.json({ cancelled: true });
  });

  // Server-Sent Events (SSE) real-time scan stage progress stream
  app.get('/api/scans/:scanId/progress', (req, res) => {
    const { scanId } = req.params;
    const current = getMergedScanById(scanId, req.authUser!.uid);
    if (!current) {
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const sendPayload = (data: unknown) => {
      res.write(`data: ${JSON.stringify(data)}\n\n`);
    };

    sendPayload({
      id: current.id,
      status: current.status,
      progress: current.progress,
      currentStage: current.currentStage,
      stages: current.stages,
      filesScanned: current.filesScanned,
      durationMs: current.durationMs,
      error: current.error,
      failedStage: current.failedStage,
    });

    if (
      current.status === 'completed' ||
      current.status === 'failed' ||
      current.status === 'cancelled'
    ) {
      res.end();
      return;
    }

    const listener = (payload: { status: string }) => {
      sendPayload(payload);
      if (
        payload.status === 'completed' ||
        payload.status === 'failed' ||
        payload.status === 'cancelled'
      ) {
        scanEventBus.off(`scan:${scanId}`, listener);
        res.end();
      }
    };

    scanEventBus.on(`scan:${scanId}`, listener);
    req.on('close', () => {
      scanEventBus.off(`scan:${scanId}`, listener);
    });
  });

  // ---------------------------------------------------------------------------
  // FINDINGS & FALSE-POSITIVE WORKFLOW
  // ---------------------------------------------------------------------------
  app.get('/api/findings', (req, res) => {
    const uid = req.authUser!.uid;
    const { scanId, repoId, severity, category, status, search } = req.query as Record<
      string,
      string | undefined
    >;

    let findings = scanId
      ? getMergedScanById(scanId, uid)?.findings || []
      : getAllPersistedFindings(uid);

    if (repoId) findings = findings.filter((f) => f.repoId === repoId);
    if (severity && severity !== 'All') findings = findings.filter((f) => f.severity === severity);
    if (category && category !== 'All') findings = findings.filter((f) => f.category === category);
    if (status && status !== 'All') findings = findings.filter((f) => f.status === status);
    if (search?.trim()) {
      const q = search.toLowerCase();
      findings = findings.filter(
        (f) =>
          f.title.toLowerCase().includes(q) ||
          f.filePath.toLowerCase().includes(q) ||
          f.description.toLowerCase().includes(q) ||
          f.vulnerabilityId.toLowerCase().includes(q),
      );
    }

    findings = [...findings].sort((a, b) => b.priorityScore - a.priorityScore);
    res.json({ findings, total: findings.length });
  });

  app.patch('/api/findings/:findingId/status', (req, res) => {
    const uid = req.authUser!.uid;
    const { status, reason } = req.body as { status?: FindingStatus; reason?: string };
    if (!status || !VALID_STATUSES.has(status)) {
      res.status(400).json({ error: 'Invalid finding status.' });
      return;
    }

    updateFindingStatusInMemory(req.params.findingId, status, uid);
    const updated = updatePersistedFindingStatus(req.params.findingId, status, uid, reason);
    if (!updated) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }

    res.json({
      finding: updated.finding,
      updatedScores: updated.updatedScan.scores,
    });
  });

  app.get('/api/false-positives', (req, res) => {
    res.json({ rules: getFalsePositives(req.authUser!.uid) });
  });

  // ---------------------------------------------------------------------------
  // ANALYTICS ENDPOINTS
  // ---------------------------------------------------------------------------
  app.get('/api/analytics/overview', (req, res) => {
    const uid = req.authUser!.uid;
    const scanId = typeof req.query.scanId === 'string' ? req.query.scanId : undefined;
    const scans = getMergedScans(uid).filter((s) => s.status === 'completed');
    const activeScan = scanId ? getMergedScanById(scanId, uid) : scans[0];

    if (!activeScan) {
      res.json({ activeScan: null, history: [], recurringIssues: [] });
      return;
    }

    const recurringMap = new Map<string, { title: string; category: string; count: number; severity: string }>();
    for (const f of activeScan.findings) {
      const existing = recurringMap.get(f.title);
      if (existing) {
        existing.count += 1;
      } else {
        recurringMap.set(f.title, {
          title: f.title,
          category: f.category,
          count: 1,
          severity: f.severity,
        });
      }
    }

    const history = scans
      .filter((s) => s.repoId === activeScan.repoId)
      .slice(0, 12)
      .reverse()
      .map((s) => ({
        scanId: s.id,
        timestamp: s.completedAt || s.startedAt,
        branch: s.branch,
        commitSha: s.commitSha.slice(0, 7),
        overallScore: s.scores.overallScore,
        securityScore: s.scores.securityScore,
        reliabilityScore: s.scores.reliabilityScore,
        performanceScore: s.scores.performanceScore,
        dependencyScore: s.scores.dependencyScore,
        totalFindings: s.findings.length,
      }));

    res.json({
      activeScan,
      history,
      recurringIssues: Array.from(recurringMap.values())
        .sort((a, b) => b.count - a.count)
        .slice(0, 8),
    });
  });

  // ---------------------------------------------------------------------------
  // DOWNLOADABLE REPORTS (PDF, JSON, CSV, HTML)
  // ---------------------------------------------------------------------------
  app.get('/api/reports/:scanId/download', async (req, res) => {
    const scan = getMergedScanById(req.params.scanId, req.authUser!.uid);
    if (!scan) {
      res.status(404).json({ error: 'Scan report not found.' });
      return;
    }

    const format = String(req.query.format || 'json').toLowerCase();
    const safeName = scan.repoFullName.replace(/[^a-zA-Z0-9_-]/g, '_');

    try {
      if (format === 'pdf') {
        const pdfBuffer = await generatePdfReportBuffer(scan);
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="codesentinel_${safeName}_${scan.id}.pdf"`);
        res.send(pdfBuffer);
        return;
      }
      if (format === 'csv') {
        const csv = generateCsvReport(scan);
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="codesentinel_${safeName}_${scan.id}.csv"`);
        res.send(csv);
        return;
      }
      if (format === 'html') {
        const html = generateHtmlReport(scan);
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="codesentinel_${safeName}_${scan.id}.html"`);
        res.send(html);
        return;
      }
      const json = generateJsonReport(scan);
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="codesentinel_${safeName}_${scan.id}.json"`);
      res.send(json);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Report generation failed.',
      });
    }
  });

  // ---------------------------------------------------------------------------
  // ZERO-PULL CI/CD PUSH MODE: TOKENS, WORKFLOWS & SARIF/JSON INGESTION
  // ---------------------------------------------------------------------------
  app.get('/api/cicd/workflow', (req, res) => {
    const repo = typeof req.query.repo === 'string' && req.query.repo.trim()
      ? req.query.repo.trim()
      : 'owner/repository';
    const branch = typeof req.query.branch === 'string' && req.query.branch.trim()
      ? req.query.branch.trim()
      : 'main';
    const endpointUrl =
      process.env.APP_URL?.replace(/\/$/, '') ||
      `${req.protocol}://${req.get('host')}`;

    const yaml = buildZeroPullWorkflowYaml({ repoFullName: repo, branch, endpointUrl });
    const cliSnippet = buildZeroPullCliSnippet({ repoFullName: repo, branch, endpointUrl });
    res.json({ yaml, cliSnippet, endpointUrl });
  });

  app.get('/api/ingest/tokens', (req, res) => {
    res.json({ tokens: listIngestTokens(req.authUser!.uid) });
  });

  app.post('/api/ingest/tokens', (req, res) => {
    const { label, repoScope } = req.body as { label?: string; repoScope?: string };
    const created = createIngestToken(
      label || 'CI/CD Zero-Pull Token',
      req.authUser!.uid,
      repoScope,
    );
    res.status(201).json(created);
  });

  app.delete('/api/ingest/tokens/:tokenId', (req, res) => {
    const removed = revokeIngestToken(req.params.tokenId, req.authUser!.uid);
    if (!removed) {
      res.status(404).json({ error: 'Ingest token not found.' });
      return;
    }
    res.json({ revoked: true });
  });

  // In-App Zero-Pull SARIF/JSON Report Uploader (or 1-click Sample SARIF Simulation)
  app.post('/api/ingest/upload', upload.single('report'), (req, res) => {
    try {
      const uid = req.authUser!.uid;
      const repoFullName = String(req.body?.repoFullName || '').trim() || 'demo-org/zero-pull-payments-api';
      const branch = String(req.body?.branch || 'main').trim();
      const commitSha = String(req.body?.commitSha || '').trim();
      const useSampleSarif = req.body?.useSampleSarif === true || req.body?.useSampleSarif === 'true';

      if (useSampleSarif) {
        const sampleSarif = createSampleZeroPullSarif(repoFullName);
        const result = ingestZeroPullResults(
          {
            repoFullName,
            branch,
            commitSha: commitSha || '9e4c1ab2f801',
            filesScanned: 42,
            languages: ['Python', 'TypeScript'],
            sarif: sampleSarif,
          },
          'sample-ci-push',
          uid,
        );
        res.status(201).json({
          ingested: true,
          scan: result.scan,
          repository: result.repository,
          scanners: result.scanners,
        });
        return;
      }

      const file = req.file;
      if (!file) {
        res.status(400).json({
          error: 'Upload a .sarif or .json scan results file (from Semgrep, Bandit, Gitleaks, Trivy, CodeQL, or OSV-Scanner).',
        });
        return;
      }

      const parsed = JSON.parse(file.buffer.toString('utf8')) as Record<string, unknown>;
      const isRawSarif = Array.isArray(parsed?.runs);
      const payload: IngestResultsPayload = isRawSarif
        ? {
            repoFullName,
            branch,
            commitSha,
            sarif: parsed as unknown as SarifDocument,
          }
        : {
            repoFullName: typeof parsed.repoFullName === 'string' ? parsed.repoFullName : repoFullName,
            branch: typeof parsed.branch === 'string' ? parsed.branch : branch,
            commitSha: typeof parsed.commitSha === 'string' ? parsed.commitSha : commitSha,
            filesScanned: typeof parsed.filesScanned === 'number' ? parsed.filesScanned : undefined,
            sarif: parsed.sarif as SarifDocument | undefined,
            sarifReports: Array.isArray(parsed.sarifReports) ? (parsed.sarifReports as SarifDocument[]) : undefined,
            findings: Array.isArray(parsed.findings) ? (parsed.findings as IngestResultsPayload['findings']) : undefined,
          };

      const result = ingestZeroPullResults(payload, `upload:${file.originalname}`, uid);
      res.status(201).json({
        ingested: true,
        scan: result.scan,
        repository: result.repository,
        scanners: result.scanners,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Invalid SARIF or JSON report file.',
      });
    }
  });

  // ---------------------------------------------------------------------------
  // 100% FREE GEMINI AI ENDPOINTS
  // ---------------------------------------------------------------------------

  // 1. Ultra-low-latency quick triage (gemini-3.1-flash-lite)
  app.post('/api/ai/quick-triage', async (req, res) => {
    try {
      const { title, severity, filePath, codeSnippet, description, question } = req.body as {
        title?: string;
        severity?: string;
        filePath?: string;
        codeSnippet?: string;
        description?: string;
        question?: string;
      };
      if (!title) {
        res.status(400).json({ error: 'Finding title is required.' });
        return;
      }
      const result = await quickTriageWithFlashLite({
        title,
        severity: severity || 'Medium',
        filePath: filePath || 'unknown',
        codeSnippet: codeSnippet || description || title,
        question,
      });
      res.json(result);
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // 2. Multi-turn Security Architect Chatbot (gemini-4-hydrogen & gemini-3.1-flash-lite)
  app.post('/api/ai/chat', async (req, res) => {
    try {
      const { model, history, message, scanId } = req.body as {
        model?: string;
        history?: { role: 'user' | 'model'; text: string; timestamp: string }[];
        message?: string;
        scanId?: string;
      };
      if (!message?.trim()) {
        res.status(400).json({ error: 'Message is required.' });
        return;
      }

      let scanContextSummary = '';
      const uid = req.authUser!.uid;
      const activeScan = scanId ? getMergedScanById(scanId, uid) : getMergedScans(uid)[0];
      if (activeScan) {
        const topList = activeScan.findings
          .slice(0, 12)
          .map(
            (f) =>
              `- [${f.severity}] ${f.title} (${f.filePath}:${f.startLine}, ${f.category}, status=${f.status}, id=${f.vulnerabilityId})`,
          )
          .join('\n');
        scanContextSummary = `Repo: ${activeScan.repoFullName} (branch: ${activeScan.branch}, commit: ${activeScan.commitSha.slice(0, 8)})\nScores: Overall ${activeScan.scores.overallScore}/100, Security ${activeScan.scores.securityScore}, Reliability ${activeScan.scores.reliabilityScore}, Performance ${activeScan.scores.performanceScore}, Dependency ${activeScan.scores.dependencyScore}\nTop Findings:\n${topList}`;
      }

      const result = await runSecurityChat({
        model: model || 'gemini-4-hydrogen',
        history: Array.isArray(history) ? history : [],
        message: message.trim(),
        scanContextSummary,
      });
      res.json(result);
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // 3. Document & File Security Audit (gemini-4-hydrogen: PDF, DOCX, XLSX, PPTX)
  app.get('/api/ai/documents', (req, res) => {
    res.json({ documents: getAuditDocuments(req.authUser!.uid) });
  });

  app.delete('/api/ai/documents/:docId', (req, res) => {
    const deleted = deleteAuditDocument(req.params.docId, req.authUser!.uid);
    if (!deleted) {
      res.status(404).json({ error: 'Document not found.' });
      return;
    }
    res.json({ deleted: true });
  });

  app.post('/api/ai/analyze-document', upload.single('file'), async (req, res) => {
    try {
      const uid = req.authUser!.uid;
      const file = req.file;
      const question = typeof req.body?.question === 'string' ? req.body.question : undefined;
      if (!file) {
        res.status(400).json({ error: 'Please upload a PDF, DOCX, XLSX, PPTX, or text document.' });
        return;
      }
      if (!SUPPORTED_DOC_MIMES.has(file.mimetype)) {
        res.status(400).json({
          error: `Unsupported file type (${file.mimetype}). Supported formats: PDF, DOCX, XLSX, PPTX, TXT, MD.`,
        });
        return;
      }

      const result = await analyzeUploadedDocument({
        fileName: file.originalname,
        mimeType: file.mimetype,
        base64Data: file.buffer.toString('base64'),
        sizeBytes: file.size,
        question,
      });

      saveAuditDocument(result.audit, uid);
      addAuditLog('document.analyzed', file.originalname, uid);
      res.json(result);
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // 4. Smart Semantic Search & Match (gemini-embedding-2 cosine similarity)
  app.post('/api/ai/semantic-search', async (req, res) => {
    try {
      const uid = req.authUser!.uid;
      const { query, scanId } = req.body as { query?: string; scanId?: string };
      if (!query?.trim()) {
        res.status(400).json({ error: 'Search query is required.' });
        return;
      }

      const activeScan = scanId ? getMergedScanById(scanId, uid) : getMergedScans(uid)[0];
      const candidates: {
        id: string;
        type: 'finding' | 'file' | 'document';
        title: string;
        subtitle: string;
        snippet: string;
        textToEmbed: string;
        severity?: ReturnType<typeof getAllPersistedFindings>[number]['severity'];
        filePath?: string;
      }[] = [];

      if (activeScan) {
        for (const f of activeScan.findings.slice(0, 28)) {
          candidates.push({
            id: f.id,
            type: 'finding',
            title: f.title,
            subtitle: `${f.category} · ${f.filePath}:${f.startLine} · ${f.scannerName}`,
            snippet: f.description,
            textToEmbed: `${f.title}\n${f.category}\n${f.description}\n${f.potentialImpact}\n${f.recommendedSolution}\n${f.filePath}`,
            severity: f.severity,
            filePath: f.filePath,
          });
        }
      }

      for (const doc of getAuditDocuments(uid).slice(0, 5)) {
        candidates.push({
          id: doc.id,
          type: 'document',
          title: doc.fileName,
          subtitle: `Audited Document · ${doc.riskCount} high/critical risks`,
          snippet: doc.summary.slice(0, 240),
          textToEmbed: `${doc.fileName}\n${doc.summary}\n${doc.extractedControls.join('\n')}`,
        });
      }

      if (candidates.length === 0) {
        res.json({ matches: [], note: 'Run a repository scan or upload a document first to index items for semantic search.' });
        return;
      }

      const matches = await semanticSearchWithEmbeddings({
        query: query.trim(),
        candidates,
      });

      res.json({ matches, indexedCount: candidates.length });
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // 5. 100% Free Web-Grounded Security Research (gemini-4-hydrogen + Google Search Grounding)
  app.post('/api/ai/research', async (req, res) => {
    try {
      const uid = req.authUser!.uid;
      const { topic } = req.body as { topic?: string };
      if (!topic?.trim()) {
        res.status(400).json({ error: 'Research topic is required.' });
        return;
      }
      const result = await runFreeWebGroundedResearch(topic.trim());
      addAuditLog('research.executed', topic.trim().slice(0, 80), uid);
      res.json(result);
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/audit-logs', (req, res) => {
    res.json({ logs: getAuditLogs(req.authUser!.uid) });
  });

  // ---------------------------------------------------------------------------
  // VITE DEV MIDDLEWARE / STATIC PROD SERVING
  // ---------------------------------------------------------------------------
  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProd || !fs.existsSync(distDir)) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CodeSentinel AI server running on http://0.0.0.0:${PORT}`);
  });
}

bootstrap().catch((err) => {
  console.error('Failed to start CodeSentinel AI server:', err);
  process.exit(1);
});
