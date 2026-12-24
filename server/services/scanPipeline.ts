import crypto from 'crypto';
import { EventEmitter } from 'events';
import {
  FileMetric,
  RepoFile,
  RepositoryInfo,
  ScanJobResult,
  ScanMode,
  ScanStageState,
  UnifiedFinding,
} from '../../shared/types.ts';
import { fetchRepositoryFiles } from './githubService.ts';
import { runSecurityScanner } from '../scanners/securityScanner.ts';
import { runSecretsScanner } from '../scanners/secretsScanner.ts';
import { runQualityScanner } from '../scanners/qualityScanner.ts';
import { runPerformanceScanner } from '../scanners/performanceScanner.ts';
import { runDependencyScanner } from '../scanners/dependencyScanner.ts';
import { calculateDeterministicScores } from './scoringService.ts';
import { buildArchitectureGraph } from './architectureAnalyzer.ts';
import { enrichFindingsWithGemini } from '../ai/geminiService.ts';
import { addAuditLog, upsertPersistedScan } from './storeService.ts';

const STAGE_NAMES = [
  'Repository validation',
  'Repository retrieval',
  'File discovery',
  'Language detection',
  'Dependency discovery & OSV lookup',
  'Security vulnerability scanning',
  'Secrets detection',
  'Code quality & complexity scanning',
  'Performance & latency analysis',
  'AI-assisted review & remediation',
  'Finding normalization & risk scoring',
  'Report indexing & finalization',
];

const scanJobs = new Map<string, ScanJobResult>();
const cancelledScans = new Set<string>();
export const scanEventBus = new EventEmitter();
scanEventBus.setMaxListeners(100);

export function listScanJobs(ownerUid: string): ScanJobResult[] {
  return Array.from(scanJobs.values())
    .filter((job) => job.ownerUid === ownerUid)
    .sort((a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime());
}

export function getScanJob(scanId: string, ownerUid: string): ScanJobResult | undefined {
  const job = scanJobs.get(scanId);
  if (!job || job.ownerUid !== ownerUid) return undefined;
  return job;
}

export function cancelScanJob(scanId: string, ownerUid: string): boolean {
  const job = scanJobs.get(scanId);
  if (!job || job.ownerUid !== ownerUid || (job.status !== 'running' && job.status !== 'queued')) {
    return false;
  }
  cancelledScans.add(scanId);
  job.status = 'cancelled';
  job.completedAt = new Date().toISOString();
  job.durationMs = Date.now() - new Date(job.startedAt).getTime();
  upsertPersistedScan(job, ownerUid);
  emitProgress(job);
  return true;
}

export function updateFindingStatusInMemory(
  findingId: string,
  status: UnifiedFinding['status'],
  ownerUid: string,
): UnifiedFinding | null {
  for (const job of scanJobs.values()) {
    if (job.ownerUid !== ownerUid) continue;
    const idx = job.findings.findIndex((f) => f.id === findingId);
    if (idx !== -1) {
      job.findings[idx] = { ...job.findings[idx], status, ownerUid };
      job.scores = calculateDeterministicScores(job.findings);
      return job.findings[idx];
    }
  }
  return null;
}

function emitProgress(job: ScanJobResult) {
  scanEventBus.emit(`scan:${job.id}`, {
    id: job.id,
    status: job.status,
    progress: job.progress,
    currentStage: job.currentStage,
    stages: job.stages,
    filesScanned: job.filesScanned,
    durationMs: Date.now() - new Date(job.startedAt).getTime(),
    error: job.error,
    failedStage: job.failedStage,
  });
}

function createInitialStages(): ScanStageState[] {
  return STAGE_NAMES.map((name, idx) => ({
    stageNumber: idx + 1,
    name,
    status: 'pending',
  }));
}

export function startScanPipeline(params: {
  repo: RepositoryInfo;
  branch: string;
  commitSha?: string;
  scanMode: ScanMode;
  prNumber?: number;
  baseCommitSha?: string;
  aiEnabled: boolean;
  suppressedFingerprints?: string[];
  ownerUid: string;
}): ScanJobResult {
  const scanId = `scan_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
  const job: ScanJobResult = {
    id: scanId,
    repoId: params.repo.id,
    repoFullName: params.repo.fullName,
    branch: params.branch || params.repo.selectedBranch || params.repo.defaultBranch,
    commitSha: params.commitSha || params.repo.latestCommitSha,
    scanMode: params.scanMode,
    prNumber: params.prNumber,
    baseCommitSha: params.baseCommitSha,
    aiEnabled: params.aiEnabled,
    status: 'queued',
    progress: 0,
    currentStage: STAGE_NAMES[0],
    stages: createInitialStages(),
    startedAt: new Date().toISOString(),
    durationMs: 0,
    filesScanned: 0,
    scores: {
      overallScore: 100,
      securityScore: 100,
      reliabilityScore: 100,
      performanceScore: 100,
      dependencyScore: 100,
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 0,
      infoCount: 0,
      methodologyNote: '',
    },
    findings: [],
    dependencies: [],
    fileMetrics: [],
    ownerUid: params.ownerUid,
  };

  scanJobs.set(scanId, job);
  upsertPersistedScan(job, params.ownerUid);
  void executePipeline(job, params.repo, new Set(params.suppressedFingerprints || []));
  return job;
}

async function executePipeline(
  job: ScanJobResult,
  repo: RepositoryInfo,
  suppressedFingerprints: Set<string>,
): Promise<void> {
  const runStage = async <T>(index: number, fn: () => Promise<T>): Promise<T> => {
    if (cancelledScans.has(job.id)) {
      throw new Error('SCAN_CANCELLED');
    }
    const stage = job.stages[index];
    stage.status = 'running';
    job.currentStage = stage.name;
    job.progress = Math.round((index / STAGE_NAMES.length) * 100);
    emitProgress(job);

    const t0 = Date.now();
    try {
      const res = await fn();
      stage.status = 'completed';
      stage.durationMs = Date.now() - t0;
      job.progress = Math.round(((index + 1) / STAGE_NAMES.length) * 100);
      emitProgress(job);
      return res;
    } catch (err) {
      stage.status = 'failed';
      stage.durationMs = Date.now() - t0;
      stage.detail = err instanceof Error ? err.message : String(err);
      job.failedStage = stage.name;
      throw err;
    }
  };

  job.status = 'running';
  emitProgress(job);

  let files: RepoFile[] = [];

  try {
    await runStage(0, async () => {
      if (!repo.fullName || !job.branch) {
        throw new Error('Invalid repository or branch configuration.');
      }
      job.stages[0].detail = `Validated ${repo.fullName} @ ${job.branch} (${job.scanMode} mode)`;
    });

    const retrieved = await runStage(1, async () => {
      const res = await fetchRepositoryFiles({
        repo,
        branch: job.branch,
        commitSha: job.commitSha,
        scanMode: job.scanMode === 'incremental' || job.scanMode === 'pr' ? job.scanMode : 'full',
        baseCommitSha: job.baseCommitSha,
        prNumber: job.prNumber,
      });
      job.commitSha = res.resolvedCommitSha;
      job.filesScanned = res.files.length;
      job.stages[1].detail = `Loaded ${res.files.length} files transiently in memory (commit ${res.resolvedCommitSha.slice(0, 8)})`;
      return res;
    });

    files = retrieved.files;
    const ctx = {
      repoId: repo.id,
      repoFullName: repo.fullName,
      scanId: job.id,
      branch: job.branch,
      commitSha: job.commitSha,
    };

    await runStage(2, async () => {
      job.stages[2].detail = `${files.length} scannable files selected from ${retrieved.totalDiscovered} discovered`;
    });

    await runStage(3, async () => {
      const langs = Array.from(new Set(files.map((f) => f.language)));
      job.stages[3].detail = `Detected: ${langs.join(', ') || 'None'}`;
    });

    const depResult = await runStage(4, async () => {
      const res = await runDependencyScanner(files, ctx);
      job.dependencies = res.dependencies;
      job.stages[4].detail = `Audited ${res.dependencies.length} packages via OSV.dev (${res.findings.length} advisories)`;
      return res;
    });

    const secFindings = await runStage(5, async () => {
      const res = runSecurityScanner(files, ctx);
      job.stages[5].detail = `Found ${res.length} static security issues`;
      return res;
    });

    const secretFindings = await runStage(6, async () => {
      const res = runSecretsScanner(files, ctx);
      job.stages[6].detail = `Found ${res.length} exposed credential/secret patterns`;
      return res;
    });

    const qualResult = await runStage(7, async () => {
      const res = runQualityScanner(files, ctx);
      job.stages[7].detail = `Analyzed ${res.metrics.length} files (${res.findings.length} quality issues)`;
      return res;
    });

    const perfFindings = await runStage(8, async () => {
      const res = runPerformanceScanner(files, ctx);
      job.stages[8].detail = `Identified ${res.length} static performance bottlenecks`;
      return res;
    });

    let unified: UnifiedFinding[] = [
      ...secFindings,
      ...secretFindings,
      ...qualResult.findings,
      ...perfFindings,
      ...depResult.findings,
    ].map((f) => ({
      ...f,
      status: suppressedFingerprints.has(f.fingerprint) ? 'False Positive' : f.status,
      createdAt: new Date().toISOString(),
    }));

    calculateDeterministicScores(unified);

    if (job.aiEnabled) {
      await runStage(9, async () => {
        try {
          unified = await enrichFindingsWithGemini(unified, files);
          job.stages[9].detail = 'Enriched top findings with Gemini 4 Hydrogen remediation & impact analysis';
        } catch (aiErr) {
          job.stages[9].detail = `Static findings preserved; AI review skipped: ${
            aiErr instanceof Error ? aiErr.message : String(aiErr)
          }`;
        }
      });
    } else {
      job.stages[9].status = 'skipped';
      job.stages[9].detail = 'Static-only mode enabled (source code not sent to external AI)';
      job.progress = Math.round((10 / STAGE_NAMES.length) * 100);
      emitProgress(job);
    }

    await runStage(10, async () => {
      const deduped = new Map<string, UnifiedFinding>();
      for (const f of unified) {
        if (!deduped.has(f.fingerprint)) {
          // Zero-code-retention: strip raw source snippets before storing results in memory or on disk
          deduped.set(f.fingerprint, { ...f, codeSnippet: '' });
        }
      }
      job.findings = Array.from(deduped.values()).sort((a, b) => b.priorityScore - a.priorityScore);
      job.scores = calculateDeterministicScores(job.findings);

      const metricMap = new Map<string, FileMetric>(
        qualResult.metrics.map((m) => [m.filePath, { ...m }]),
      );
      for (const f of job.findings) {
        const m = metricMap.get(f.filePath) || {
          filePath: f.filePath,
          language: 'Manifest',
          linesOfCode: 10,
          cyclomaticComplexity: 1,
          securityIssues: 0,
          qualityIssues: 0,
          performanceIssues: 0,
          totalIssues: 0,
        };
        if (f.category === 'Security' || f.category === 'Secrets' || f.category === 'Dependency') {
          m.securityIssues += 1;
        } else if (f.category === 'Performance') {
          m.performanceIssues += 1;
        }
        m.totalIssues = m.securityIssues + m.qualityIssues + m.performanceIssues;
        metricMap.set(f.filePath, m);
      }
      job.fileMetrics = Array.from(metricMap.values()).sort((a, b) => b.totalIssues - a.totalIssues);
      // Extract project layout, file imports, and function call graph (metadata only — zero code saved)
      job.architecture = buildArchitectureGraph(files, job.findings);
      job.stages[10].detail = `Health Score ${job.scores.overallScore}/100 · Mapped ${job.architecture.totalFiles} files & ${job.architecture.totalFunctions} functions`;
    });

    await runStage(11, async () => {
      job.status = 'completed';
      job.completedAt = new Date().toISOString();
      job.durationMs = Date.now() - new Date(job.startedAt).getTime();
      job.stages[11].detail = `Completed in ${(job.durationMs / 1000).toFixed(1)}s (source files discarded)`;
      upsertPersistedScan(job, job.ownerUid || '');
      addAuditLog('scan.completed', `${job.repoFullName} score=${job.scores.overallScore}`, job.ownerUid || '');
    });

    emitProgress(job);
  } catch (err) {
    if (err instanceof Error && err.message === 'SCAN_CANCELLED') {
      job.status = 'cancelled';
    } else {
      job.status = 'failed';
      job.error = err instanceof Error ? err.message : String(err);
    }
    job.completedAt = new Date().toISOString();
    job.durationMs = Date.now() - new Date(job.startedAt).getTime();
    upsertPersistedScan(job, job.ownerUid || '');
    emitProgress(job);
  } finally {
    // Release transient source-file contents immediately after scan finishes/fails/cancels
    for (const file of files) {
      file.content = '';
    }
    files.length = 0;
  }
}
