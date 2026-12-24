import crypto from 'crypto';
import {
  ArchitectureGraph,
  ConfidenceLevel,
  DependencyInfo,
  FileMetric,
  FindingCategory,
  RepositoryInfo,
  ScanJobResult,
  SeverityLevel,
  UnifiedFinding,
} from '../../shared/types.ts';
import { calculateDeterministicScores } from './scoringService.ts';
import { buildArchitectureFromMetadata } from './architectureAnalyzer.ts';
import {
  addAuditLog,
  getFalsePositiveFingerprints,
  getPersistedRepos,
  upsertPersistedRepo,
  upsertPersistedScan,
} from './storeService.ts';
import { registerRepoInSession } from './githubService.ts';

interface SarifRule {
  id?: string;
  name?: string;
  shortDescription?: { text?: string };
  fullDescription?: { text?: string };
  help?: { text?: string; markdown?: string };
  helpUri?: string;
  defaultConfiguration?: { level?: string };
  properties?: {
    'security-severity'?: string | number;
    tags?: string[];
    precision?: string;
    category?: string;
  };
}

interface SarifResult {
  ruleId?: string;
  level?: string;
  message?: { text?: string; markdown?: string };
  locations?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: {
        startLine?: number;
        endLine?: number;
        // Explicitly ignored/stripped under zero-code-retention
        snippet?: { text?: string };
      };
    };
  }[];
  partialFingerprints?: Record<string, string>;
  properties?: {
    severity?: string;
    category?: string;
    recommendation?: string;
    impact?: string;
    cwe?: string;
    cve?: string;
  };
}

interface SarifRun {
  tool?: {
    driver?: {
      name?: string;
      version?: string;
      rules?: SarifRule[];
    };
  };
  results?: SarifResult[];
}

export interface SarifDocument {
  version?: string;
  $schema?: string;
  runs?: SarifRun[];
}

export interface CustomFindingInput {
  title?: string;
  description?: string;
  severity?: string;
  category?: string;
  confidence?: string;
  filePath?: string;
  startLine?: number;
  endLine?: number;
  scannerName?: string;
  vulnerabilityId?: string;
  potentialImpact?: string;
  recommendedSolution?: string;
  suggestedCode?: string;
  referenceUrl?: string;
}

export interface IngestResultsPayload {
  repoFullName: string;
  branch?: string;
  commitSha?: string;
  repoUrl?: string;
  languages?: string[];
  filesScanned?: number;
  sarif?: SarifDocument;
  sarifReports?: SarifDocument[];
  findings?: CustomFindingInput[];
  dependencies?: DependencyInfo[];
  architecture?: ArchitectureGraph;
}

const MAX_FINDINGS_PER_PUSH = 500;

function sanitizeRepoFullName(input: string): { owner: string; name: string; fullName: string } {
  const cleaned = input
    .trim()
    .replace(/^https?:\/\/(www\.)?(github|gitlab|bitbucket)\.(com|org)\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');

  const parts = cleaned.split('/').filter(Boolean);
  const rawOwner = parts.length >= 2 ? parts[0] : 'local-ci';
  const rawName = parts.length >= 2 ? parts[1] : parts[0] || 'scanned-repository';

  const owner = rawOwner.replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 64) || 'local-ci';
  const name = rawName.replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 80) || 'scanned-repository';
  return { owner, name, fullName: `${owner}/${name}` };
}

function sanitizeFilePath(rawUri: string | undefined): string {
  if (!rawUri || typeof rawUri !== 'string') return 'unknown';
  const stripped = rawUri
    .replace(/^file:\/\//i, '')
    .replace(/\\/g, '/')
    .replace(/^\/+/, '');
  const safeSegments = stripped
    .split('/')
    .filter((seg) => seg && seg !== '.' && seg !== '..')
    .map((seg) => seg.slice(0, 120));
  return safeSegments.join('/').slice(0, 260) || 'unknown';
}

function clampText(val: unknown, maxLen: number, fallback = ''): string {
  if (typeof val !== 'string') return fallback;
  return val.trim().slice(0, maxLen) || fallback;
}

function mapSeverity(
  level?: string,
  securitySeverity?: string | number,
  explicitSeverity?: string,
): SeverityLevel {
  const exp = (explicitSeverity || '').toLowerCase();
  if (exp === 'critical') return 'Critical';
  if (exp === 'high') return 'High';
  if (exp === 'medium' || exp === 'moderate') return 'Medium';
  if (exp === 'low') return 'Low';
  if (exp === 'informational' || exp === 'info') return 'Informational';

  const cvss = Number(securitySeverity);
  if (!Number.isNaN(cvss) && cvss > 0) {
    if (cvss >= 9.0) return 'Critical';
    if (cvss >= 7.0) return 'High';
    if (cvss >= 4.0) return 'Medium';
    if (cvss >= 1.0) return 'Low';
    return 'Informational';
  }

  const lvl = (level || '').toLowerCase();
  if (lvl === 'error') return 'High';
  if (lvl === 'warning') return 'Medium';
  if (lvl === 'note') return 'Low';
  return 'Informational';
}

function mapCategory(
  scannerName: string,
  ruleId: string,
  tags: string[],
  explicitCategory?: string,
): FindingCategory {
  const exp = (explicitCategory || '').toLowerCase();
  if (exp === 'secrets' || exp === 'secret') return 'Secrets';
  if (exp === 'dependency' || exp === 'dependencies') return 'Dependency';
  if (exp === 'performance') return 'Performance';
  if (exp === 'code quality' || exp === 'quality' || exp === 'reliability') return 'Code Quality';
  if (exp === 'security') return 'Security';

  const combined = `${scannerName} ${ruleId} ${tags.join(' ')}`.toLowerCase();
  if (/gitleaks|trufflehog|secret|credential|api[-_ ]?key|token|private[-_ ]?key/.test(combined)) {
    return 'Secrets';
  }
  if (/osv|trivy|pip-audit|npm-audit|depend|cve-|ghsa-|sca|vuln-pkg/.test(combined)) {
    return 'Dependency';
  }
  if (/perf|latency|n\+1|complexity|slow|blocking|memory-leak/.test(combined)) {
    return 'Performance';
  }
  if (/eslint|pylint|ruff|quality|maintain|reliability|dead-code|unused|exception/.test(combined)) {
    return 'Code Quality';
  }
  return 'Security';
}

function mapConfidence(precision?: string, explicit?: string): ConfidenceLevel {
  const raw = (explicit || precision || '').toLowerCase();
  if (raw === 'very-high' || raw === 'high') return 'High';
  if (raw === 'low') return 'Low';
  return 'Medium';
}

function computePriority(severity: SeverityLevel, confidence: ConfidenceLevel, category: FindingCategory): number {
  const sevBase: Record<SeverityLevel, number> = {
    Critical: 92,
    High: 76,
    Medium: 54,
    Low: 30,
    Informational: 14,
  };
  const confDelta: Record<ConfidenceLevel, number> = { High: 6, Medium: 0, Low: -8 };
  const catDelta: Record<FindingCategory, number> = {
    Secrets: 6,
    Security: 4,
    Dependency: 2,
    Performance: 0,
    'Code Quality': -2,
  };
  return Math.max(5, Math.min(100, sevBase[severity] + confDelta[confidence] + catDelta[category]));
}

function inferLanguageFromPath(filePath: string): string {
  const ext = filePath.split('.').pop()?.toLowerCase() || '';
  const map: Record<string, string> = {
    py: 'Python',
    ts: 'TypeScript',
    tsx: 'TypeScript',
    js: 'JavaScript',
    jsx: 'JavaScript',
    go: 'Go',
    rs: 'Rust',
    java: 'Java',
    rb: 'Ruby',
    php: 'PHP',
    cs: 'C#',
    cpp: 'C++',
    c: 'C',
    yml: 'YAML',
    yaml: 'YAML',
    json: 'JSON',
    tf: 'Terraform',
  };
  return map[ext] || 'Manifest';
}

function extractFindingsFromSarif(
  doc: SarifDocument,
  ctx: { repoId: string; repoFullName: string; scanId: string; branch: string; commitSha: string },
): { findings: UnifiedFinding[]; scanners: string[] } {
  const findings: UnifiedFinding[] = [];
  const scanners = new Set<string>();

  const runs = Array.isArray(doc.runs) ? doc.runs : [];
  for (const run of runs) {
    const driver = run.tool?.driver;
    const scannerName = clampText(driver?.name, 60, 'External CI Scanner');
    scanners.add(scannerName);

    const ruleMap = new Map<string, SarifRule>();
    if (Array.isArray(driver?.rules)) {
      for (const r of driver.rules) {
        if (r.id) ruleMap.set(r.id, r);
      }
    }

    const results = Array.isArray(run.results) ? run.results : [];
    for (const res of results) {
      if (findings.length >= MAX_FINDINGS_PER_PUSH) break;
      const ruleId = clampText(res.ruleId, 100, 'CI-RULE');
      const rule = ruleMap.get(ruleId);
      const tags = Array.isArray(rule?.properties?.tags) ? rule.properties.tags : [];

      const phys = res.locations?.[0]?.physicalLocation;
      const filePath = sanitizeFilePath(phys?.artifactLocation?.uri);
      const startLine = Math.max(1, Number(phys?.region?.startLine) || 1);
      const endLine = Math.max(startLine, Number(phys?.region?.endLine) || startLine);

      const severity = mapSeverity(
        res.level || rule?.defaultConfiguration?.level,
        rule?.properties?.['security-severity'],
        res.properties?.severity,
      );
      const category = mapCategory(scannerName, ruleId, tags, res.properties?.category || rule?.properties?.category);
      const confidence = mapConfidence(rule?.properties?.precision);

      const title = clampText(
        rule?.shortDescription?.text || rule?.name || res.message?.text?.split('\n')[0] || ruleId,
        140,
        ruleId,
      );
      const description = clampText(
        res.message?.text || rule?.fullDescription?.text || rule?.shortDescription?.text,
        800,
        `Detected by ${scannerName} (${ruleId}) inside isolated CI runner.`,
      );
      const recommendedSolution = clampText(
        res.properties?.recommendation || rule?.help?.text,
        600,
        `Review ${filePath} around line ${startLine} and remediate ${ruleId} according to ${scannerName} guidance.`,
      );
      const potentialImpact = clampText(
        res.properties?.impact,
        400,
        severity === 'Critical' || severity === 'High'
          ? 'High likelihood of exploitable security or reliability impact if deployed.'
          : 'Potential maintainability, security posture, or runtime efficiency risk.',
      );

      const vulnId = clampText(
        res.properties?.cve || res.properties?.cwe || tags.find((t) => /^(CWE|CVE|GHSA|OWASP)/i.test(t)) || ruleId,
        80,
        ruleId,
      );

      const fingerprint = crypto
        .createHash('sha256')
        .update(`${ctx.repoId}|${scannerName}|${ruleId}|${filePath}|${startLine}`)
        .digest('hex')
        .slice(0, 20);

      findings.push({
        id: `ci_${crypto.randomBytes(4).toString('hex')}`,
        fingerprint,
        category,
        title,
        description,
        severity,
        confidence,
        status: 'Open',
        repoId: ctx.repoId,
        repoFullName: ctx.repoFullName,
        scanId: ctx.scanId,
        branch: ctx.branch,
        commitSha: ctx.commitSha,
        filePath,
        startLine,
        endLine,
        // ZERO-CODE-RETENTION: raw source snippets are strictly stripped even if present in SARIF
        codeSnippet: '',
        detectionMethod: category === 'Dependency' ? 'osv-advisory' : 'static',
        scannerName: `${scannerName} (CI Zero-Pull)`,
        vulnerabilityId: vulnId,
        potentialImpact,
        recommendedSolution,
        suggestedCode: '',
        referenceUrl: clampText(rule?.helpUri, 300, ''),
        priorityScore: computePriority(severity, confidence, category),
        createdAt: new Date().toISOString(),
      });
    }
  }

  return { findings, scanners: Array.from(scanners) };
}

function extractFindingsFromCustomList(
  list: CustomFindingInput[],
  ctx: { repoId: string; repoFullName: string; scanId: string; branch: string; commitSha: string },
): { findings: UnifiedFinding[]; scanners: string[] } {
  const findings: UnifiedFinding[] = [];
  const scanners = new Set<string>();

  for (const item of list.slice(0, MAX_FINDINGS_PER_PUSH)) {
    const scannerName = clampText(item.scannerName, 60, 'CI Push Scanner');
    scanners.add(scannerName);
    const filePath = sanitizeFilePath(item.filePath);
    const startLine = Math.max(1, Number(item.startLine) || 1);
    const endLine = Math.max(startLine, Number(item.endLine) || startLine);
    const severity = mapSeverity(undefined, undefined, item.severity);
    const category = mapCategory(scannerName, item.vulnerabilityId || item.title || '', [], item.category);
    const confidence = mapConfidence(undefined, item.confidence);
    const title = clampText(item.title, 140, 'CI Finding');
    const vulnId = clampText(item.vulnerabilityId, 80, 'CI-FINDING');

    const fingerprint = crypto
      .createHash('sha256')
      .update(`${ctx.repoId}|${scannerName}|${vulnId}|${filePath}|${startLine}`)
      .digest('hex')
      .slice(0, 20);

    findings.push({
      id: `ci_${crypto.randomBytes(4).toString('hex')}`,
      fingerprint,
      category,
      title,
      description: clampText(item.description, 800, title),
      severity,
      confidence,
      status: 'Open',
      repoId: ctx.repoId,
      repoFullName: ctx.repoFullName,
      scanId: ctx.scanId,
      branch: ctx.branch,
      commitSha: ctx.commitSha,
      filePath,
      startLine,
      endLine,
      codeSnippet: '',
      detectionMethod: category === 'Dependency' ? 'osv-advisory' : 'static',
      scannerName: `${scannerName} (CI Zero-Pull)`,
      vulnerabilityId: vulnId,
      potentialImpact: clampText(
        item.potentialImpact,
        400,
        'Reported by external CI/CD static analyzer without transferring source code.',
      ),
      recommendedSolution: clampText(
        item.recommendedSolution,
        600,
        `Inspect ${filePath}:${startLine} in your repository and apply the recommended security fix.`,
      ),
      suggestedCode: clampText(item.suggestedCode, 1000, ''),
      referenceUrl: clampText(item.referenceUrl, 300, ''),
      priorityScore: computePriority(severity, confidence, category),
      createdAt: new Date().toISOString(),
    });
  }

  return { findings, scanners: Array.from(scanners) };
}

export function ingestZeroPullResults(
  payload: IngestResultsPayload,
  sourceLabel: string,
  ownerUid: string,
): { scan: ScanJobResult; repository: RepositoryInfo; scanners: string[] } {
  const { owner, name, fullName } = sanitizeRepoFullName(payload.repoFullName);
  const branch = clampText(payload.branch, 100, 'main');
  const commitSha = clampText(payload.commitSha, 64, crypto.randomBytes(6).toString('hex'));

  const existingRepo = getPersistedRepos(ownerUid).find(
    (r) => r.ownerUid === ownerUid && r.fullName.toLowerCase() === fullName.toLowerCase(),
  );
  const uidTag = crypto.createHash('sha256').update(ownerUid).digest('hex').slice(0, 8);
  const repoId =
    existingRepo?.id ||
    `ci_${uidTag}_${owner.toLowerCase()}_${name.toLowerCase()}`.replace(/[^a-z0-9_-]/g, '_');

  const scanId = `push_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
  const ctx = { repoId, repoFullName: fullName, scanId, branch, commitSha };

  const rawFindings: UnifiedFinding[] = [];
  const scannersUsed = new Set<string>();

  if (payload.sarif) {
    const out = extractFindingsFromSarif(payload.sarif, ctx);
    rawFindings.push(...out.findings);
    out.scanners.forEach((s) => scannersUsed.add(s));
  }
  if (Array.isArray(payload.sarifReports)) {
    for (const report of payload.sarifReports.slice(0, 10)) {
      const out = extractFindingsFromSarif(report, ctx);
      rawFindings.push(...out.findings);
      out.scanners.forEach((s) => scannersUsed.add(s));
    }
  }
  if (Array.isArray(payload.findings)) {
    const out = extractFindingsFromCustomList(payload.findings, ctx);
    rawFindings.push(...out.findings);
    out.scanners.forEach((s) => scannersUsed.add(s));
  }

  // Respect existing False Positive suppressions & deduplicate by fingerprint
  const suppressed = new Set(getFalsePositiveFingerprints(repoId, ownerUid));
  const deduped = new Map<string, UnifiedFinding>();
  for (const f of rawFindings) {
    if (!deduped.has(f.fingerprint)) {
      deduped.set(f.fingerprint, {
        ...f,
        codeSnippet: '',
        status: suppressed.has(f.fingerprint) ? 'False Positive' : f.status,
        ownerUid,
      });
    }
  }
  const findings = Array.from(deduped.values()).sort((a, b) => b.priorityScore - a.priorityScore);
  const scores = calculateDeterministicScores(findings);

  // Build file-level metrics from finding locations only (no source code needed)
  const metricMap = new Map<string, FileMetric>();
  const detectedLanguages = new Set<string>(Array.isArray(payload.languages) ? payload.languages : []);
  for (const f of findings) {
    const lang = inferLanguageFromPath(f.filePath);
    if (lang !== 'Manifest') detectedLanguages.add(lang);
    const m = metricMap.get(f.filePath) || {
      filePath: f.filePath,
      language: lang,
      linesOfCode: 0,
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
    } else {
      m.qualityIssues += 1;
    }
    m.totalIssues = m.securityIssues + m.qualityIssues + m.performanceIssues;
    metricMap.set(f.filePath, m);
  }
  const fileMetrics = Array.from(metricMap.values()).sort((a, b) => b.totalIssues - a.totalIssues);

  const now = new Date().toISOString();
  const repo: RepositoryInfo = {
    id: repoId,
    name,
    owner,
    fullName,
    url: clampText(payload.repoUrl, 300, existingRepo?.url || `https://github.com/${fullName}`),
    provider: existingRepo?.provider || 'github',
    defaultBranch: existingRepo?.defaultBranch || branch,
    selectedBranch: branch,
    latestCommitSha: commitSha,
    fileCount: Number(payload.filesScanned) || Math.max(existingRepo?.fileCount || 0, fileMetrics.length),
    sizeKb: existingRepo?.sizeKb || 0,
    languages: Array.from(detectedLanguages).slice(0, 10),
    isPrivate: existingRepo?.isPrivate ?? true,
    lastUpdated: now,
    ownerUid,
  };

  registerRepoInSession(repo);
  upsertPersistedRepo(repo, ownerUid);

  const scannerList = Array.from(scannersUsed);
  const scan: ScanJobResult = {
    id: scanId,
    repoId: repo.id,
    repoFullName: repo.fullName,
    branch,
    commitSha,
    scanMode: 'ci-push',
    aiEnabled: false,
    status: 'completed',
    progress: 100,
    currentStage: 'Zero-Pull CI/CD Results Ingested',
    stages: [
      {
        stageNumber: 1,
        name: 'Zero-Pull CI/CD Authentication & Validation',
        status: 'completed',
        detail: `Verified ${sourceLabel} push for ${fullName}@${branch} (zero source code received)`,
        durationMs: 4,
      },
      {
        stageNumber: 2,
        name: 'SARIF / Results Normalization & Snippet Stripping',
        status: 'completed',
        detail: `Normalized ${findings.length} findings from ${scannerList.join(', ') || 'CI Scanner'} (all code snippets stripped)`,
        durationMs: 8,
      },
      {
        stageNumber: 3,
        name: 'Deterministic Health Scoring & Persistence',
        status: 'completed',
        detail: `Overall Health Score ${scores.overallScore}/100 saved with metadata only`,
        durationMs: 3,
      },
    ],
    startedAt: now,
    completedAt: now,
    durationMs: 15,
    filesScanned: repo.fileCount,
    scores,
    findings,
    dependencies: Array.isArray(payload.dependencies) ? payload.dependencies.slice(0, 200) : [],
    fileMetrics,
    architecture:
      payload.architecture && Array.isArray(payload.architecture.files)
        ? payload.architecture
        : buildArchitectureFromMetadata(
            fileMetrics,
            findings,
            Array.isArray(payload.dependencies) ? payload.dependencies : [],
          ),
    ownerUid,
  };

  upsertPersistedScan(scan, ownerUid);
  addAuditLog(
    'cicd.zero_pull_ingested',
    `${fullName}@${branch} (${findings.length} findings, score=${scores.overallScore}, source=${sourceLabel})`,
    ownerUid,
  );

  return { scan, repository: repo, scanners: scannerList };
}

export function buildZeroPullWorkflowYaml(params: {
  repoFullName: string;
  branch: string;
  endpointUrl: string;
}): string {
  const branch = params.branch || 'main';
  return `name: CodeSentinel AI — Zero-Pull Security Gate

# Runs Semgrep, Gitleaks & OSV-Scanner inside GitHub's isolated runner.
# NEVER gives CodeSentinel AI access to your repository or source code —
# only stripped SARIF finding metadata is pushed over HTTPS.

on:
  push:
    branches: [${branch}]
  pull_request:
    branches: [${branch}]

jobs:
  zero-pull-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code inside ephemeral GitHub runner
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run Semgrep (SAST -> SARIF, no code snippets)
        run: |
          pip install --quiet semgrep
          semgrep scan --config auto --sarif --output semgrep.sarif || true

      - name: Run Gitleaks (Secrets -> SARIF)
        uses: gitleaks/gitleaks-action@v2
        continue-on-error: true
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          GITLEAKS_REPORT_FORMAT: sarif
          GITLEAKS_REPORT_PATH: gitleaks.sarif

      - name: Run OSV-Scanner (Dependencies -> SARIF)
        run: |
          curl -fsSL https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_amd64 -o /tmp/osv-scanner
          chmod +x /tmp/osv-scanner
          /tmp/osv-scanner scan --recursive --format sarif . > osv.sarif || true

      - name: Strip all source snippets locally & push results-only payload
        env:
          CODESENTINEL_URL: \${{ secrets.CODESENTINEL_URL }}
          CODESENTINEL_INGEST_TOKEN: \${{ secrets.CODESENTINEL_INGEST_TOKEN }}
        run: |
          # Remove any region.snippet fields BEFORE data leaves this runner
          jq -n \\
            --arg repo "\${{ github.repository }}" \\
            --arg branch "\${{ github.head_ref || github.ref_name }}" \\
            --arg sha "\${{ github.sha }}" \\
            --argjson files "\$(git ls-files | wc -l)" \\
            --slurpfile s1 <(jq 'del(.. | .snippet?)' semgrep.sarif 2>/dev/null || echo '{"runs":[]}') \\
            --slurpfile s2 <(jq 'del(.. | .snippet?)' gitleaks.sarif 2>/dev/null || echo '{"runs":[]}') \\
            --slurpfile s3 <(jq 'del(.. | .snippet?)' osv.sarif 2>/dev/null || echo '{"runs":[]}') \\
            '{
              repoFullName: $repo,
              branch: $branch,
              commitSha: $sha,
              filesScanned: $files,
              sarifReports: [$s1[0], $s2[0], $s3[0]]
            }' > codesentinel-payload.json

          curl -fsSL -X POST "\${CODESENTINEL_URL:-${params.endpointUrl}}/api/ingest/results" \\
            -H "Authorization: Bearer \$CODESENTINEL_INGEST_TOKEN" \\
            -H "Content-Type: application/json" \\
            --data-binary @codesentinel-payload.json
`;
}

export function buildZeroPullCliSnippet(params: {
  repoFullName: string;
  branch: string;
  endpointUrl: string;
}): string {
  return `# 1. Run any SARIF-compatible scanner locally (your code never leaves your machine)
semgrep scan --config auto --sarif --output report.sarif

# 2. Strip any code snippets locally and push ONLY metadata/findings to CodeSentinel AI
jq 'del(.. | .snippet?)' report.sarif > stripped.sarif
curl -fsSL -X POST "${params.endpointUrl}/api/ingest/results" \\
  -H "Authorization: Bearer <YOUR_CS_PUSH_TOKEN>" \\
  -H "Content-Type: application/json" \\
  -H "X-Repo-Name: ${params.repoFullName}" \\
  -H "X-Repo-Branch: ${params.branch}" \\
  -H "X-Commit-Sha: $(git rev-parse HEAD)" \\
  --data-binary @stripped.sarif`;
}

export function createSampleZeroPullSarif(repoFullName: string): SarifDocument {
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'Semgrep',
            version: '1.95.0',
            rules: [
              {
                id: 'python.sqlalchemy.security.audit.formatted-sql-query',
                name: 'SQL Injection via String Formatting',
                shortDescription: { text: 'Parameterized query bypassed in SQL execution' },
                help: {
                  text: 'Use SQLAlchemy bound parameters (text("SELECT ... WHERE id = :id")) instead of string interpolation.',
                },
                helpUri: 'https://cwe.mitre.org/data/definitions/89.html',
                defaultConfiguration: { level: 'error' },
                properties: {
                  'security-severity': '9.4',
                  precision: 'high',
                  tags: ['CWE-89', 'security', 'OWASP-A03'],
                },
              },
              {
                id: 'javascript.express.security.audit.cors-wildcard-credentials',
                name: 'Permissive CORS with Credentials',
                shortDescription: { text: 'Wildcard CORS origin combined with credentials enabled' },
                help: {
                  text: 'Replace wildcard origin with an explicit allowlist of trusted origins.',
                },
                helpUri: 'https://cwe.mitre.org/data/definitions/942.html',
                defaultConfiguration: { level: 'warning' },
                properties: {
                  'security-severity': '7.4',
                  precision: 'high',
                  tags: ['CWE-942', 'security'],
                },
              },
              {
                id: 'python.lang.performance.n-plus-one-db-loop',
                name: 'N+1 Database Query Inside Loop',
                shortDescription: { text: 'Repeated database query executed inside request loop' },
                help: {
                  text: 'Use eager loading (joinedload / selectinload) or batch IN-clause queries outside the loop.',
                },
                helpUri: 'https://docs.sqlalchemy.org/en/20/orm/queryguide/relationships.html',
                defaultConfiguration: { level: 'warning' },
                properties: {
                  'security-severity': '5.2',
                  precision: 'medium',
                  tags: ['performance', 'latency'],
                },
              },
            ],
          },
        },
        results: [
          {
            ruleId: 'python.sqlalchemy.security.audit.formatted-sql-query',
            level: 'error',
            message: {
              text: `Unsanitized user input flows into raw SQL execution in ${repoFullName}.`,
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'services/orders/repository.py' },
                  region: { startLine: 84, endLine: 89 },
                },
              },
            ],
          },
          {
            ruleId: 'javascript.express.security.audit.cors-wildcard-credentials',
            level: 'warning',
            message: {
              text: 'API gateway configures Access-Control-Allow-Origin dynamically without allowlist validation.',
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'gateway/middleware/cors.ts' },
                  region: { startLine: 19, endLine: 27 },
                },
              },
            ],
          },
          {
            ruleId: 'python.lang.performance.n-plus-one-db-loop',
            level: 'warning',
            message: {
              text: 'Order items are queried per order inside a list comprehension, causing O(N) round-trips.',
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'services/orders/checkout.py' },
                  region: { startLine: 142, endLine: 156 },
                },
              },
            ],
          },
        ],
      },
      {
        tool: {
          driver: {
            name: 'Gitleaks',
            version: '8.21.2',
            rules: [
              {
                id: 'aws-access-token',
                name: 'Hardcoded AWS Access Key Pattern',
                shortDescription: { text: 'Potential cloud access key detected in deployment config' },
                help: {
                  text: 'Revoke and rotate the credential immediately, then inject via GitHub OIDC or Secrets Manager.',
                },
                helpUri: 'https://cwe.mitre.org/data/definitions/798.html',
                defaultConfiguration: { level: 'error' },
                properties: {
                  'security-severity': '9.8',
                  precision: 'high',
                  tags: ['CWE-798', 'secrets'],
                },
              },
            ],
          },
        },
        results: [
          {
            ruleId: 'aws-access-token',
            level: 'error',
            message: {
              text: 'Gitleaks flagged an access key pattern in staging deployment manifest (value redacted on runner).',
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'deploy/staging.env.example' },
                  region: { startLine: 12, endLine: 12 },
                },
              },
            ],
          },
        ],
      },
      {
        tool: {
          driver: {
            name: 'OSV-Scanner',
            version: '1.9.1',
            rules: [
              {
                id: 'CVE-2024-47874',
                name: 'Starlette Multipart DoS Advisory',
                shortDescription: { text: 'Vulnerable dependency starlette<0.40.0 detected in lockfile' },
                help: {
                  text: 'Upgrade starlette to >=0.40.0 and regenerate lockfile.',
                },
                helpUri: 'https://osv.dev/vulnerability/GHSA-f96h-pmfr-66vw',
                defaultConfiguration: { level: 'error' },
                properties: {
                  'security-severity': '7.5',
                  precision: 'high',
                  tags: ['CVE-2024-47874', 'dependency', 'osv'],
                },
              },
            ],
          },
        },
        results: [
          {
            ruleId: 'CVE-2024-47874',
            level: 'error',
            message: {
              text: 'starlette 0.37.2 is affected by GHSA-f96h-pmfr-66vw (multipart memory exhaustion). Upgrade to 0.40.0+.',
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'requirements.txt' },
                  region: { startLine: 7, endLine: 7 },
                },
              },
            ],
          },
        ],
      },
    ],
  };
}
