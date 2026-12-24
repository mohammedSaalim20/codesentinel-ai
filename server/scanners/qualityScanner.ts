import { FileMetric, RepoFile, UnifiedFinding } from '../../shared/types.ts';
import { createFingerprint, redactSecretsInText } from '../security.ts';

function computeCyclomaticComplexity(content: string): number {
  const matches = content.match(/\b(if|elif|else if|for|while|case|catch|except|&&|\|\||\?)\b/g);
  return 1 + (matches ? matches.length : 0);
}

function snippetAt(lines: string[], idx: number) {
  const start = Math.max(0, idx - 2);
  const end = Math.min(lines.length - 1, idx + 2);
  const snippet = lines
    .slice(start, end + 1)
    .map((l, k) => `${start + k + 1} | ${redactSecretsInText(l)}`)
    .join('\n');
  return { snippet, startLine: start + 1, endLine: end + 1 };
}

export function runQualityScanner(
  files: RepoFile[],
  ctx: { repoId: string; repoFullName: string; scanId: string; branch: string; commitSha: string },
): { findings: UnifiedFinding[]; metrics: FileMetric[] } {
  const findings: UnifiedFinding[] = [];
  const metrics: FileMetric[] = [];
  const blockHashes = new Map<string, { filePath: string; line: number }>();

  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    const complexity = computeCyclomaticComplexity(file.content);
    let fileQualityCount = 0;

    if (file.language !== 'Manifest' && file.language !== 'JSON') {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];

        if (/^\s*except\s*:/.test(line) || /catch\s*\([^)]*\)\s*\{\s*\}/.test(line)) {
          const { snippet, startLine, endLine } = snippetAt(lines, i);
          const fp = createFingerprint([ctx.repoId, 'QUAL-EMPTY-CATCH', file.path, String(i + 1)]);
          fileQualityCount++;
          findings.push({
            id: `fnd_${fp.slice(0, 14)}`,
            fingerprint: fp,
            category: 'Code Quality',
            title: 'Swallowed Exception / Bare Except Handler',
            description: 'Broad or empty exception handler silently suppresses runtime failures without logging or structured recovery.',
            severity: 'Medium',
            confidence: 'High',
            status: 'Open',
            repoId: ctx.repoId,
            repoFullName: ctx.repoFullName,
            scanId: ctx.scanId,
            branch: ctx.branch,
            commitSha: ctx.commitSha,
            filePath: file.path,
            startLine,
            endLine,
            codeSnippet: snippet,
            detectionMethod: 'static',
            scannerName: 'CodeSentinel-Quality (Reliability Analyzer)',
            vulnerabilityId: 'QUAL-ERR-001',
            potentialImpact: 'Silent error suppression hides production outages, masks security anomalies, and leaves resources or state corrupted.',
            recommendedSolution: 'Catch specific exception types, emit structured error telemetry, and return or propagate an actionable error.',
            suggestedCode: 'try {\n  await processOrder();\n} catch (error) {\n  logger.error("Order processing failed", { error: error instanceof Error ? error.message : String(error) });\n  throw error;\n}',
            referenceUrl: 'https://cwe.mitre.org/data/definitions/390.html',
            priorityScore: 0,
          });
        }

        if (/(?:console\.log|logger\.(?:info|debug|warn|error)|print)\s*\([^)]*(?:password|passwd|secret|token|api_?key)/i.test(line)) {
          const { snippet, startLine, endLine } = snippetAt(lines, i);
          const fp = createFingerprint([ctx.repoId, 'QUAL-SENSITIVE-LOG', file.path, String(i + 1)]);
          fileQualityCount++;
          findings.push({
            id: `fnd_${fp.slice(0, 14)}`,
            fingerprint: fp,
            category: 'Code Quality',
            title: 'Sensitive Data Written to Application Logs',
            description: 'Log statement references password, token, or secret variables directly.',
            severity: 'High',
            confidence: 'High',
            status: 'Open',
            repoId: ctx.repoId,
            repoFullName: ctx.repoFullName,
            scanId: ctx.scanId,
            branch: ctx.branch,
            commitSha: ctx.commitSha,
            filePath: file.path,
            startLine,
            endLine,
            codeSnippet: snippet,
            detectionMethod: 'static',
            scannerName: 'CodeSentinel-Quality (Privacy & Logging)',
            vulnerabilityId: 'CWE-532',
            potentialImpact: 'Credentials written into stdout or centralized log aggregators can be read by unauthorized operators.',
            recommendedSolution: 'Mask or omit secrets and PII from all log payloads; log only correlation IDs and non-sensitive event metadata.',
            suggestedCode: 'logger.info("Processing credential hash for user authentication", { userId: user.id });',
            referenceUrl: 'https://cwe.mitre.org/data/definitions/532.html',
            priorityScore: 0,
          });
        }

        if (/(?:sqlite3\.connect\s*\(|(?<!with\s)open\s*\([^)]+\)\.read\s*\()/.test(line) && !line.trim().startsWith('with ')) {
          const { snippet, startLine, endLine } = snippetAt(lines, i);
          const fp = createFingerprint([ctx.repoId, 'QUAL-RESOURCE-LEAK', file.path, String(i + 1)]);
          fileQualityCount++;
          findings.push({
            id: `fnd_${fp.slice(0, 14)}`,
            fingerprint: fp,
            category: 'Code Quality',
            title: 'Potential Resource Leak: Unmanaged File or DB Connection',
            description: 'File descriptor or database connection is opened without a guaranteed context manager cleanup.',
            severity: 'Medium',
            confidence: 'Medium',
            status: 'Open',
            repoId: ctx.repoId,
            repoFullName: ctx.repoFullName,
            scanId: ctx.scanId,
            branch: ctx.branch,
            commitSha: ctx.commitSha,
            filePath: file.path,
            startLine,
            endLine,
            codeSnippet: snippet,
            detectionMethod: 'static',
            scannerName: 'CodeSentinel-Quality (Resource Analyzer)',
            vulnerabilityId: 'CWE-404',
            potentialImpact: 'Under load or exceptions, leaked sockets and file handles exhaust OS descriptors and crash the service.',
            recommendedSolution: 'Wrap connections and file reads in a context manager (`with ... as ...:`) or `try / finally` close block.',
            suggestedCode: 'with sqlite3.connect("orders.db") as conn:\n    cursor = conn.cursor()\n    rows = cursor.execute(query, params).fetchall()',
            referenceUrl: 'https://cwe.mitre.org/data/definitions/404.html',
            priorityScore: 0,
          });
        }
      }

      if (complexity >= 22) {
        const fp = createFingerprint([ctx.repoId, 'QUAL-COMPLEXITY', file.path]);
        fileQualityCount++;
        findings.push({
          id: `fnd_${fp.slice(0, 14)}`,
          fingerprint: fp,
          category: 'Code Quality',
          title: `High File Cyclomatic Complexity (${complexity})`,
          description: `${file.path} has a cyclomatic complexity score of ${complexity} across ${lines.length} lines, indicating dense branching.`,
          severity: complexity >= 40 ? 'High' : 'Low',
          confidence: 'High',
          status: 'Open',
          repoId: ctx.repoId,
          repoFullName: ctx.repoFullName,
          scanId: ctx.scanId,
          branch: ctx.branch,
          commitSha: ctx.commitSha,
          filePath: file.path,
          startLine: 1,
          endLine: Math.min(20, lines.length),
          codeSnippet: lines.slice(0, 8).map((l, idx) => `${idx + 1} | ${redactSecretsInText(l)}`).join('\n'),
          detectionMethod: 'static',
          scannerName: 'CodeSentinel-Quality (Complexity Metrics)',
          vulnerabilityId: 'QUAL-CC-001',
          potentialImpact: 'Highly branched modules increase regression risk, slow onboarding, and make security audits error-prone.',
          recommendedSolution: 'Extract cohesive helper functions, replace deep conditional chains with strategy maps, and add unit tests.',
          suggestedCode: '// Decompose large branching handlers into smaller pure domain helpers with single responsibilities.',
          referenceUrl: 'https://en.wikipedia.org/wiki/Cyclomatic_complexity',
          priorityScore: 0,
        });
      }

      const normalizedLines = lines
        .map((l) => l.trim())
        .filter((l) => l.length > 18 && !l.startsWith('import ') && !l.startsWith('from '));
      for (let w = 0; w <= normalizedLines.length - 6; w += 6) {
        const block = normalizedLines.slice(w, w + 6).join('\n');
        const hash = createFingerprint([block]);
        const prev = blockHashes.get(hash);
        if (prev && prev.filePath !== file.path) {
          const fp = createFingerprint([ctx.repoId, 'QUAL-DUPLICATE', file.path, prev.filePath]);
          fileQualityCount++;
          findings.push({
            id: `fnd_${fp.slice(0, 14)}`,
            fingerprint: fp,
            category: 'Code Quality',
            title: 'Duplicate Code Block Detected Across Modules',
            description: `Substantially identical logic block appears in both ${file.path} and ${prev.filePath}.`,
            severity: 'Low',
            confidence: 'Medium',
            status: 'Open',
            repoId: ctx.repoId,
            repoFullName: ctx.repoFullName,
            scanId: ctx.scanId,
            branch: ctx.branch,
            commitSha: ctx.commitSha,
            filePath: file.path,
            startLine: w + 1,
            endLine: w + 6,
            codeSnippet: redactSecretsInText(block),
            detectionMethod: 'static',
            scannerName: 'CodeSentinel-Quality (Clone Detector)',
            vulnerabilityId: 'QUAL-DUP-001',
            potentialImpact: 'Bug fixes or security patches applied to one copy often get missed in duplicated copies.',
            recommendedSolution: 'Extract the shared logic into a reusable utility module and import it in both locations.',
            suggestedCode: '// Consolidate duplicated implementation into a shared service helper.',
            referenceUrl: 'https://refactoring.guru/smells/duplicate-code',
            priorityScore: 0,
          });
          break;
        } else if (!prev) {
          blockHashes.set(hash, { filePath: file.path, line: w + 1 });
        }
      }
    }

    metrics.push({
      filePath: file.path,
      language: file.language,
      linesOfCode: lines.length,
      cyclomaticComplexity: complexity,
      securityIssues: 0,
      qualityIssues: fileQualityCount,
      performanceIssues: 0,
      totalIssues: fileQualityCount,
    });
  }

  return { findings, metrics };
}
