import { RepoFile, UnifiedFinding } from '../../shared/types.ts';
import { createFingerprint, redactSecretsInText } from '../security.ts';

function snippetAt(lines: string[], idx: number, radius = 2) {
  const start = Math.max(0, idx - radius);
  const end = Math.min(lines.length - 1, idx + radius);
  const snippet = lines
    .slice(start, end + 1)
    .map((l, k) => `${start + k + 1} | ${redactSecretsInText(l)}`)
    .join('\n');
  return { snippet, startLine: start + 1, endLine: end + 1 };
}

export function runPerformanceScanner(
  files: RepoFile[],
  ctx: { repoId: string; repoFullName: string; scanId: string; branch: string; commitSha: string },
): UnifiedFinding[] {
  const findings: UnifiedFinding[] = [];

  for (const file of files) {
    if (file.language === 'Manifest' || file.language === 'JSON') continue;
    const lines = file.content.split(/\r?\n/);

    let insideAsyncFunc = false;
    let loopDepth = 0;
    let loopStartLine = -1;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();

      if (/\basync\s+(?:def|function)\b|async\s*\(/.test(line)) {
        insideAsyncFunc = true;
      }

      if (/^(?:for|while)\b/.test(trimmed)) {
        loopDepth += 1;
        if (loopDepth === 1) loopStartLine = i;
        if (loopDepth >= 3) {
          const { snippet, startLine, endLine } = snippetAt(lines, i, 3);
          const fp = createFingerprint([ctx.repoId, 'PERF-NESTED-LOOP', file.path, String(i + 1)]);
          findings.push({
            id: `fnd_${fp.slice(0, 14)}`,
            fingerprint: fp,
            category: 'Performance',
            title: `Deeply Nested Loop Pattern (O(n^${loopDepth}) Static Complexity Risk)`,
            description: `Statically identified ${loopDepth}-level nested iteration starting near line ${loopStartLine + 1}. Note: static complexity risk, not runtime-measured latency.`,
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
            scannerName: 'CodeSentinel-Perf (Algorithmic Analyzer)',
            vulnerabilityId: 'PERF-ALG-001',
            potentialImpact: 'Cubic or higher time complexity degrades CPU responsiveness rapidly as input collections grow.',
            recommendedSolution: 'Pre-index inner lookup collections using a Hash Set or Map to reduce lookup complexity to O(n * m) or O(n).',
            suggestedCode: 'const tagSet = new Set(allTags);\nconst matched = items.filter((item) => item.tags.some((t) => tagSet.has(t))).map((i) => i.id);',
            referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Set',
            priorityScore: 0,
          });
          loopDepth = 1;
        }
      } else if (trimmed === '}' && loopDepth > 0) {
        loopDepth = Math.max(0, loopDepth - 1);
      }

      if (loopDepth >= 1 && /(?:cursor\.execute\s*\(|await\s+\w+\.(?:findMany|findOne|findUnique|query|execute)\s*\()/i.test(line)) {
        const { snippet, startLine, endLine } = snippetAt(lines, i, 2);
        const fp = createFingerprint([ctx.repoId, 'PERF-N-PLUS-1', file.path, String(i + 1)]);
        findings.push({
          id: `fnd_${fp.slice(0, 14)}`,
          fingerprint: fp,
          category: 'Performance',
          title: 'Statically Identified N+1 Database Query Pattern Inside Loop',
          description: 'A database query is executed iteratively inside a loop over parent records, generating N+1 round-trips.',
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
          scannerName: 'CodeSentinel-Perf (Query Pattern Analyzer)',
          vulnerabilityId: 'PERF-DB-N1',
          potentialImpact: 'Multiplying database round-trips saturates connection pools and causes tail-latency spikes as result sets scale.',
          recommendedSolution: 'Batch child records using a single SQL JOIN or WHERE parent_id IN (...) query, or ORM eager loading.',
          suggestedCode: 'const userIds = users.map((u) => u.id);\nconst orders = await db.orders.findMany({ where: { userId: { in: userIds } } });',
          referenceUrl: 'https://docs.sqlalchemy.org/en/20/orm/queryguide/relationships.html',
          priorityScore: 0,
        });
      }

      if (insideAsyncFunc && /(?:time\.sleep\s*\(|fs\.readFileSync\s*\(|fs\.writeFileSync\s*\(|execSync\s*\()/.test(line)) {
        const { snippet, startLine, endLine } = snippetAt(lines, i, 2);
        const fp = createFingerprint([ctx.repoId, 'PERF-ASYNC-BLOCK', file.path, String(i + 1)]);
        findings.push({
          id: `fnd_${fp.slice(0, 14)}`,
          fingerprint: fp,
          category: 'Performance',
          title: 'Synchronous Blocking Call Inside Async Function',
          description: 'Blocking synchronous I/O or sleep halts the single-threaded event loop (Node.js / asyncio) for all concurrent requests.',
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
          scannerName: 'CodeSentinel-Perf (Async Concurrency)',
          vulnerabilityId: 'PERF-IO-001',
          potentialImpact: 'Stalls concurrent request handling across the worker process, causing cascading timeouts under load.',
          recommendedSolution: 'Replace with non-blocking async APIs (await asyncio.sleep / await fs.promises.readFile / streams).',
          suggestedCode: 'const raw = await fs.promises.readFile(safePath, "utf-8"); // Or use createReadStream for large files',
          referenceUrl: 'https://nodejs.org/en/learn/asynchronous-work/dont-block-the-event-loop',
          priorityScore: 0,
        });
      }

      if (/\.findAll\s*\(\s*\)/.test(line) || /SELECT\s+\*\s+FROM\b/i.test(line)) {
        const { snippet, startLine, endLine } = snippetAt(lines, i, 2);
        const fp = createFingerprint([ctx.repoId, 'PERF-UNBOUNDED-QUERY', file.path, String(i + 1)]);
        findings.push({
          id: `fnd_${fp.slice(0, 14)}`,
          fingerprint: fp,
          category: 'Performance',
          title: 'Unbounded Table Scan or SELECT * Without Projection/Pagination',
          description: 'Query fetches all columns or all rows without explicit column projection or LIMIT/cursor pagination.',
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
          scannerName: 'CodeSentinel-Perf (SQL & Pagination)',
          vulnerabilityId: 'PERF-DB-002',
          potentialImpact: 'Transfers unnecessary payload bytes over the network and risks OOM spikes on large production tables.',
          recommendedSolution: 'Project only required columns and enforce cursor or limit/offset pagination with an upper bound.',
          suggestedCode: 'const users = await db.users.findAll({ attributes: ["id", "email"], limit: 50, offset: page * 50 });',
          referenceUrl: 'https://use-the-index-luke.com/sql/partial-results/fetch-next-page',
          priorityScore: 0,
        });
      }
    }
  }

  return findings;
}
