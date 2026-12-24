import {
  DependencyInfo,
  RepoFile,
  SeverityLevel,
  UnifiedFinding,
} from '../../shared/types.ts';
import { createFingerprint } from '../security.ts';

interface ParsedDep {
  name: string;
  version: string;
  ecosystem: 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'Maven';
  manifestFile: string;
}

function cleanSemver(raw: string): string {
  return raw.replace(/^[\^~>=<\s]+/, '').split(/\s+/)[0].trim();
}

function parseManifests(files: RepoFile[]): ParsedDep[] {
  const deps: ParsedDep[] = [];

  for (const file of files) {
    const base = file.path.split('/').pop() || '';

    if (base === 'package.json') {
      try {
        const pkg = JSON.parse(file.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const merged = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        for (const [name, rawVer] of Object.entries(merged)) {
          const version = cleanSemver(rawVer);
          if (version && /^\d+\.\d+/.test(version)) {
            deps.push({ name, version, ecosystem: 'npm', manifestFile: file.path });
          }
        }
      } catch {
        // ignore malformed package.json
      }
    }

    if (base === 'requirements.txt') {
      for (const line of file.content.split(/\r?\n/)) {
        const cleaned = line.split('#')[0].trim();
        if (!cleaned || cleaned.startsWith('-')) continue;
        const m = cleaned.match(/^([a-zA-Z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][0-9a-zA-Z._-]*)/);
        if (m) {
          deps.push({
            name: m[1].toLowerCase(),
            version: m[2],
            ecosystem: 'PyPI',
            manifestFile: file.path,
          });
        }
      }
    }

    if (base === 'pyproject.toml') {
      const matches = file.content.matchAll(/["']([a-zA-Z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][0-9a-zA-Z._-]*)["']/g);
      for (const m of matches) {
        deps.push({
          name: m[1].toLowerCase(),
          version: m[2],
          ecosystem: 'PyPI',
          manifestFile: file.path,
        });
      }
    }

    if (base === 'go.mod') {
      for (const line of file.content.split(/\r?\n/)) {
        const m = line.trim().match(/^([a-zA-Z0-9./_-]+\/[a-zA-Z0-9./_-]+)\s+v([0-9][0-9a-zA-Z._-]*)/);
        if (m) {
          deps.push({ name: m[1], version: m[2], ecosystem: 'Go', manifestFile: file.path });
        }
      }
    }

    if (base === 'Cargo.toml') {
      for (const line of file.content.split(/\r?\n/)) {
        const m = line.trim().match(/^([a-zA-Z0-9_-]+)\s*=\s*"([0-9][0-9a-zA-Z._-]*)"/);
        if (m && m[1] !== 'version' && m[1] !== 'edition') {
          deps.push({ name: m[1], version: m[2], ecosystem: 'crates.io', manifestFile: file.path });
        }
      }
    }
  }

  const seen = new Set<string>();
  return deps
    .filter((d) => {
      const k = `${d.ecosystem}:${d.name}:${d.version}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    })
    .slice(0, 60);
}

interface OsvVuln {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  database_specific?: { severity?: string };
  severity?: { type: string; score: string }[];
  affected?: {
    ranges?: {
      events?: { introduced?: string; fixed?: string }[];
    }[];
  }[];
  references?: { type: string; url: string }[];
}

function mapOsvSeverity(v: OsvVuln): SeverityLevel {
  const dbSev = (v.database_specific?.severity || '').toUpperCase();
  if (dbSev === 'CRITICAL') return 'Critical';
  if (dbSev === 'HIGH') return 'High';
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return 'Medium';
  if (dbSev === 'LOW') return 'Low';

  const cvss = v.severity?.[0]?.score || '';
  const numMatch = cvss.match(/(\d+\.\d+)/);
  if (numMatch) {
    const s = parseFloat(numMatch[1]);
    if (s >= 9.0) return 'Critical';
    if (s >= 7.0) return 'High';
    if (s >= 4.0) return 'Medium';
    return 'Low';
  }
  return 'High';
}

function extractFixedVersion(v: OsvVuln): string {
  for (const aff of v.affected || []) {
    for (const rng of aff.ranges || []) {
      for (const ev of rng.events || []) {
        if (ev.fixed) return ev.fixed;
      }
    }
  }
  return 'Latest patched release';
}

export async function runDependencyScanner(
  files: RepoFile[],
  ctx: { repoId: string; repoFullName: string; scanId: string; branch: string; commitSha: string },
): Promise<{ dependencies: DependencyInfo[]; findings: UnifiedFinding[] }> {
  const parsed = parseManifests(files);
  if (parsed.length === 0) {
    return { dependencies: [], findings: [] };
  }

  let batchResults: { vulns?: { id: string }[] }[] = parsed.map(() => ({ vulns: [] }));
  try {
    const batchResp = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: parsed.map((d) => ({
          package: { name: d.name, ecosystem: d.ecosystem },
          version: d.version,
        })),
      }),
    });
    if (batchResp.ok) {
      const json = (await batchResp.json()) as { results?: { vulns?: { id: string }[] }[] };
      if (Array.isArray(json.results)) {
        batchResults = json.results;
      }
    }
  } catch {
    // Graceful network fallback without inventing any CVEs
  }

  const uniqueIds = new Set<string>();
  for (const res of batchResults) {
    for (const v of (res.vulns || []).slice(0, 3)) {
      if (uniqueIds.size < 20) uniqueIds.add(v.id);
    }
  }

  const vulnDetails = new Map<string, OsvVuln>();
  const idList = Array.from(uniqueIds);
  for (let i = 0; i < idList.length; i += 6) {
    const slice = idList.slice(i, i + 6);
    const details = await Promise.all(
      slice.map(async (id) => {
        try {
          const r = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
          if (!r.ok) return null;
          return (await r.json()) as OsvVuln;
        } catch {
          return null;
        }
      }),
    );
    for (const d of details) {
      if (d?.id) vulnDetails.set(d.id, d);
    }
  }

  const dependencies: DependencyInfo[] = [];
  const findings: UnifiedFinding[] = [];

  for (let i = 0; i < parsed.length; i++) {
    const dep = parsed[i];
    const rawVulns = (batchResults[i]?.vulns || []).slice(0, 3);
    const mappedVulns: DependencyInfo['vulnerabilities'] = [];

    for (const rv of rawVulns) {
      const detail = vulnDetails.get(rv.id);
      const cveAlias = detail?.aliases?.find((a) => a.startsWith('CVE-'));
      const displayId = cveAlias ? `${cveAlias} (${rv.id})` : rv.id;
      const severity = detail ? mapOsvSeverity(detail) : 'High';
      const fixedVersion = detail ? extractFixedVersion(detail) : 'Latest patched release';
      const advisoryUrl =
        detail?.references?.find((r) => r.type === 'ADVISORY')?.url ||
        `https://osv.dev/vulnerability/${encodeURIComponent(rv.id)}`;
      const summary =
        detail?.summary ||
        detail?.details?.slice(0, 220) ||
        `Known OSV vulnerability ${rv.id} affecting ${dep.name}@${dep.version}.`;

      mappedVulns.push({
        id: displayId,
        summary,
        severity,
        fixedVersion,
        advisoryUrl,
        source: 'OSV.dev Authoritative Database',
      });

      const fp = createFingerprint([ctx.repoId, 'OSV', dep.name, dep.version, rv.id]);
      findings.push({
        id: `fnd_${fp.slice(0, 14)}`,
        fingerprint: fp,
        category: 'Dependency',
        title: `Vulnerable Dependency: ${dep.name}@${dep.version} (${displayId})`,
        description: summary,
        severity,
        confidence: 'High',
        status: 'Open',
        repoId: ctx.repoId,
        repoFullName: ctx.repoFullName,
        scanId: ctx.scanId,
        branch: ctx.branch,
        commitSha: ctx.commitSha,
        filePath: dep.manifestFile,
        startLine: 1,
        endLine: 1,
        codeSnippet: `${dep.manifestFile} -> ${dep.name}==${dep.version} (Ecosystem: ${dep.ecosystem})`,
        detectionMethod: 'osv-advisory',
        scannerName: 'CodeSentinel-Deps (OSV.dev Live Scanner)',
        vulnerabilityId: displayId,
        potentialImpact: `Using vulnerable ${dep.name}@${dep.version} exposes the application to known supply-chain exploits documented in ${displayId}.`,
        recommendedSolution: `Upgrade ${dep.name} to version ${fixedVersion} or newer and regenerate lockfiles.`,
        suggestedCode:
          dep.ecosystem === 'npm'
            ? `"${dep.name}": "^${fixedVersion}"`
            : `${dep.name}>=${fixedVersion}`,
        referenceUrl: advisoryUrl,
        priorityScore: 0,
      });
    }

    const bestFix =
      mappedVulns.find((v) => v.fixedVersion !== 'Latest patched release')?.fixedVersion ||
      'Latest patched release';
    dependencies.push({
      name: dep.name,
      version: dep.version,
      ecosystem: dep.ecosystem,
      manifestFile: dep.manifestFile,
      isVulnerable: mappedVulns.length > 0,
      vulnerabilities: mappedVulns,
      recommendedUpgrade: mappedVulns.length > 0 ? bestFix : 'No known OSV advisories',
    });
  }

  return { dependencies, findings };
}
