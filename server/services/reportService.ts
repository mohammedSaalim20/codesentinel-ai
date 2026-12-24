import PDFDocument from 'pdfkit';
import { ScanJobResult } from '../../shared/types.ts';

function escapeCsv(val: string | number | undefined): string {
  const str = String(val ?? '');
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function escapeHtml(val: string): string {
  return val
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function generateJsonReport(scan: ScanJobResult): string {
  const payload = {
    reportType: 'CodeSentinel AI Engineering & Executive Security Report',
    generatedAt: new Date().toISOString(),
    repository: {
      fullName: scan.repoFullName,
      branch: scan.branch,
      commitSha: scan.commitSha,
      scanMode: scan.scanMode,
      filesScanned: scan.filesScanned,
    },
    executiveSummary: {
      overallHealthScore: scan.scores.overallScore,
      securityScore: scan.scores.securityScore,
      reliabilityScore: scan.scores.reliabilityScore,
      performanceScore: scan.scores.performanceScore,
      dependencyScore: scan.scores.dependencyScore,
      counts: {
        critical: scan.scores.criticalCount,
        high: scan.scores.highCount,
        medium: scan.scores.mediumCount,
        low: scan.scores.lowCount,
        informational: scan.scores.infoCount,
      },
      scoringMethodology: scan.scores.methodologyNote,
    },
    topPriorityRemediations: scan.findings.slice(0, 10).map((f) => ({
      id: f.id,
      priorityScore: f.priorityScore,
      severity: f.severity,
      category: f.category,
      title: f.title,
      location: `${f.filePath}:${f.startLine}`,
      recommendedSolution: f.recommendedSolution,
    })),
    findings: scan.findings,
    dependencies: scan.dependencies,
  };
  return JSON.stringify(payload, null, 2);
}

export function generateCsvReport(scan: ScanJobResult): string {
  const headers = [
    'Finding ID',
    'Priority Score',
    'Severity',
    'Confidence',
    'Status',
    'Category',
    'Title',
    'File Path',
    'Start Line',
    'End Line',
    'Detection Method',
    'Scanner',
    'Vulnerability ID',
    'Potential Impact',
    'Recommended Solution',
    'Reference URL',
  ];

  const rows = scan.findings.map((f) =>
    [
      f.id,
      f.priorityScore,
      f.severity,
      f.confidence,
      f.status,
      f.category,
      f.title,
      f.filePath,
      f.startLine,
      f.endLine,
      f.detectionMethod,
      f.scannerName,
      f.vulnerabilityId,
      f.potentialImpact,
      f.recommendedSolution,
      f.referenceUrl,
    ]
      .map(escapeCsv)
      .join(','),
  );

  return [headers.join(','), ...rows].join('\n');
}

export function generateHtmlReport(scan: ScanJobResult): string {
  const findingRows = scan.findings
    .map(
      (f) => `
      <div class="finding">
        <div class="finding-head">
          <span class="sev sev-${f.severity.toLowerCase()}">${escapeHtml(f.severity)}</span>
          <strong>${escapeHtml(f.title)}</strong>
          <span class="meta">${escapeHtml(f.category)} &middot; Priority ${f.priorityScore}/100 &middot; ${escapeHtml(f.status)}</span>
        </div>
        <div class="loc">${escapeHtml(f.filePath)}:${f.startLine}-${f.endLine} &middot; ${escapeHtml(f.scannerName)} (${escapeHtml(f.vulnerabilityId)})</div>
        <p>${escapeHtml(f.description)}</p>
        <p><strong>Impact:</strong> ${escapeHtml(f.potentialImpact)}</p>
        <p><strong>Remediation:</strong> ${escapeHtml(f.recommendedSolution)}</p>
        ${f.codeSnippet ? `<pre>${escapeHtml(f.codeSnippet)}</pre>` : ''}
      </div>`,
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CodeSentinel AI Report — ${escapeHtml(scan.repoFullName)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.55; }
  .wrap { max-width: 1020px; margin: 0 auto; }
  h1, h2 { color: #f8fafc; margin-top: 0; }
  .meta-line { color: #94a3b8; font-size: 14px; margin-bottom: 24px; }
  .grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 28px; }
  .kpi { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }
  .kpi .lbl { font-size: 12px; color: #94a3b8; }
  .kpi .val { font-size: 26px; font-weight: 700; margin-top: 4px; color: #f8fafc; }
  .section { margin-top: 32px; }
  .finding { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 14px; }
  .finding-head { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 6px; }
  .meta { color: #94a3b8; font-size: 13px; margin-left: auto; }
  .loc { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; color: #93c5fd; margin-bottom: 10px; }
  .sev { font-size: 12px; font-weight: 700; padding: 2px 8px; border-radius: 4px; }
  .sev-critical { background: #7f1d1d; color: #fecaca; }
  .sev-high { background: #7c2d12; color: #fed7aa; }
  .sev-medium { background: #78350f; color: #fde68a; }
  .sev-low { background: #1e3a8a; color: #bfdbfe; }
  .sev-informational { background: #334155; color: #cbd5e1; }
  pre { background: #020617; color: #cbd5e1; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>CodeSentinel AI — Security & Engineering Audit Report</h1>
  <div class="meta-line">
    Repository: <strong>${escapeHtml(scan.repoFullName)}</strong> &middot;
    Branch: <strong>${escapeHtml(scan.branch)}</strong> &middot;
    Commit: <code>${escapeHtml(scan.commitSha.slice(0, 12))}</code> &middot;
    Generated: ${new Date().toISOString()}
  </div>

  <h2>1. Executive Summary</h2>
  <div class="grid">
    <div class="kpi"><div class="lbl">Overall Health</div><div class="val">${scan.scores.overallScore}/100</div></div>
    <div class="kpi"><div class="lbl">Security</div><div class="val">${scan.scores.securityScore}/100</div></div>
    <div class="kpi"><div class="lbl">Reliability</div><div class="val">${scan.scores.reliabilityScore}/100</div></div>
    <div class="kpi"><div class="lbl">Performance</div><div class="val">${scan.scores.performanceScore}/100</div></div>
    <div class="kpi"><div class="lbl">Dependencies</div><div class="val">${scan.scores.dependencyScore}/100</div></div>
  </div>
  <p>${escapeHtml(scan.scores.methodologyNote)}</p>
  <p>
    Active severity breakdown:
    <strong>${scan.scores.criticalCount} Critical</strong> &middot;
    <strong>${scan.scores.highCount} High</strong> &middot;
    <strong>${scan.scores.mediumCount} Medium</strong> &middot;
    <strong>${scan.scores.lowCount} Low</strong> &middot;
    <strong>${scan.scores.infoCount} Informational</strong>
    across ${scan.filesScanned} analyzed files.
  </p>

  <div class="section">
    <h2>2. Detailed Engineering Report (${scan.findings.length} Findings)</h2>
    ${findingRows || '<p>No issues detected in this scan.</p>'}
  </div>
</div>
</body>
</html>`;
}

export function generatePdfReportBuffer(scan: ScanJobResult): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 48, size: 'A4' });
    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    // Header
    doc.fontSize(20).fillColor('#0F172A').text('CodeSentinel AI — Audit Report');
    doc.moveDown(0.3);
    doc
      .fontSize(10)
      .fillColor('#475569')
      .text(
        `Repository: ${scan.repoFullName}  |  Branch: ${scan.branch}  |  Commit: ${scan.commitSha.slice(0, 12)}`,
      );
    doc.text(`Scan ID: ${scan.id}  |  Date: ${scan.completedAt || scan.startedAt}  |  Files Scanned: ${scan.filesScanned}`);
    doc.moveDown(1);

    // Executive Summary
    doc.fontSize(14).fillColor('#0F172A').text('1. Executive Summary');
    doc.moveDown(0.4);
    doc
      .fontSize(11)
      .fillColor('#1E293B')
      .text(
        `Overall Health: ${scan.scores.overallScore}/100   |   Security: ${scan.scores.securityScore}/100   |   Reliability: ${scan.scores.reliabilityScore}/100   |   Performance: ${scan.scores.performanceScore}/100   |   Dependencies: ${scan.scores.dependencyScore}/100`,
      );
    doc.moveDown(0.3);
    doc
      .fontSize(10)
      .fillColor('#334155')
      .text(
        `Severity Distribution: Critical (${scan.scores.criticalCount}), High (${scan.scores.highCount}), Medium (${scan.scores.mediumCount}), Low (${scan.scores.lowCount}), Info (${scan.scores.infoCount})`,
      );
    doc.moveDown(0.4);
    doc.fontSize(9).fillColor('#64748B').text(scan.scores.methodologyNote);
    doc.moveDown(1);

    // Engineering Report
    doc.fontSize(14).fillColor('#0F172A').text('2. Risk-Prioritized Engineering Findings');
    doc.moveDown(0.5);

    const topFindings = scan.findings.slice(0, 35);
    for (let i = 0; i < topFindings.length; i++) {
      const f = topFindings[i];
      if (doc.y > 700) doc.addPage();
      doc
        .fontSize(11)
        .fillColor('#0F172A')
        .text(`${i + 1}. [${f.severity}] ${f.title} (Priority ${f.priorityScore}/100)`);
      doc
        .fontSize(9)
        .fillColor('#2563EB')
        .text(
          `${f.filePath}:${f.startLine}-${f.endLine}  |  Category: ${f.category}  |  Scanner: ${f.scannerName}  |  Status: ${f.status}`,
        );
      doc.fontSize(9.5).fillColor('#334155').text(`Impact: ${f.potentialImpact}`);
      doc.fontSize(9.5).fillColor('#0F766E').text(`Remediation: ${f.recommendedSolution}`);
      doc.moveDown(0.6);
    }

    // Dependency table summary
    if (scan.dependencies.length > 0) {
      doc.addPage();
      doc.fontSize(14).fillColor('#0F172A').text('3. Dependency & OSV Vulnerability Summary');
      doc.moveDown(0.5);
      for (const dep of scan.dependencies.slice(0, 40)) {
        const vulnLabel = dep.isVulnerable
          ? `${dep.vulnerabilities.length} advisory (${dep.vulnerabilities.map((v) => v.id).join(', ')}) -> Upgrade to ${dep.recommendedUpgrade}`
          : 'No known OSV advisories';
        doc
          .fontSize(9.5)
          .fillColor(dep.isVulnerable ? '#B91C1C' : '#334155')
          .text(`- ${dep.name}@${dep.version} [${dep.ecosystem} / ${dep.manifestFile}]: ${vulnLabel}`);
      }
    }

    doc.end();
  });
}
