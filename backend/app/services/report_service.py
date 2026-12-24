from __future__ import annotations

import csv
import html
import io
import json
from typing import Any, Dict

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer

from ..store import utc_now_iso


def generate_json_report(scan: Dict[str, Any]) -> str:
    scores = scan.get("scores") or {}
    findings = scan.get("findings") or []
    payload = {
        "reportType": "CodeSentinel AI Engineering & Executive Security Report",
        "generatedAt": utc_now_iso(),
        "repository": {
            "fullName": scan.get("repoFullName"),
            "branch": scan.get("branch"),
            "commitSha": scan.get("commitSha"),
            "scanMode": scan.get("scanMode"),
            "filesScanned": scan.get("filesScanned"),
        },
        "executiveSummary": {
            "overallHealthScore": scores.get("overallScore", 0),
            "securityScore": scores.get("securityScore", 0),
            "reliabilityScore": scores.get("reliabilityScore", 0),
            "performanceScore": scores.get("performanceScore", 0),
            "dependencyScore": scores.get("dependencyScore", 0),
            "counts": {
                "critical": scores.get("criticalCount", 0),
                "high": scores.get("highCount", 0),
                "medium": scores.get("mediumCount", 0),
                "low": scores.get("lowCount", 0),
                "informational": scores.get("infoCount", 0),
            },
            "scoringMethodology": scores.get("methodologyNote", ""),
        },
        "topPriorityRemediations": [
            {
                "id": f.get("id"),
                "priorityScore": f.get("priorityScore"),
                "severity": f.get("severity"),
                "category": f.get("category"),
                "title": f.get("title"),
                "location": f"{f.get('filePath')}:{f.get('startLine')}",
                "recommendedSolution": f.get("recommendedSolution"),
            }
            for f in findings[:10]
        ],
        "findings": findings,
        "dependencies": scan.get("dependencies") or [],
    }
    return json.dumps(payload, indent=2)


def generate_csv_report(scan: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Finding ID",
            "Priority Score",
            "Severity",
            "Confidence",
            "Status",
            "Category",
            "Title",
            "File Path",
            "Start Line",
            "End Line",
            "Detection Method",
            "Scanner",
            "Vulnerability ID",
            "Potential Impact",
            "Recommended Solution",
            "Reference URL",
        ]
    )
    for f in scan.get("findings") or []:
        writer.writerow(
            [
                f.get("id", ""),
                f.get("priorityScore", 0),
                f.get("severity", ""),
                f.get("confidence", ""),
                f.get("status", ""),
                f.get("category", ""),
                f.get("title", ""),
                f.get("filePath", ""),
                f.get("startLine", 0),
                f.get("endLine", 0),
                f.get("detectionMethod", ""),
                f.get("scannerName", ""),
                f.get("vulnerabilityId", ""),
                f.get("potentialImpact", ""),
                f.get("recommendedSolution", ""),
                f.get("referenceUrl", ""),
            ]
        )
    return buf.getvalue()


def generate_html_report(scan: Dict[str, Any]) -> str:
    scores = scan.get("scores") or {}
    findings = scan.get("findings") or []
    esc = lambda v: html.escape(str(v or ""))

    rows = []
    for f in findings:
        sev = str(f.get("severity", "Informational"))
        snippet_html = f"<pre>{esc(f.get('codeSnippet'))}</pre>" if f.get("codeSnippet") else ""
        rows.append(
            f"""
      <div class="finding">
        <div class="finding-head">
          <span class="sev sev-{sev.lower()}">{esc(sev)}</span>
          <strong>{esc(f.get('title'))}</strong>
          <span class="meta">{esc(f.get('category'))} &middot; Priority {f.get('priorityScore', 0)}/100 &middot; {esc(f.get('status'))}</span>
        </div>
        <div class="loc">{esc(f.get('filePath'))}:{f.get('startLine', 0)}-{f.get('endLine', 0)} &middot; {esc(f.get('scannerName'))} ({esc(f.get('vulnerabilityId'))})</div>
        <p>{esc(f.get('description'))}</p>
        <p><strong>Impact:</strong> {esc(f.get('potentialImpact'))}</p>
        <p><strong>Remediation:</strong> {esc(f.get('recommendedSolution'))}</p>
        {snippet_html}
      </div>"""
        )

    findings_html = "\n".join(rows) if rows else "<p>No issues detected in this scan.</p>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CodeSentinel AI Report — {esc(scan.get('repoFullName'))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.55; }}
  .wrap {{ max-width: 1020px; margin: 0 auto; }}
  h1, h2 {{ color: #f8fafc; margin-top: 0; }}
  .meta-line {{ color: #94a3b8; font-size: 14px; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 28px; }}
  .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }}
  .kpi .lbl {{ font-size: 12px; color: #94a3b8; }}
  .kpi .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
  .section {{ margin-top: 32px; }}
  .finding {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 14px; }}
  .finding-head {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 6px; }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-left: auto; }}
  .loc {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; color: #93c5fd; margin-bottom: 10px; }}
  .sev {{ font-size: 12px; font-weight: 700; padding: 2px 8px; border-radius: 4px; }}
  .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
  .sev-high {{ background: #7c2d12; color: #fed7aa; }}
  .sev-medium {{ background: #78350f; color: #fde68a; }}
  .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .sev-informational {{ background: #334155; color: #cbd5e1; }}
  pre {{ background: #020617; color: #cbd5e1; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>CodeSentinel AI — Security & Engineering Audit Report</h1>
  <div class="meta-line">
    Repository: <strong>{esc(scan.get('repoFullName'))}</strong> &middot;
    Branch: <strong>{esc(scan.get('branch'))}</strong> &middot;
    Commit: <code>{esc(str(scan.get('commitSha', ''))[:12])}</code> &middot;
    Generated: {utc_now_iso()}
  </div>
  <h2>1. Executive Summary</h2>
  <div class="grid">
    <div class="kpi"><div class="lbl">Overall Health</div><div class="val">{scores.get('overallScore', 0)}/100</div></div>
    <div class="kpi"><div class="lbl">Security</div><div class="val">{scores.get('securityScore', 0)}/100</div></div>
    <div class="kpi"><div class="lbl">Reliability</div><div class="val">{scores.get('reliabilityScore', 0)}/100</div></div>
    <div class="kpi"><div class="lbl">Performance</div><div class="val">{scores.get('performanceScore', 0)}/100</div></div>
    <div class="kpi"><div class="lbl">Dependencies</div><div class="val">{scores.get('dependencyScore', 0)}/100</div></div>
  </div>
  <p>{esc(scores.get('methodologyNote'))}</p>
  <p>
    Active severity breakdown:
    <strong>{scores.get('criticalCount', 0)} Critical</strong> &middot;
    <strong>{scores.get('highCount', 0)} High</strong> &middot;
    <strong>{scores.get('mediumCount', 0)} Medium</strong> &middot;
    <strong>{scores.get('lowCount', 0)} Low</strong> &middot;
    <strong>{scores.get('infoCount', 0)} Informational</strong>
    across {scan.get('filesScanned', 0)} analyzed files.
  </p>
  <div class="section">
    <h2>2. Detailed Engineering Report ({len(findings)} Findings)</h2>
    {findings_html}
  </div>
</div>
</body>
</html>"""


def generate_pdf_report_bytes(scan: Dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=44, rightMargin=44, topMargin=44, bottomMargin=44)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleDark", parent=styles["Title"], textColor=colors.HexColor("#0F172A"), fontSize=18)
    h2_style = ParagraphStyle("H2Dark", parent=styles["Heading2"], textColor=colors.HexColor("#0F172A"), fontSize=13)
    meta_style = ParagraphStyle("Meta", parent=styles["Normal"], textColor=colors.HexColor("#475569"), fontSize=9)
    body_style = ParagraphStyle("Body", parent=styles["Normal"], textColor=colors.HexColor("#1E293B"), fontSize=9.5, leading=13)
    loc_style = ParagraphStyle("Loc", parent=styles["Normal"], textColor=colors.HexColor("#2563EB"), fontSize=8.5)
    fix_style = ParagraphStyle("Fix", parent=styles["Normal"], textColor=colors.HexColor("#0F766E"), fontSize=9, leading=12)

    esc = lambda v: html.escape(str(v or ""))
    scores = scan.get("scores") or {}
    findings = scan.get("findings") or []
    deps = scan.get("dependencies") or []

    story = [
        Paragraph("CodeSentinel AI — Audit Report", title_style),
        Spacer(1, 4),
        Paragraph(
            f"Repository: {esc(scan.get('repoFullName'))}  |  Branch: {esc(scan.get('branch'))}  |  "
            f"Commit: {esc(str(scan.get('commitSha', ''))[:12])}",
            meta_style,
        ),
        Paragraph(
            f"Scan ID: {esc(scan.get('id'))}  |  Date: {esc(scan.get('completedAt') or scan.get('startedAt'))}  |  "
            f"Files Scanned: {scan.get('filesScanned', 0)}",
            meta_style,
        ),
        Spacer(1, 14),
        Paragraph("1. Executive Summary", h2_style),
        Paragraph(
            f"Overall Health: <b>{scores.get('overallScore', 0)}/100</b> &nbsp;|&nbsp; "
            f"Security: {scores.get('securityScore', 0)}/100 &nbsp;|&nbsp; "
            f"Reliability: {scores.get('reliabilityScore', 0)}/100 &nbsp;|&nbsp; "
            f"Performance: {scores.get('performanceScore', 0)}/100 &nbsp;|&nbsp; "
            f"Dependencies: {scores.get('dependencyScore', 0)}/100",
            body_style,
        ),
        Spacer(1, 4),
        Paragraph(
            f"Severity Distribution: Critical ({scores.get('criticalCount', 0)}), "
            f"High ({scores.get('highCount', 0)}), Medium ({scores.get('mediumCount', 0)}), "
            f"Low ({scores.get('lowCount', 0)}), Info ({scores.get('infoCount', 0)})",
            body_style,
        ),
        Spacer(1, 4),
        Paragraph(esc(scores.get("methodologyNote")), meta_style),
        Spacer(1, 14),
        Paragraph("2. Risk-Prioritized Engineering Findings", h2_style),
        Spacer(1, 6),
    ]

    for idx, f in enumerate(findings[:35], start=1):
        story.append(
            Paragraph(
                f"<b>{idx}. [{esc(f.get('severity'))}] {esc(f.get('title'))}</b> "
                f"(Priority {f.get('priorityScore', 0)}/100)",
                body_style,
            )
        )
        story.append(
            Paragraph(
                f"{esc(f.get('filePath'))}:{f.get('startLine', 0)}-{f.get('endLine', 0)}  |  "
                f"Category: {esc(f.get('category'))}  |  Scanner: {esc(f.get('scannerName'))}  |  "
                f"Status: {esc(f.get('status'))}",
                loc_style,
            )
        )
        story.append(Paragraph(f"Impact: {esc(f.get('potentialImpact'))}", body_style))
        story.append(Paragraph(f"Remediation: {esc(f.get('recommendedSolution'))}", fix_style))
        story.append(Spacer(1, 8))

    if deps:
        story.append(PageBreak())
        story.append(Paragraph("3. Dependency &amp; OSV Vulnerability Summary", h2_style))
        story.append(Spacer(1, 6))
        for dep in deps[:40]:
            if dep.get("isVulnerable"):
                ids = ", ".join(str(v.get("id", "")) for v in (dep.get("vulnerabilities") or []))
                vuln_label = f"{len(dep.get('vulnerabilities') or [])} advisory ({ids}) -> Upgrade to {dep.get('recommendedUpgrade')}"
                style = ParagraphStyle("VulnDep", parent=body_style, textColor=colors.HexColor("#B91C1C"))
            else:
                vuln_label = "No known OSV advisories"
                style = body_style
            story.append(
                Paragraph(
                    f"- {esc(dep.get('name'))}@{esc(dep.get('version'))} "
                    f"[{esc(dep.get('ecosystem'))} / {esc(dep.get('manifestFile'))}]: {esc(vuln_label)}",
                    style,
                )
            )

    doc.build(story)
    return buf.getvalue()
