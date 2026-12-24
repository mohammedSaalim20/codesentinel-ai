import { useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Download,
  ExternalLink,
  Play,
  ShieldAlert,
} from 'lucide-react';
import type { Data } from 'plotly.js-dist-min';
import type { ScanJobResult } from '../../shared/types';
import { PlotlyChart } from './PlotlyChart';
import { api } from '../services/api';

interface HistoryPoint {
  scanId: string;
  timestamp: string;
  branch: string;
  commitSha: string;
  overallScore: number;
  securityScore: number;
  reliabilityScore: number;
  performanceScore: number;
  dependencyScore: number;
  totalFindings: number;
}

interface AnalyticsDashboardProps {
  activeScan: ScanJobResult | null;
  history: HistoryPoint[];
  recurringIssues: { title: string; category: string; count: number; severity: string }[];
  allScans: ScanJobResult[];
  onSelectScan: (scanId: string) => void;
  onStartQuickFixtureScan: () => void;
  onOpenFindings: (category?: string) => void;
  isScanning: boolean;
}

type SubTab = 'overview' | 'security' | 'performance' | 'quality' | 'dependencies';

function scoreColorClass(score: number): string {
  if (score >= 80) return 'text-emerald-400';
  if (score >= 55) return 'text-amber-400';
  return 'text-red-400';
}

function severityTextColor(sev: string): string {
  switch (sev) {
    case 'Critical':
      return 'text-red-400';
    case 'High':
      return 'text-orange-400';
    case 'Medium':
      return 'text-amber-400';
    case 'Low':
      return 'text-sky-400';
    default:
      return 'text-slate-400';
  }
}

export function AnalyticsDashboard({
  activeScan,
  history,
  recurringIssues,
  allScans,
  onSelectScan,
  onStartQuickFixtureScan,
  onOpenFindings,
  isScanning,
}: AnalyticsDashboardProps) {
  const [subTab, setSubTab] = useState<SubTab>('overview');

  // Compute historical delta vs previous completed scan on same repo
  const scoreDelta = useMemo(() => {
    if (!activeScan || history.length < 2) return null;
    const idx = history.findIndex((h) => h.scanId === activeScan.id);
    if (idx <= 0) return null;
    const prev = history[idx - 1];
    return {
      overall: activeScan.scores.overallScore - prev.overallScore,
      security: activeScan.scores.securityScore - prev.securityScore,
      reliability: activeScan.scores.reliabilityScore - prev.reliabilityScore,
      performance: activeScan.scores.performanceScore - prev.performanceScore,
      dependency: activeScan.scores.dependencyScore - prev.dependencyScore,
      prevCommit: prev.commitSha,
    };
  }, [activeScan, history]);

  if (!activeScan) {
    return (
      <div className="border border-slate-800 bg-[#111827] rounded-xl p-10 max-w-3xl">
        <h2 className="text-xl font-semibold text-slate-100">
          No repository scans completed yet
        </h2>
        <p className="mt-2 text-sm text-slate-400 leading-relaxed max-w-2xl">
          Connect any public or private GitHub repository, or run an instant analysis against the built-in vulnerable commerce API benchmark to inspect live security, secrets, quality, performance, and OSV dependency analytics.
        </p>
        <div className="mt-6 flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={isScanning}
            onClick={onStartQuickFixtureScan}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-4 h-4" />
            {isScanning ? 'Running Benchmark Scan...' : 'Run Benchmark Fixture Scan'}
          </button>
        </div>
      </div>
    );
  }

  const { scores, findings, dependencies, fileMetrics } = activeScan;

  // Chart datasets
  const severityDonutData: Data[] = [
    {
      type: 'pie',
      hole: 0.62,
      labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
      values: [
        scores.criticalCount,
        scores.highCount,
        scores.mediumCount,
        scores.lowCount,
        scores.infoCount,
      ],
      marker: {
        colors: ['#EF4444', '#F97316', '#F59E0B', '#38BDF8', '#64748B'],
      },
      textinfo: 'label+value',
      textfont: { color: '#F8FAFC', size: 11 },
      hovertemplate: '%{label}: %{value} active findings (%{percent})<extra></extra>',
    },
  ];

  const categories = ['Security', 'Secrets', 'Code Quality', 'Performance', 'Dependency'] as const;
  const categoryCounts = categories.map(
    (cat) => findings.filter((f) => f.category === cat).length,
  );
  const categoryBarData: Data[] = [
    {
      type: 'bar',
      x: [...categories],
      y: categoryCounts,
      marker: {
        color: ['#EF4444', '#F43F5E', '#3B82F6', '#F59E0B', '#8B5CF6'],
      },
      hovertemplate: '%{x}: %{y} findings<extra></extra>',
    },
  ];

  const trendLineData: Data[] = [
    {
      type: 'scatter',
      mode: 'lines+markers',
      name: 'Overall Health',
      x: history.map((h, i) => `#${i + 1} (${h.commitSha})`),
      y: history.map((h) => h.overallScore),
      line: { color: '#3B82F6', width: 2.5 },
      marker: { size: 7 },
    },
    {
      type: 'scatter',
      mode: 'lines+markers',
      name: 'Security',
      x: history.map((h, i) => `#${i + 1} (${h.commitSha})`),
      y: history.map((h) => h.securityScore),
      line: { color: '#10B981', width: 2, dash: 'dot' },
      marker: { size: 6 },
    },
    {
      type: 'scatter',
      mode: 'lines+markers',
      name: 'Performance',
      x: history.map((h, i) => `#${i + 1} (${h.commitSha})`),
      y: history.map((h) => h.performanceScore),
      line: { color: '#F59E0B', width: 2, dash: 'dash' },
      marker: { size: 6 },
    },
  ];

  // Security Heatmap: Files x Issue Categories
  const topFiles = fileMetrics.slice(0, 10);
  const heatmapData: Data[] = [
    {
      type: 'heatmap',
      x: ['Security & Secrets', 'Code Quality', 'Performance'],
      y: topFiles.map((f) => f.filePath),
      z: topFiles.map((f) => [f.securityIssues, f.qualityIssues, f.performanceIssues]),
      colorscale: [
        [0, '#0F172A'],
        [0.35, '#1D4ED8'],
        [0.7, '#D97706'],
        [1, '#DC2626'],
      ],
      hovertemplate: '%{y}<br>%{x}: %{z} issues<extra></extra>',
      showscale: true,
    },
  ];

  // Performance / Quality Scatter Plot: Complexity vs Issues
  const scatterData: Data[] = [
    {
      type: 'scatter',
      mode: 'markers',
      x: fileMetrics.map((f) => f.linesOfCode),
      y: fileMetrics.map((f) => f.cyclomaticComplexity),
      text: fileMetrics.map(
        (f) => `${f.filePath} (${f.language}) — ${f.totalIssues} total issues`,
      ),
      marker: {
        size: fileMetrics.map((f) => Math.max(10, Math.min(34, 10 + f.totalIssues * 4))),
        color: fileMetrics.map((f) => f.totalIssues),
        colorscale: [
          [0, '#10B981'],
          [0.5, '#F59E0B'],
          [1, '#EF4444'],
        ],
        showscale: true,
        line: { color: '#0B1120', width: 1 },
      },
      hovertemplate: '%{text}<br>LOC: %{x}, Complexity: %{y}<extra></extra>',
    },
  ];

  const perfFindings = findings.filter((f) => f.category === 'Performance');
  const perfDetectionCounts = [
    perfFindings.filter((f) => f.detectionMethod === 'static').length,
    perfFindings.filter((f) => f.detectionMethod === 'ai-inferred').length,
    perfFindings.filter((f) => f.detectionMethod === 'runtime-measured').length,
  ];
  const perfMethodBar: Data[] = [
    {
      type: 'bar',
      x: ['Statically Identified', 'AI-Inferred', 'Runtime-Measured'],
      y: perfDetectionCounts,
      marker: { color: ['#F59E0B', '#3B82F6', '#10B981'] },
    },
  ];

  const vulnerableDeps = dependencies.filter((d) => d.isVulnerable);
  const healthyDepsCount = dependencies.length - vulnerableDeps.length;
  const depDonutData: Data[] = [
    {
      type: 'pie',
      hole: 0.6,
      labels: ['Vulnerable Packages', 'Clean Packages'],
      values: [vulnerableDeps.length, healthyDepsCount],
      marker: { colors: ['#EF4444', '#10B981'] },
      textinfo: 'label+value',
      textfont: { color: '#F8FAFC', size: 11 },
    },
  ];

  const qualityComplexityBar: Data[] = [
    {
      type: 'bar',
      orientation: 'h',
      y: topFiles.map((f) => f.filePath),
      x: topFiles.map((f) => f.cyclomaticComplexity),
      marker: { color: '#3B82F6' },
      hovertemplate: '%{y}: complexity %{x}<extra></extra>',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Scan selector & Report Export strip */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-400 font-mono">
            <span className="text-slate-200 font-medium">{activeScan.repoFullName}</span>
            <span aria-hidden="true">·</span>
            <span>branch {activeScan.branch}</span>
            <span aria-hidden="true">·</span>
            <span>commit {activeScan.commitSha.slice(0, 8)}</span>
            <span aria-hidden="true">·</span>
            <span>{activeScan.filesScanned} files scanned</span>
            <span aria-hidden="true">·</span>
            <span>{(activeScan.durationMs / 1000).toFixed(1)}s</span>
          </div>
          <h2 className="mt-1 text-xl font-semibold text-slate-100">
            Repository Health & Intelligence
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {allScans.length > 1 && (
            <select
              aria-label="Select historical scan"
              value={activeScan.id}
              onChange={(e) => onSelectScan(e.target.value)}
              className="px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-lg text-slate-200 font-mono focus:outline-none focus:border-blue-500"
            >
              {allScans
                .filter((s) => s.status === 'completed')
                .map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.repoFullName} · {s.branch} ({s.commitSha.slice(0, 7)}) — {s.scores.overallScore}/100
                  </option>
                ))}
            </select>
          )}
          {(['pdf', 'html', 'csv', 'json'] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              onClick={() => void api.downloadReport(activeScan.id, fmt)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-[#111827] hover:bg-slate-800 border border-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              {fmt.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      {/* Deterministic Health Score KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        {[
          { label: 'Overall Health', value: scores.overallScore, delta: scoreDelta?.overall },
          { label: 'Security', value: scores.securityScore, delta: scoreDelta?.security },
          { label: 'Reliability', value: scores.reliabilityScore, delta: scoreDelta?.reliability },
          { label: 'Performance', value: scores.performanceScore, delta: scoreDelta?.performance },
          { label: 'Dependencies', value: scores.dependencyScore, delta: scoreDelta?.dependency },
        ].map((kpi) => (
          <div
            key={kpi.label}
            className="bg-[#111827] border border-slate-800 rounded-xl p-4"
          >
            <div className="text-xs text-slate-400">{kpi.label}</div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className={`text-2xl font-bold font-mono tabular-nums ${scoreColorClass(kpi.value)}`}>
                {kpi.value}
              </span>
              <span className="text-xs text-slate-500 font-mono">/100</span>
              {kpi.delta !== undefined && kpi.delta !== null && kpi.delta !== 0 && (
                <span
                  className={`ml-auto text-xs font-mono tabular-nums ${
                    kpi.delta > 0 ? 'text-emerald-400' : 'text-red-400'
                  }`}
                >
                  {kpi.delta > 0 ? `+${kpi.delta}` : kpi.delta}
                </span>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Sub-navigation segmented control */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="inline-flex items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-lg overflow-x-auto max-w-full">
          {(
            [
              ['overview', 'Overview'],
              ['security', 'Security'],
              ['performance', 'Performance'],
              ['quality', 'Code Quality'],
              ['dependencies', 'Dependencies'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setSubTab(id)}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                subTab === id
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3 text-xs text-slate-400 font-mono tabular-nums">
          <span className="text-red-400">{scores.criticalCount} Critical</span>
          <span aria-hidden="true">·</span>
          <span className="text-orange-400">{scores.highCount} High</span>
          <span aria-hidden="true">·</span>
          <span className="text-amber-400">{scores.mediumCount} Medium</span>
          <span aria-hidden="true">·</span>
          <span className="text-sky-400">{scores.lowCount} Low</span>
        </div>
      </div>

      {/* OVERVIEW TAB */}
      {subTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-semibold text-slate-100">
                  Active Findings by Severity
                </h3>
                <button
                  type="button"
                  onClick={() => onOpenFindings()}
                  className="inline-flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
                >
                  Explore all {findings.length} <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>
              <PlotlyChart data={severityDonutData} height={270} />
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-100 mb-2">
                Security vs Quality & Dependency Breakdown
              </h3>
              <PlotlyChart
                data={categoryBarData}
                height={270}
                layout={{
                  xaxis: { gridcolor: '#1E293B' },
                  yaxis: { gridcolor: '#1E293B', title: { text: 'Findings' } },
                }}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-[#111827] border border-slate-800 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-100 mb-1">
                Historical Score Comparison
              </h3>
              <p className="text-xs text-slate-400 mb-3">
                Tracks deterministic health trends across scans on {activeScan.repoFullName}.
              </p>
              <PlotlyChart
                data={trendLineData}
                height={260}
                layout={{
                  yaxis: { range: [0, 105], gridcolor: '#1E293B', title: { text: 'Score (0–100)' } },
                  xaxis: { gridcolor: '#1E293B' },
                  legend: { orientation: 'h', y: -0.22 },
                }}
              />
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-100 mb-3">
                Top Recurring Issues
              </h3>
              <div className="divide-y divide-slate-800/80">
                {recurringIssues.slice(0, 6).map((item) => (
                  <div key={item.title} className="py-2.5 flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-200 truncate">
                        {item.title}
                      </div>
                      <div className="text-xs text-slate-500 mt-0.5">
                        <span className={severityTextColor(item.severity)}>{item.severity}</span>
                        <span className="mx-1.5">·</span>
                        <span>{item.category}</span>
                      </div>
                    </div>
                    <span className="font-mono text-xs text-slate-300 tabular-nums shrink-0">
                      {item.count}x
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="text-xs text-slate-500 border-t border-slate-800 pt-3">
            Scoring methodology: {scores.methodologyNote}
          </div>
        </div>
      )}

      {/* SECURITY TAB */}
      {subTab === 'security' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-100 mb-1">
                File Risk Concentration Heatmap
              </h3>
              <p className="text-xs text-slate-400 mb-3">
                Identifies modules with the highest combined security, secrets, and reliability exposure.
              </p>
              <PlotlyChart
                data={heatmapData}
                height={320}
                layout={{ margin: { t: 10, r: 20, b: 40, l: 170 } }}
              />
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-slate-100">
                  Security & Secrets Summary
                </h3>
                <button
                  type="button"
                  onClick={() => onOpenFindings('Security')}
                  className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
                >
                  Filter Security Findings
                </button>
              </div>
              <div className="divide-y divide-slate-800/80">
                {findings
                  .filter((f) => f.category === 'Security' || f.category === 'Secrets')
                  .slice(0, 8)
                  .map((f) => (
                    <div key={f.id} className="py-2.5 flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-slate-200 truncate">{f.title}</div>
                        <div className="text-xs text-slate-500 font-mono truncate mt-0.5">
                          {f.filePath}:{f.startLine} · {f.vulnerabilityId}
                        </div>
                      </div>
                      <span className={`text-xs font-medium shrink-0 ${severityTextColor(f.severity)}`}>
                        {f.severity}
                      </span>
                    </div>
                  ))}
                {findings.filter((f) => f.category === 'Security' || f.category === 'Secrets').length === 0 && (
                  <p className="text-xs text-slate-400 py-4">No security or secrets findings in this scan.</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* PERFORMANCE TAB */}
      {subTab === 'performance' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-100 mb-1">
                Detection Basis (Static vs AI vs Runtime)
              </h3>
              <p className="text-xs text-slate-400 mb-3">
                Static complexity and N+1 risks are strictly separated from runtime-measured latency.
              </p>
              <PlotlyChart
                data={perfMethodBar}
                height={280}
                layout={{
                  xaxis: { gridcolor: '#1E293B' },
                  yaxis: { gridcolor: '#1E293B', title: { text: 'Issues' } },
                }}
              />
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-100 mb-1">
                Lines of Code vs Complexity & Risk Density
              </h3>
              <p className="text-xs text-slate-400 mb-3">
                Marker size and color reflect total risk count per file.
              </p>
              <PlotlyChart
                data={scatterData}
                height={280}
                layout={{
                  xaxis: { gridcolor: '#1E293B', title: { text: 'Lines of Code' } },
                  yaxis: { gridcolor: '#1E293B', title: { text: 'Cyclomatic Complexity' } },
                }}
              />
            </div>
          </div>

          <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
            <h3 className="text-sm font-semibold text-slate-100 mb-3">
              Identified Performance Bottlenecks ({perfFindings.length})
            </h3>
            <div className="divide-y divide-slate-800">
              {perfFindings.map((f) => (
                <div key={f.id} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <div className="text-sm font-medium text-slate-200">{f.title}</div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      <span className="font-mono text-slate-300">{f.filePath}:{f.startLine}</span>
                      <span className="mx-1.5">·</span>
                      <span>Method: {f.detectionMethod}</span>
                      <span className="mx-1.5">·</span>
                      <span>{f.scannerName}</span>
                    </div>
                  </div>
                  <span className={`text-xs font-medium ${severityTextColor(f.severity)}`}>
                    {f.severity} · Priority {f.priorityScore}
                  </span>
                </div>
              ))}
              {perfFindings.length === 0 && (
                <p className="text-xs text-slate-400 py-4">No static performance bottlenecks detected.</p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* CODE QUALITY TAB */}
      {subTab === 'quality' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
            <h3 className="text-sm font-semibold text-slate-100 mb-2">
              Cyclomatic Complexity by File
            </h3>
            <PlotlyChart
              data={qualityComplexityBar}
              height={320}
              layout={{
                margin: { t: 10, r: 20, b: 40, l: 170 },
                xaxis: { gridcolor: '#1E293B', title: { text: 'Complexity' } },
              }}
            />
          </div>

          <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
            <h3 className="text-sm font-semibold text-slate-100 mb-3">
              Maintainability & Reliability Findings
            </h3>
            <div className="divide-y divide-slate-800">
              {findings
                .filter((f) => f.category === 'Code Quality')
                .map((f) => (
                  <div key={f.id} className="py-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium text-slate-200">{f.title}</span>
                      <span className={`text-xs font-medium ${severityTextColor(f.severity)}`}>
                        {f.severity}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500 font-mono mt-0.5">
                      {f.filePath}:{f.startLine} · {f.scannerName}
                    </div>
                    <p className="text-xs text-slate-400 mt-1">{f.recommendedSolution}</p>
                  </div>
                ))}
              {findings.filter((f) => f.category === 'Code Quality').length === 0 && (
                <p className="text-xs text-slate-400 py-4">No code quality issues reported.</p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* DEPENDENCIES TAB */}
      {subTab === 'dependencies' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-100 mb-1">
                Dependency Risk Distribution
              </h3>
              <p className="text-xs text-slate-400 mb-2">
                Live lookup via OSV.dev ({dependencies.length} total packages).
              </p>
              <PlotlyChart data={depDonutData} height={250} />
            </div>

            <div className="lg:col-span-2 bg-[#111827] border border-slate-800 rounded-xl p-5 overflow-x-auto">
              <h3 className="text-sm font-semibold text-slate-100 mb-3">
                Discovered Packages & Authoritative OSV Advisories
              </h3>
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 pr-3 font-medium">Package</th>
                    <th className="py-2 pr-3 font-medium">Installed</th>
                    <th className="py-2 pr-3 font-medium">Ecosystem</th>
                    <th className="py-2 pr-3 font-medium">Advisories</th>
                    <th className="py-2 font-medium">Recommended Upgrade</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {dependencies.map((dep) => (
                    <tr key={`${dep.ecosystem}-${dep.name}-${dep.version}`} className="hover:bg-slate-800/40">
                      <td className="py-2.5 pr-3 font-mono text-slate-200">{dep.name}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400 tabular-nums">{dep.version}</td>
                      <td className="py-2.5 pr-3 text-slate-400">{dep.ecosystem}</td>
                      <td className="py-2.5 pr-3">
                        {dep.isVulnerable ? (
                          <div className="space-y-1">
                            {dep.vulnerabilities.map((v) => (
                              <div key={v.id} className="flex items-center gap-1.5">
                                <ShieldAlert className="w-3.5 h-3.5 text-red-400 shrink-0" />
                                <a
                                  href={v.advisoryUrl}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="font-mono text-red-300 hover:underline inline-flex items-center gap-1"
                                >
                                  {v.id}
                                  <ExternalLink className="w-3 h-3" />
                                </a>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <span className="text-emerald-400">Clean (OSV)</span>
                        )}
                      </td>
                      <td className="py-2.5 font-mono text-slate-300">
                        {dep.isVulnerable ? `>= ${dep.recommendedUpgrade}` : '—'}
                      </td>
                    </tr>
                  ))}
                  {dependencies.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-6 text-slate-400">
                        No supported dependency manifests (package.json, requirements.txt, pyproject.toml, go.mod, Cargo.toml) were found in this scan.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
