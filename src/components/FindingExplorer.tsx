import { useEffect, useMemo, useState } from 'react';
import {
  Download,
  ExternalLink,
  Loader2,
  Search,
  Zap,
} from 'lucide-react';
import type {
  FindingStatus,
  ScanJobResult,
  UnifiedFinding,
} from '../../shared/types';
import { api } from '../services/api';

interface FindingExplorerProps {
  activeScan: ScanJobResult | null;
  initialCategory?: string;
  initialSearch?: string;
  onFindingStatusUpdated: (findingId: string, status: FindingStatus) => Promise<void>;
}

const SEVERITIES = ['All', 'Critical', 'High', 'Medium', 'Low', 'Informational'] as const;
const CATEGORIES = ['All', 'Security', 'Secrets', 'Code Quality', 'Performance', 'Dependency'] as const;
const STATUSES: FindingStatus[] = ['Open', 'In Progress', 'Fixed', 'Accepted Risk', 'False Positive'];

function sevColor(sev: string): string {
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

export function FindingExplorer({
  activeScan,
  initialCategory,
  initialSearch,
  onFindingStatusUpdated,
}: FindingExplorerProps) {
  const [search, setSearch] = useState(initialSearch || '');
  const [severityFilter, setSeverityFilter] = useState<string>('All');
  const [categoryFilter, setCategoryFilter] = useState<string>(initialCategory || 'All');
  const [statusFilter, setStatusFilter] = useState<string>('All');
  const [sortBy, setSortBy] = useState<'priority' | 'severity' | 'file'>('priority');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [updatingStatus, setUpdatingStatus] = useState(false);

  // Instant Flash-Lite quick triage state
  const [triageLoading, setTriageLoading] = useState(false);
  const [triageResult, setTriageResult] = useState<{
    findingId: string;
    summary: string;
    quickFix: string;
    latencyMs: number;
    model: string;
  } | null>(null);
  const [triageError, setTriageError] = useState<string | null>(null);

  useEffect(() => {
    if (initialCategory) {
      setCategoryFilter(initialCategory);
    }
  }, [initialCategory]);

  useEffect(() => {
    if (initialSearch !== undefined) {
      setSearch(initialSearch);
    }
  }, [initialSearch]);

  const findings = activeScan?.findings || [];

  const filtered = useMemo(() => {
    const sevRank: Record<string, number> = {
      Critical: 5,
      High: 4,
      Medium: 3,
      Low: 2,
      Informational: 1,
    };

    const list = findings.filter((f) => {
      if (severityFilter !== 'All' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'All' && f.category !== categoryFilter) return false;
      if (statusFilter !== 'All' && f.status !== statusFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        const hay = `${f.title} ${f.filePath} ${f.description} ${f.vulnerabilityId} ${f.scannerName}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return list.sort((a, b) => {
      if (sortBy === 'priority') return b.priorityScore - a.priorityScore;
      if (sortBy === 'severity') return (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0);
      return a.filePath.localeCompare(b.filePath);
    });
  }, [findings, severityFilter, categoryFilter, statusFilter, search, sortBy]);

  const selectedFinding: UnifiedFinding | null =
    filtered.find((f) => f.id === selectedId) || filtered[0] || null;

  async function handleStatusChange(finding: UnifiedFinding, nextStatus: FindingStatus) {
    setUpdatingStatus(true);
    try {
      await onFindingStatusUpdated(finding.id, nextStatus);
    } finally {
      setUpdatingStatus(false);
    }
  }

  async function handleQuickTriage(finding: UnifiedFinding) {
    setTriageLoading(true);
    setTriageError(null);
    try {
      const res = await api.quickTriage({
        title: finding.title,
        severity: finding.severity,
        filePath: finding.filePath,
        codeSnippet: finding.codeSnippet || finding.description,
        question: finding.codeSnippet ? undefined : `Provide root-cause triage and a safe fix pattern for: ${finding.description}`,
      });
      setTriageResult({ findingId: finding.id, ...res });
    } catch (err) {
      setTriageError(err instanceof Error ? err.message : 'Quick triage failed.');
    } finally {
      setTriageLoading(false);
    }
  }

  if (!activeScan) {
    return (
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-8">
        <h2 className="text-base font-semibold text-slate-100">No findings available yet</h2>
        <p className="text-sm text-slate-400 mt-1">
          Run a repository scan first to explore prioritized security, quality, performance, and dependency findings.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Filter & Export Toolbar */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-4 flex flex-col xl:flex-row xl:items-center gap-3 justify-between">
        <div className="flex flex-wrap items-center gap-2.5 flex-1">
          <div className="relative flex-1 min-w-[220px] max-w-sm">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search title, file, CWE, CVE..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
            />
          </div>

          <select
            aria-label="Filter severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-200"
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                Severity: {s}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-200"
          >
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                Category: {c}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-200"
          >
            <option value="All">Status: All</option>
            {STATUSES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>

          <select
            aria-label="Sort findings"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'priority' | 'severity' | 'file')}
            className="px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-200"
          >
            <option value="priority">Sort: Risk Priority</option>
            <option value="severity">Sort: Severity</option>
            <option value="file">Sort: File Path</option>
          </select>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span className="text-xs text-slate-400 font-mono tabular-nums mr-1">
            {filtered.length} / {findings.length} shown
          </span>
          <button
            type="button"
            onClick={() => void api.downloadReport(activeScan.id, 'csv')}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {/* Split Master-Detail Explorer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left List */}
        <div className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
          <div className="max-h-[720px] overflow-y-auto divide-y divide-slate-800/80">
            {filtered.map((item) => {
              const active = selectedFinding?.id === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSelectedId(item.id);
                    setTriageError(null);
                  }}
                  className={`w-full text-left p-4 transition-colors cursor-pointer ${
                    active ? 'bg-slate-800/90' : 'hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs font-mono">
                    <span className={`font-semibold ${sevColor(item.severity)}`}>
                      {item.severity}
                    </span>
                    <span className="text-slate-500 tabular-nums">
                      Priority {item.priorityScore} · {item.status}
                    </span>
                  </div>
                  <div className="mt-1 text-sm font-medium text-slate-100 leading-snug">
                    {item.title}
                  </div>
                  <div className="mt-1.5 text-xs text-slate-400 font-mono truncate">
                    {item.filePath}:{item.startLine} · {item.category}
                  </div>
                </button>
              );
            })}

            {filtered.length === 0 && (
              <div className="p-8 text-center text-xs text-slate-400">
                No findings match the current filters.
              </div>
            )}
          </div>
        </div>

        {/* Right Detailed Inspector */}
        <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-5">
          {selectedFinding ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-800">
                <div className="space-y-1.5 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs font-mono">
                    <span className={`font-semibold ${sevColor(selectedFinding.severity)}`}>
                      {selectedFinding.severity}
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-300">{selectedFinding.category}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-400">Confidence: {selectedFinding.confidence}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-400">Method: {selectedFinding.detectionMethod}</span>
                    {selectedFinding.aiVerification && (
                      <>
                        <span className="text-slate-600">·</span>
                        <span className="text-blue-400">AI: {selectedFinding.aiVerification}</span>
                      </>
                    )}
                  </div>
                  <h3 className="text-lg font-semibold text-slate-100 leading-snug">
                    {selectedFinding.title}
                  </h3>
                  <div className="text-xs font-mono text-blue-300">
                    {selectedFinding.filePath} (lines {selectedFinding.startLine}–{selectedFinding.endLine}) · {selectedFinding.vulnerabilityId}
                  </div>
                </div>

                {/* Status Workflow Control */}
                <div className="shrink-0">
                  <label htmlFor="finding-status" className="block text-[11px] text-slate-400 mb-1">
                    Triage Status
                  </label>
                  <select
                    id="finding-status"
                    disabled={updatingStatus}
                    value={selectedFinding.status}
                    onChange={(e) =>
                      void handleStatusChange(selectedFinding, e.target.value as FindingStatus)
                    }
                    className="px-3 py-1.5 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                  >
                    {STATUSES.map((st) => (
                      <option key={st} value={st}>
                        {st}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Explanation, Impact, Cascading Risk */}
              <div className="space-y-3 text-sm">
                <div>
                  <div className="text-xs font-semibold text-slate-300 mb-1">Why this is problematic</div>
                  <p className="text-slate-300 leading-relaxed text-xs sm:text-sm">
                    {selectedFinding.description}
                  </p>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
                  <div>
                    <div className="text-xs font-semibold text-slate-300 mb-1">Potential Impact</div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      {selectedFinding.potentialImpact}
                    </p>
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-slate-300 mb-1">Recommended Fix</div>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {selectedFinding.recommendedSolution}
                    </p>
                  </div>
                </div>

                {selectedFinding.cascadingFailureRisk && (
                  <div className="p-3 bg-[#0B1120] border border-slate-800 rounded-lg">
                    <div className="text-xs font-semibold text-amber-300 mb-1">
                      Cascading Failure Risk (AI Context Review)
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      {selectedFinding.cascadingFailureRisk}
                    </p>
                  </div>
                )}
              </div>

              {/* Location & Suggested Safe Remediation Pattern */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-300">
                    Finding Location & Safe Remediation Pattern (Read-Only)
                  </span>
                  <span className="text-[11px] text-slate-500 font-mono">
                    {selectedFinding.scannerName}
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="bg-[#0B1120] border border-slate-800 rounded-lg overflow-hidden">
                    <div className="px-3 py-1.5 bg-slate-900/70 border-b border-slate-800 text-[11px] font-mono text-slate-300">
                      Source Location ({selectedFinding.filePath}:{selectedFinding.startLine})
                    </div>
                    {selectedFinding.codeSnippet ? (
                      <pre className="p-3 text-xs font-mono text-slate-300 overflow-x-auto leading-relaxed">
                        {selectedFinding.codeSnippet}
                      </pre>
                    ) : (
                      <div className="p-3 text-xs text-slate-400 leading-relaxed space-y-1.5">
                        <p className="text-slate-300 font-medium">
                          Zero source-code retention enabled.
                        </p>
                        <p>
                          Repository files are analyzed transiently in memory and discarded immediately after scanning — raw code is never stored.
                        </p>
                        <p className="font-mono text-[11px] text-blue-300 pt-1">
                          {selectedFinding.filePath} (lines {selectedFinding.startLine}–{selectedFinding.endLine})
                        </p>
                      </div>
                    )}
                  </div>

                  <div className="bg-[#0B1120] border border-emerald-900/40 rounded-lg overflow-hidden">
                    <div className="px-3 py-1.5 bg-emerald-950/30 border-b border-emerald-900/40 text-[11px] font-mono text-emerald-300">
                      Suggested Safe Fix Pattern
                    </div>
                    <pre className="p-3 text-xs font-mono text-emerald-200/90 overflow-x-auto leading-relaxed">
                      {selectedFinding.suggestedCode || '// Follow remediation instructions above.'}
                    </pre>
                  </div>
                </div>
              </div>

              {/* Low-Latency Gemini 3.1 Flash-Lite Instant Triage */}
              <div className="pt-3 border-t border-slate-800 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <button
                    type="button"
                    disabled={triageLoading}
                    onClick={() => void handleQuickTriage(selectedFinding)}
                    className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors cursor-pointer"
                  >
                    {triageLoading ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Zap className="w-3.5 h-3.5" />
                    )}
                    {triageLoading
                      ? 'Running Fast Triage...'
                      : 'Instant Triage & Patch (Flash-Lite)'}
                  </button>

                  {selectedFinding.referenceUrl && (
                    <a
                      href={selectedFinding.referenceUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-xs text-blue-400 hover:underline"
                    >
                      Reference Documentation <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  )}
                </div>

                {triageError && (
                  <div className="text-xs text-red-300 bg-red-950/40 border border-red-900/50 rounded-lg p-3">
                    {triageError}
                  </div>
                )}

                {triageResult && triageResult.findingId === selectedFinding.id && (
                  <div className="p-4 bg-[#0B1120] border border-blue-900/50 rounded-lg space-y-2">
                    <div className="flex items-center justify-between text-xs font-mono text-blue-300">
                      <span>Fast AI Triage ({triageResult.model})</span>
                      <span className="tabular-nums">{triageResult.latencyMs} ms</span>
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">{triageResult.summary}</p>
                    {triageResult.quickFix && (
                      <pre className="p-2.5 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-emerald-300 overflow-x-auto">
                        {triageResult.quickFix}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            </>
          ) : (
            <p className="text-sm text-slate-400">Select a finding on the left to inspect evidence and remediation.</p>
          )}
        </div>
      </div>
    </div>
  );
}
