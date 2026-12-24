import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Circle,
  Copy,
  GitBranch,
  Loader2,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  XCircle,
} from 'lucide-react';
import type {
  BranchInfo,
  RepositoryInfo,
  ScanJobResult,
  ScanMode,
  ScanStageState,
} from '../../shared/types';
import { api } from '../services/api';

interface RepositoryManagerProps {
  repositories: RepositoryInfo[];
  activeJob: ScanJobResult | null;
  liveStages: ScanStageState[];
  liveProgress: number;
  liveStatus: string;
  onRefreshRepos: () => Promise<void>;
  onStartScan: (params: {
    repoId: string;
    branch: string;
    commitSha?: string;
    scanMode: ScanMode;
    prNumber?: number;
    baseCommitSha?: string;
    aiEnabled: boolean;
  }) => Promise<void>;
  onCancelScan: (scanId: string) => Promise<void>;
}

export function RepositoryManager({
  repositories,
  activeJob,
  liveStages,
  liveProgress,
  liveStatus,
  onRefreshRepos,
  onStartScan,
  onCancelScan,
}: RepositoryManagerProps) {
  const [repoUrl, setRepoUrl] = useState('');
  const [accessToken, setAccessToken] = useState('');
  const [connectError, setConnectError] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);

  const [selectedRepoId, setSelectedRepoId] = useState<string>(repositories[0]?.id || '');
  const [branches, setBranches] = useState<BranchInfo[]>([]);
  const [selectedBranch, setSelectedBranch] = useState<string>('main');
  const [customRef, setCustomRef] = useState('');
  const [scanMode, setScanMode] = useState<ScanMode>('full');
  const [prNumber, setPrNumber] = useState('');
  const [baseCommitSha, setBaseCommitSha] = useState('');
  const [aiEnabled, setAiEnabled] = useState(true);
  const [scanError, setScanError] = useState<string | null>(null);

  const [cicdYaml, setCicdYaml] = useState('');
  const [copiedYaml, setCopiedYaml] = useState(false);

  const selectedRepo = repositories.find((r) => r.id === selectedRepoId) || repositories[0];

  useEffect(() => {
    if (!selectedRepoId && repositories[0]) {
      setSelectedRepoId(repositories[0].id);
    }
  }, [repositories, selectedRepoId]);

  useEffect(() => {
    if (!selectedRepo) return;
    let active = true;
    setSelectedBranch(selectedRepo.selectedBranch || selectedRepo.defaultBranch || 'main');
    api
      .getBranches(selectedRepo.id)
      .then((res) => {
        if (!active) return;
        setBranches(res.branches);
      })
      .catch(() => {
        if (active) setBranches([]);
      });
    api
      .getCicdWorkflow(selectedRepo.fullName, selectedRepo.defaultBranch || 'main')
      .then((res) => {
        if (active) setCicdYaml(res.yaml);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [selectedRepo?.id]);

  async function handleConnect(e: React.FormEvent) {
    e.preventDefault();
    if (!repoUrl.trim()) return;
    setConnecting(true);
    setConnectError(null);
    try {
      const res = await api.connectRepository({
        url: repoUrl.trim(),
        accessToken: accessToken.trim() || undefined,
      });
      await onRefreshRepos();
      setSelectedRepoId(res.repository.id);
      setBranches(res.branches);
      setSelectedBranch(res.repository.selectedBranch);
      setRepoUrl('');
      setAccessToken('');
    } catch (err) {
      setConnectError(err instanceof Error ? err.message : 'Failed to connect repository.');
    } finally {
      setConnecting(false);
    }
  }

  async function handleDeleteRepo(repoId: string) {
    try {
      await api.deleteRepository(repoId);
      await onRefreshRepos();
      if (selectedRepoId === repoId) {
        setSelectedRepoId(repositories.find((r) => r.id !== repoId)?.id || '');
      }
    } catch {
      // fixture repo is protected
    }
  }

  async function handleLaunchScan() {
    if (!selectedRepo) return;
    setScanError(null);
    try {
      await onStartScan({
        repoId: selectedRepo.id,
        branch: selectedBranch,
        commitSha: customRef.trim() || undefined,
        scanMode,
        prNumber: scanMode === 'pr' && prNumber ? Number(prNumber) : undefined,
        baseCommitSha: scanMode === 'incremental' && baseCommitSha.trim() ? baseCommitSha.trim() : undefined,
        aiEnabled,
      });
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to start scan.');
    }
  }

  const isRunning = liveStatus === 'running' || liveStatus === 'queued';

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Connect New Repository */}
        <form
          onSubmit={handleConnect}
          className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-100">Connect GitHub Repository</h2>
            <p className="text-xs text-slate-400 mt-1">
              Connect any public or private repository via HTTPS URL. Source files are analyzed transiently in memory and immediately discarded—only repo metadata, scores, and finding summaries are saved. Access tokens are encrypted in memory only.
            </p>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="repo-url" className="block text-xs font-medium text-slate-300">
              GitHub Repository URL or owner/repo
            </label>
            <input
              id="repo-url"
              type="text"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/fastapi/fastapi"
              className="w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="repo-pat" className="block text-xs font-medium text-slate-300">
              GitHub Personal Access Token (optional, private repos)
            </label>
            <input
              id="repo-pat"
              type="password"
              value={accessToken}
              onChange={(e) => setAccessToken(e.target.value)}
              placeholder="ghp_... (encrypted in transit & memory only)"
              className="w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
            />
          </div>

          {connectError && (
            <div className="text-xs text-red-300 bg-red-950/50 border border-red-900/60 rounded-lg p-3">
              {connectError}
            </div>
          )}

          <button
            type="submit"
            disabled={connecting || !repoUrl.trim()}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors cursor-pointer"
          >
            {connecting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
            {connecting ? 'Connecting...' : 'Connect Repository'}
          </button>

          <div className="pt-3 border-t border-slate-800 space-y-2">
            <div className="text-xs font-medium text-slate-400">Connected Repositories ({repositories.length})</div>
            <div className="divide-y divide-slate-800/70 max-h-60 overflow-y-auto">
              {repositories.map((repo) => (
                <div
                  key={repo.id}
                  onClick={() => setSelectedRepoId(repo.id)}
                  className={`py-2.5 px-2.5 flex items-center justify-between gap-2 rounded-lg cursor-pointer transition-colors ${
                    selectedRepo?.id === repo.id ? 'bg-slate-800/80' : 'hover:bg-slate-800/40'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-100 truncate flex items-center gap-1.5">
                      {repo.isPrivate && <Lock className="w-3 h-3 text-amber-400 shrink-0" />}
                      {repo.fullName}
                    </div>
                    <div className="text-xs text-slate-500 font-mono truncate">
                      {repo.provider} · {repo.defaultBranch} · {repo.fileCount} files
                    </div>
                  </div>
                  {repo.provider !== 'fixture' && (
                    <button
                      type="button"
                      aria-label={`Remove ${repo.fullName}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleDeleteRepo(repo.id);
                      }}
                      className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </form>

        {/* Scan Launcher & Repository Metadata */}
        <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5">
          {selectedRepo ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-800">
                <div>
                  <h2 className="text-base font-semibold text-slate-100">{selectedRepo.fullName}</h2>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-400 font-mono">
                    <span>Owner: {selectedRepo.owner}</span>
                    <span>·</span>
                    <span>{selectedRepo.fileCount} files</span>
                    <span>·</span>
                    <span>{selectedRepo.sizeKb} KB</span>
                    <span>·</span>
                    <span>SHA {selectedRepo.latestCommitSha.slice(0, 8)}</span>
                  </div>
                  <div className="mt-1.5 text-xs text-slate-400">
                    Languages: {selectedRepo.languages.join(', ') || 'Auto-detected on scan'}
                  </div>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  Updated {new Date(selectedRepo.lastUpdated).toLocaleDateString()}
                </span>
              </div>

              {/* Scan Configuration Controls */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="branch-select" className="block text-xs font-medium text-slate-300">
                    Target Branch
                  </label>
                  <div className="relative">
                    <select
                      id="branch-select"
                      value={selectedBranch}
                      onChange={(e) => setSelectedBranch(e.target.value)}
                      className="w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 font-mono focus:outline-none focus:border-blue-500"
                    >
                      {branches.length > 0 ? (
                        branches.map((b) => (
                          <option key={b.name} value={b.name}>
                            {b.name} {b.isDefault ? '(default)' : ''} — {b.commitSha.slice(0, 7)}
                          </option>
                        ))
                      ) : (
                        <option value={selectedRepo.defaultBranch}>{selectedRepo.defaultBranch}</option>
                      )}
                    </select>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="custom-ref" className="block text-xs font-medium text-slate-300">
                    Specific Commit SHA or Tag (optional)
                  </label>
                  <input
                    id="custom-ref"
                    type="text"
                    value={customRef}
                    onChange={(e) => setCustomRef(e.target.value)}
                    placeholder="Leave blank for branch HEAD"
                    className="w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 font-mono placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                  />
                </div>
              </div>

              {/* Scan Mode Selector */}
              <div className="space-y-2">
                <div className="text-xs font-medium text-slate-300">Analysis Scope</div>
                <div className="inline-flex items-center gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-lg">
                  {(
                    [
                      ['full', 'Full Repository'],
                      ['incremental', 'Incremental Diff'],
                      ['pr', 'Pull Request Review'],
                    ] as const
                  ).map(([m, lbl]) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => setScanMode(m)}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        scanMode === m ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>

                {scanMode === 'pr' && (
                  <input
                    type="number"
                    min={1}
                    value={prNumber}
                    onChange={(e) => setPrNumber(e.target.value)}
                    placeholder="Enter GitHub Pull Request number (e.g. 42)"
                    className="mt-2 w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 font-mono focus:outline-none focus:border-blue-500"
                  />
                )}

                {scanMode === 'incremental' && (
                  <input
                    type="text"
                    value={baseCommitSha}
                    onChange={(e) => setBaseCommitSha(e.target.value)}
                    placeholder="Base commit SHA or branch for diff (e.g. main)"
                    className="mt-2 w-full px-3 py-2 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 font-mono focus:outline-none focus:border-blue-500"
                  />
                )}
              </div>

              {/* Privacy Opt-Out Toggle */}
              <label className="flex items-start gap-3 p-3 bg-[#0B1120] border border-slate-800 rounded-lg cursor-pointer">
                <input
                  type="checkbox"
                  checked={aiEnabled}
                  onChange={(e) => setAiEnabled(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-900 text-blue-600"
                />
                <div className="text-xs">
                  <div className="font-medium text-slate-200">
                    Enable Gemini AI-Assisted Code Review & Remediation (Free Tier)
                  </div>
                  <div className="text-slate-400 mt-0.5">
                    Uncheck to run 100% local static SAST, secrets, quality, performance, and OSV dependency scanning without sending any source code to external AI models.
                  </div>
                </div>
              </label>

              {/* Pre-scan verification banner */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                <div className="text-xs text-slate-400 font-mono flex items-center gap-1.5">
                  <GitBranch className="w-3.5 h-3.5 text-blue-400" />
                  <span>
                    Target: {selectedRepo.fullName} @ {selectedBranch} ({(customRef || selectedRepo.latestCommitSha).slice(0, 8)})
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  {isRunning && activeJob && (
                    <button
                      type="button"
                      onClick={() => onCancelScan(activeJob.id)}
                      className="px-3.5 py-2 text-xs font-medium text-red-300 bg-red-950/60 hover:bg-red-900/60 border border-red-800/60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Cancel Scan
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={isRunning}
                    onClick={handleLaunchScan}
                    className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {isRunning ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <Play className="w-4 h-4" />
                    )}
                    {isRunning ? `Scanning (${liveProgress}%)` : 'Start Analysis'}
                  </button>
                </div>
              </div>

              {scanError && (
                <div className="text-xs text-red-300 bg-red-950/50 border border-red-900/60 rounded-lg p-3">
                  {scanError}
                </div>
              )}
            </>
          ) : (
            <p className="text-sm text-slate-400">Select or connect a repository to configure a scan.</p>
          )}
        </div>
      </div>

      {/* Live 12-Stage SSE Scan Monitor */}
      {liveStages.length > 0 && (
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Real-Time Analysis Pipeline {activeJob ? `(${activeJob.id})` : ''}
              </h3>
              <p className="text-xs text-slate-400 mt-0.5 font-mono">
                Status: {liveStatus} · Progress: {liveProgress}%
              </p>
            </div>
            {liveStatus === 'failed' && selectedRepo && (
              <button
                type="button"
                onClick={handleLaunchScan}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Retry Scan
              </button>
            )}
          </div>

          <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-blue-500 transition-all duration-300"
              style={{ width: `${Math.min(100, Math.max(2, liveProgress))}%` }}
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {liveStages.map((stage) => (
              <div
                key={stage.stageNumber}
                className="p-3 bg-[#0B1120] border border-slate-800/80 rounded-lg flex items-start gap-2.5"
              >
                {stage.status === 'completed' && (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                )}
                {stage.status === 'running' && (
                  <Loader2 className="w-4 h-4 text-blue-400 animate-spin shrink-0 mt-0.5" />
                )}
                {stage.status === 'failed' && (
                  <XCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                )}
                {(stage.status === 'pending' || stage.status === 'skipped') && (
                  <Circle className="w-4 h-4 text-slate-600 shrink-0 mt-0.5" />
                )}
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-200">
                    {stage.stageNumber}. {stage.name}
                  </div>
                  {stage.detail && (
                    <div className="text-xs text-slate-400 mt-0.5 break-words">{stage.detail}</div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* CI/CD Integration Generator */}
      {cicdYaml && (
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between gap-3 mb-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Zero-Pull GitHub Actions Security Gate
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Drop into <code className="text-slate-300">.github/workflows/codesentinel-zero-pull.yml</code> to scan inside GitHub&apos;s runner and push stripped SARIF results only (create your ingest token under <strong>Zero-Pull CI/CD</strong>).
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(cicdYaml);
                setCopiedYaml(true);
                setTimeout(() => setCopiedYaml(false), 1800);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" />
              {copiedYaml ? 'Copied' : 'Copy YAML'}
            </button>
          </div>
          <pre className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg text-xs font-mono text-slate-300 overflow-x-auto">
            {cicdYaml}
          </pre>
        </div>
      )}
    </div>
  );
}
