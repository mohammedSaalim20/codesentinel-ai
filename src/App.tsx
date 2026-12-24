import { useCallback, useEffect, useRef, useState } from 'react';
import {
  BarChart3,
  FileSearch,
  FolderGit2,
  LogOut,
  Menu,
  MessageSquareCode,
  Network,
  Play,
  ShieldCheck,
  UploadCloud,
  X,
} from 'lucide-react';
import type {
  FindingStatus,
  RepositoryInfo,
  ScanJobResult,
  ScanMode,
  ScanStageState,
} from '../shared/types';
import { api } from './services/api';
import { useAuth } from './contexts/AuthContext';
import { AnalyticsDashboard } from './components/AnalyticsDashboard';
import { RepositoryManager } from './components/RepositoryManager';
import { ZeroPullWorkspace } from './components/ZeroPullWorkspace';
import { ArchitectureExplorer } from './components/ArchitectureExplorer';
import { FindingExplorer } from './components/FindingExplorer';
import { AiSecurityWorkspace } from './components/AiSecurityWorkspace';

type NavSection = 'analytics' | 'repositories' | 'zeropull' | 'architecture' | 'findings' | 'ai';

export default function App() {
  const { user, signOut } = useAuth();
  const [section, setSection] = useState<NavSection>('analytics');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [findingCategoryFilter, setFindingCategoryFilter] = useState<string | undefined>(undefined);
  const [findingSearchFilter, setFindingSearchFilter] = useState<string>('');

  const [repositories, setRepositories] = useState<RepositoryInfo[]>([]);
  const [scans, setScans] = useState<ScanJobResult[]>([]);
  const [activeScan, setActiveScan] = useState<ScanJobResult | null>(null);
  const [history, setHistory] = useState<
    {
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
    }[]
  >([]);
  const [recurringIssues, setRecurringIssues] = useState<
    { title: string; category: string; count: number; severity: string }[]
  >([]);

  // Live SSE scan state (authenticated via Bearer fetch stream)
  const [activeJob, setActiveJob] = useState<ScanJobResult | null>(null);
  const [liveStages, setLiveStages] = useState<ScanStageState[]>([]);
  const [liveProgress, setLiveProgress] = useState(0);
  const [liveStatus, setLiveStatus] = useState<string>('idle');
  const streamAbortRef = useRef<AbortController | null>(null);

  const loadWorkspaceData = useCallback(async (preferredScanId?: string) => {
    if (!user?.uid) return;
    try {
      const [repoRes, scansRes, overviewRes] = await Promise.all([
        api.getRepositories(),
        api.getScans(),
        api.getOverviewAnalytics(preferredScanId),
      ]);
      setRepositories(repoRes.repositories);
      setScans(scansRes.scans);
      setActiveScan(overviewRes.activeScan);
      setHistory(overviewRes.history);
      setRecurringIssues(overviewRes.recurringIssues);
    } catch {
      // Server may still be initializing
    }
  }, [user?.uid]);

  // Reset all client state cleanly whenever the signed-in Google account changes
  useEffect(() => {
    streamAbortRef.current?.abort();
    setRepositories([]);
    setScans([]);
    setActiveScan(null);
    setHistory([]);
    setRecurringIssues([]);
    setActiveJob(null);
    setLiveStages([]);
    setLiveProgress(0);
    setLiveStatus('idle');
    setFindingCategoryFilter(undefined);
    setFindingSearchFilter('');

    if (user?.uid) {
      void loadWorkspaceData();
    }
    return () => {
      streamAbortRef.current?.abort();
    };
  }, [user?.uid, loadWorkspaceData]);

  const subscribeToScanProgress = useCallback(
    (scanId: string) => {
      streamAbortRef.current?.abort();
      const controller = new AbortController();
      streamAbortRef.current = controller;

      void api.streamScanProgress(
        scanId,
        controller.signal,
        (payload) => {
          setLiveStatus(payload.status);
          setLiveProgress(payload.progress);
          if (Array.isArray(payload.stages)) {
            setLiveStages(payload.stages);
          }

          if (
            payload.status === 'completed' ||
            payload.status === 'failed' ||
            payload.status === 'cancelled'
          ) {
            controller.abort();
            void loadWorkspaceData(payload.status === 'completed' ? scanId : undefined);
          }
        },
        () => {
          void loadWorkspaceData();
        },
      );
    },
    [loadWorkspaceData],
  );

  const handleStartScan = useCallback(
    async (params: {
      repoId: string;
      branch: string;
      commitSha?: string;
      scanMode: ScanMode;
      prNumber?: number;
      baseCommitSha?: string;
      aiEnabled: boolean;
    }) => {
      const res = await api.startScan(params);
      setActiveJob(res.scan);
      setLiveStages(res.scan.stages);
      setLiveProgress(res.scan.progress);
      setLiveStatus(res.scan.status);
      subscribeToScanProgress(res.scan.id);
    },
    [subscribeToScanProgress],
  );

  const handleCancelScan = useCallback(async (scanId: string) => {
    await api.cancelScan(scanId);
    setLiveStatus('cancelled');
  }, []);

  const handleQuickFixtureScan = useCallback(async () => {
    setSection('repositories');
    const targetId = repositories[0]?.id || 'fixture_vulnerable_shop';
    await handleStartScan({
      repoId: targetId,
      branch: repositories[0]?.defaultBranch || 'main',
      scanMode: 'full',
      aiEnabled: true,
    });
  }, [repositories, handleStartScan]);

  const handleUpdateFindingStatus = useCallback(
    async (findingId: string, status: FindingStatus) => {
      const res = await api.updateFindingStatus(findingId, status);
      setActiveScan((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          scores: res.updatedScores,
          findings: prev.findings.map((f) => (f.id === findingId ? res.finding : f)),
        };
      });
      void loadWorkspaceData(activeScan?.id);
    },
    [activeScan?.id, loadWorkspaceData],
  );

  const navItems: { id: NavSection; label: string; icon: typeof BarChart3 }[] = [
    { id: 'analytics', label: 'Analytics', icon: BarChart3 },
    { id: 'repositories', label: 'Repositories & Scans', icon: FolderGit2 },
    { id: 'zeropull', label: 'Zero-Pull CI/CD', icon: UploadCloud },
    { id: 'architecture', label: 'Architecture Map', icon: Network },
    { id: 'findings', label: 'Finding Explorer', icon: FileSearch },
    { id: 'ai', label: 'AI Security Lab', icon: MessageSquareCode },
  ];

  const isScanning = liveStatus === 'running' || liveStatus === 'queued';

  const breadcrumbLabel: Record<NavSection, string> = {
    analytics: 'Analytics & Health',
    repositories: 'Repositories & Scan Pipeline',
    zeropull: 'Zero-Pull CI/CD Results Ingestion',
    architecture: 'Architecture & Call Graph',
    findings: 'Finding Explorer',
    ai: 'AI Security Lab',
  };

  return (
    <div className="min-h-screen bg-[#0B1120] text-slate-100 flex">
      {/* Desktop Sidebar (240px) */}
      <aside className="hidden lg:flex lg:flex-col w-60 shrink-0 border-r border-slate-800 bg-[#0D1425]">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-800">
          <ShieldCheck className="w-5 h-5 text-blue-500 shrink-0" />
          <span className="font-display font-bold text-base tracking-tight text-slate-100 whitespace-nowrap">
            CodeSentinel AI
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setSection(item.id);
                  if (item.id !== 'findings') {
                    setFindingCategoryFilter(undefined);
                    setFindingSearchFilter('');
                  }
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-500'}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 space-y-3">
          {user && (
            <div className="flex items-center gap-2.5 min-w-0">
              {user.photoURL ? (
                <img
                  src={user.photoURL}
                  alt={user.displayName || 'Account avatar'}
                  referrerPolicy="no-referrer"
                  className="w-8 h-8 rounded-full border border-slate-700 shrink-0 object-cover"
                />
              ) : (
                <div className="w-8 h-8 rounded-full bg-blue-600/20 border border-blue-500/40 text-blue-300 flex items-center justify-center text-xs font-semibold shrink-0">
                  {(user.displayName || user.email || 'U').slice(0, 1).toUpperCase()}
                </div>
              )}
              <div className="min-w-0 flex-1">
                <div className="text-xs font-medium text-slate-200 truncate">
                  {user.displayName}
                </div>
                <div className="text-[11px] text-slate-500 truncate">
                  {user.email || (user.username ? `@${user.username}` : '')}
                  {' · '}
                  {user.provider === 'local'
                    ? 'Local'
                    : user.provider.charAt(0).toUpperCase() + user.provider.slice(1)}
                </div>
              </div>
            </div>
          )}
          <div className="flex items-center justify-between gap-2 text-xs text-slate-500">
            <span className="font-mono tabular-nums truncate">
              {repositories.length} repos · {scans.length} scans
            </span>
            <button
              type="button"
              onClick={() => void signOut()}
              className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              title="Sign out"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign out</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 w-64 bg-[#0D1425] border-r border-slate-800 flex flex-col">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800">
              <span className="font-display font-bold text-base text-slate-100">
                CodeSentinel AI
              </span>
              <button
                type="button"
                aria-label="Close navigation"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="p-3 space-y-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = section === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setSection(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 text-sm font-medium rounded-lg ${
                      active ? 'bg-slate-800 text-slate-100' : 'text-slate-400'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="mt-auto p-4 border-t border-slate-800 space-y-2">
              {user && (
                <div className="text-xs min-w-0">
                  <div className="font-medium text-slate-200 truncate">{user.displayName}</div>
                  <div className="text-[11px] text-slate-500 truncate">
                    {user.email || (user.username ? `@${user.username}` : '')}
                    {' · '}
                    {user.provider === 'local'
                      ? 'Local'
                      : user.provider.charAt(0).toUpperCase() + user.provider.slice(1)}
                  </div>
                </div>
              )}
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  void signOut();
                }}
                className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 rounded-lg cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign out
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Clean 1-row Top Bar */}
        <header className="h-16 px-5 lg:px-8 border-b border-slate-800 bg-[#0B1120] flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 text-slate-400 hover:text-slate-100"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">Workspace</span>
              <span className="text-slate-600 hidden sm:inline">/</span>
              <h1 className="font-display font-semibold text-slate-100 truncate">
                {breadcrumbLabel[section]}
              </h1>
            </div>
          </div>

          <button
            type="button"
            disabled={isScanning}
            onClick={() => void handleQuickFixtureScan()}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            {isScanning ? `Scanning ${liveProgress}%` : 'Run Scan'}
          </button>
        </header>

        {/* Active Viewport */}
        <main key={user?.uid} className="flex-1 p-5 lg:p-8 max-w-[1440px] w-full mx-auto">
          {section === 'analytics' && (
            <AnalyticsDashboard
              activeScan={activeScan}
              history={history}
              recurringIssues={recurringIssues}
              allScans={scans}
              onSelectScan={(scanId) => void loadWorkspaceData(scanId)}
              onStartQuickFixtureScan={() => void handleQuickFixtureScan()}
              onOpenFindings={(category) => {
                setFindingCategoryFilter(category);
                setSection('findings');
              }}
              isScanning={isScanning}
            />
          )}

          {section === 'repositories' && (
            <RepositoryManager
              repositories={repositories}
              activeJob={activeJob}
              liveStages={liveStages}
              liveProgress={liveProgress}
              liveStatus={liveStatus}
              onRefreshRepos={async () => {
                await loadWorkspaceData(activeScan?.id);
              }}
              onStartScan={handleStartScan}
              onCancelScan={handleCancelScan}
            />
          )}

          {section === 'zeropull' && (
            <ZeroPullWorkspace
              repositories={repositories}
              onScanIngested={async (scan) => {
                await loadWorkspaceData(scan.id);
              }}
            />
          )}

          {section === 'architecture' && (
            <ArchitectureExplorer
              activeScan={activeScan}
              onOpenFindingsForFile={(filePath) => {
                setFindingCategoryFilter('All');
                setFindingSearchFilter(filePath);
                setSection('findings');
              }}
            />
          )}

          {section === 'findings' && (
            <FindingExplorer
              activeScan={activeScan}
              initialCategory={findingCategoryFilter}
              initialSearch={findingSearchFilter}
              onFindingStatusUpdated={handleUpdateFindingStatus}
            />
          )}

          {section === 'ai' && <AiSecurityWorkspace activeScan={activeScan} />}
        </main>
      </div>
    </div>
  );
}
