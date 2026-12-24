import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  KeyRound,
  Loader2,
  Play,
  Shield,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
import type { IngestTokenMeta, RepositoryInfo, ScanJobResult } from '../../shared/types';
import { api } from '../services/api';

interface ZeroPullWorkspaceProps {
  repositories: RepositoryInfo[];
  onScanIngested: (scan: ScanJobResult) => Promise<void>;
}

export function ZeroPullWorkspace({
  repositories,
  onScanIngested,
}: ZeroPullWorkspaceProps) {
  // Upload / Test Push state
  const [repoName, setRepoName] = useState(
    repositories[0]?.fullName && repositories[0].provider !== 'fixture'
      ? repositories[0].fullName
      : 'my-org/payments-backend',
  );
  const [branch, setBranch] = useState('main');
  const [commitSha, setCommitSha] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [ingesting, setIngesting] = useState(false);
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [ingestSuccess, setIngestSuccess] = useState<{
    scanId: string;
    repoFullName: string;
    findingsCount: number;
    overallScore: number;
    scanners: string[];
  } | null>(null);

  // Ingest Tokens state
  const [tokens, setTokens] = useState<IngestTokenMeta[]>([]);
  const [tokenLabel, setTokenLabel] = useState('');
  const [tokenScope, setTokenScope] = useState('*');
  const [creatingToken, setCreatingToken] = useState(false);
  const [newPlaintextToken, setNewPlaintextToken] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);

  // Workflow Generator state
  const [workflowTab, setWorkflowTab] = useState<'github' | 'cli'>('github');
  const [workflowYaml, setWorkflowYaml] = useState('');
  const [cliSnippet, setCliSnippet] = useState('');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [copiedCode, setCopiedCode] = useState(false);

  useEffect(() => {
    api
      .getIngestTokens()
      .then((res) => setTokens(res.tokens))
      .catch(() => {});
  }, []);

  useEffect(() => {
    const cleanRepo = repoName.trim() || 'owner/repository';
    const cleanBranch = branch.trim() || 'main';
    let active = true;
    api
      .getCicdWorkflow(cleanRepo, cleanBranch)
      .then((res) => {
        if (!active) return;
        setWorkflowYaml(res.yaml);
        setCliSnippet(res.cliSnippet);
        setEndpointUrl(res.endpointUrl);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [repoName, branch]);

  async function handleUploadReport(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFile || ingesting) return;
    setIngesting(true);
    setIngestError(null);
    setIngestSuccess(null);
    try {
      const res = await api.uploadZeroPullReport({
        file: selectedFile,
        repoFullName: repoName.trim() || 'local-ci/scanned-repo',
        branch: branch.trim() || 'main',
        commitSha: commitSha.trim() || undefined,
      });
      setIngestSuccess({
        scanId: res.scan.id,
        repoFullName: res.scan.repoFullName,
        findingsCount: res.scan.findings.length,
        overallScore: res.scan.scores.overallScore,
        scanners: res.scanners,
      });
      setSelectedFile(null);
      await onScanIngested(res.scan);
    } catch (err) {
      setIngestError(err instanceof Error ? err.message : 'SARIF ingestion failed.');
    } finally {
      setIngesting(false);
    }
  }

  async function handleSamplePush() {
    if (ingesting) return;
    setIngesting(true);
    setIngestError(null);
    setIngestSuccess(null);
    try {
      const res = await api.uploadZeroPullReport({
        repoFullName: repoName.trim() || 'my-org/payments-backend',
        branch: branch.trim() || 'main',
        commitSha: commitSha.trim() || undefined,
        useSampleSarif: true,
      });
      setIngestSuccess({
        scanId: res.scan.id,
        repoFullName: res.scan.repoFullName,
        findingsCount: res.scan.findings.length,
        overallScore: res.scan.scores.overallScore,
        scanners: res.scanners,
      });
      await onScanIngested(res.scan);
    } catch (err) {
      setIngestError(err instanceof Error ? err.message : 'Test push failed.');
    } finally {
      setIngesting(false);
    }
  }

  async function handleCreateToken(e: React.FormEvent) {
    e.preventDefault();
    if (creatingToken) return;
    setCreatingToken(true);
    try {
      const res = await api.createIngestToken({
        label: tokenLabel.trim() || 'GitHub Actions Zero-Pull Runner',
        repoScope: tokenScope.trim() || '*',
      });
      setNewPlaintextToken(res.token);
      setTokens((prev) => [res.meta, ...prev]);
      setTokenLabel('');
    } finally {
      setCreatingToken(false);
    }
  }

  async function handleRevokeToken(tokenId: string) {
    await api.revokeIngestToken(tokenId);
    setTokens((prev) => prev.filter((t) => t.id !== tokenId));
  }

  const activeSnippet = workflowTab === 'github' ? workflowYaml : cliSnippet;

  return (
    <div className="space-y-6">
      {/* Architecture Guarantee Banner */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Shield className="w-4 h-4 text-emerald-400 shrink-0" />
            Zero-Pull CI/CD Push Architecture (Recommended for Maximum Security)
          </div>
          <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">
            Your source code never enters CodeSentinel AI—not even transiently. Scanners (Semgrep, Gitleaks, Bandit, Trivy, OSV-Scanner) run inside your own isolated GitHub Actions runner or local terminal and push only stripped SARIF/JSON finding metadata to{' '}
            <code className="text-blue-300 font-mono">
              {endpointUrl ? `${endpointUrl}/api/ingest/results` : '/api/ingest/results'}
            </code>
            .
          </p>
        </div>
        <button
          type="button"
          disabled={ingesting}
          onClick={() => void handleSamplePush()}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
        >
          {ingesting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
          Simulate Zero-Pull SARIF Push
        </button>
      </div>

      {/* Row 1: Upload Local SARIF/JSON + Manage Ingest Tokens */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Direct SARIF / JSON Report Uploader */}
        <form
          onSubmit={handleUploadReport}
          className="lg:col-span-6 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4"
        >
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Upload SARIF 2.1.0 or JSON Scan Results
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Drop output from Semgrep, Bandit, Gitleaks, Trivy, CodeQL, or OSV-Scanner. Any embedded code snippets are stripped automatically before storage.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="zp-repo" className="block text-xs font-medium text-slate-300">
                Repository Name (owner/repo)
              </label>
              <input
                id="zp-repo"
                type="text"
                value={repoName}
                onChange={(e) => setRepoName(e.target.value)}
                placeholder="my-org/payments-backend"
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 font-mono focus:outline-none focus:border-blue-500"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="zp-branch" className="block text-xs font-medium text-slate-300">
                Branch
              </label>
              <input
                id="zp-branch"
                type="text"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                placeholder="main"
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 font-mono focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="zp-sha" className="block text-xs font-medium text-slate-300">
              Commit SHA (optional)
            </label>
            <input
              id="zp-sha"
              type="text"
              value={commitSha}
              onChange={(e) => setCommitSha(e.target.value)}
              placeholder="e.g. a1b2c3d4e5f6"
              className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 font-mono focus:outline-none focus:border-blue-500"
            />
          </div>

          <label className="block border border-dashed border-slate-700 hover:border-blue-500 bg-[#0B1120] rounded-lg p-5 text-center cursor-pointer transition-colors">
            <Upload className="w-5 h-5 text-slate-400 mx-auto mb-2" />
            <div className="text-xs font-medium text-slate-200">
              {selectedFile ? selectedFile.name : 'Choose .sarif or .json scan output file'}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              {selectedFile
                ? `${(selectedFile.size / 1024).toFixed(1)} KB · Ready to ingest`
                : 'Supports SARIF 2.1.0 (Semgrep, Gitleaks, Bandit, Trivy, OSV-Scanner, CodeQL)'}
            </div>
            <input
              type="file"
              accept=".sarif,.json,application/json"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              className="hidden"
            />
          </label>

          {ingestError && (
            <div className="text-xs text-red-300 bg-red-950/50 border border-red-900/60 rounded-lg p-3">
              {ingestError}
            </div>
          )}

          {ingestSuccess && (
            <div className="text-xs text-emerald-200 bg-emerald-950/40 border border-emerald-900/60 rounded-lg p-3 flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <div>
                Ingested <strong>{ingestSuccess.findingsCount}</strong> findings for{' '}
                <span className="font-mono">{ingestSuccess.repoFullName}</span> (Health Score{' '}
                <strong>{ingestSuccess.overallScore}/100</strong>) from{' '}
                {ingestSuccess.scanners.join(', ') || 'CI Scanner'}. Dashboard updated with zero source code stored.
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={!selectedFile || ingesting}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg cursor-pointer"
          >
            {ingesting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Upload className="w-4 h-4" />}
            {ingesting ? 'Ingesting Results...' : 'Ingest SARIF / JSON Report'}
          </button>
        </form>

        {/* Right: Scoped CI/CD Ingest API Tokens */}
        <div className="lg:col-span-6 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-blue-400" />
              CI/CD Ingest API Tokens (SHA-256 Hashed)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Create bearer tokens for GitHub Actions, GitLab CI, or local runners to authenticate against{' '}
              <code className="text-slate-300">POST /api/ingest/results</code>. Only SHA-256 hashes are stored.
            </p>
          </div>

          <form onSubmit={handleCreateToken} className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
            <input
              type="text"
              value={tokenLabel}
              onChange={(e) => setTokenLabel(e.target.value)}
              placeholder="Token label (e.g. Payments GitHub Action)"
              className="sm:col-span-5 px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
            />
            <input
              type="text"
              value={tokenScope}
              onChange={(e) => setTokenScope(e.target.value)}
              placeholder="Repo scope (* or owner/repo)"
              className="sm:col-span-4 px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 font-mono focus:outline-none focus:border-blue-500"
            />
            <button
              type="submit"
              disabled={creatingToken}
              className="sm:col-span-3 px-3 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg whitespace-nowrap cursor-pointer"
            >
              {creatingToken ? 'Generating...' : 'Generate Token'}
            </button>
          </form>

          {newPlaintextToken && (
            <div className="p-3.5 bg-amber-950/30 border border-amber-800/60 rounded-lg space-y-2">
              <div className="text-xs font-semibold text-amber-300">
                Copy this token now — it will never be shown again:
              </div>
              <div className="flex items-center gap-2">
                <code className="flex-1 px-2.5 py-1.5 bg-[#0B1120] border border-slate-800 rounded text-xs font-mono text-emerald-300 overflow-x-auto">
                  {newPlaintextToken}
                </code>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(newPlaintextToken);
                    setCopiedToken(true);
                    setTimeout(() => setCopiedToken(false), 1800);
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded cursor-pointer shrink-0"
                >
                  <Copy className="w-3.5 h-3.5" />
                  {copiedToken ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          )}

          <div className="pt-2 border-t border-slate-800 space-y-2">
            <div className="text-xs font-medium text-slate-400">
              Active Ingest Tokens ({tokens.length})
            </div>
            {tokens.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">
                No ingest tokens created yet. Generate one above and store it as{' '}
                <code className="text-slate-300">CODESENTINEL_INGEST_TOKEN</code> in your repository secrets.
              </p>
            ) : (
              <div className="divide-y divide-slate-800/80 max-h-56 overflow-y-auto">
                {tokens.map((tok) => (
                  <div
                    key={tok.id}
                    className="py-2.5 flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-200 truncate">{tok.label}</div>
                      <div className="text-[11px] font-mono text-slate-500 truncate">
                        {tok.prefix} · scope: {tok.repoScope} ·{' '}
                        {tok.lastUsedAt
                          ? `last used ${new Date(tok.lastUsedAt).toLocaleDateString()}`
                          : 'unused'}
                      </div>
                    </div>
                    <button
                      type="button"
                      aria-label={`Revoke ${tok.label}`}
                      onClick={() => void handleRevokeToken(tok.id)}
                      className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Row 2: Copy-Paste GitHub Actions / CLI Zero-Pull Setup */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-blue-400" />
              Zero-Pull Runner Configuration ({repoName || 'owner/repository'} @ {branch || 'main'})
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Scans run inside your own isolated CI/CD runner or terminal; snippets are stripped with <code className="text-slate-300">jq</code> before pushing results.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <div className="inline-flex items-center gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-lg">
              <button
                type="button"
                onClick={() => setWorkflowTab('github')}
                className={`px-3 py-1 text-xs font-medium rounded cursor-pointer ${
                  workflowTab === 'github'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                GitHub Actions YAML
              </button>
              <button
                type="button"
                onClick={() => setWorkflowTab('cli')}
                className={`px-3 py-1 text-xs font-medium rounded cursor-pointer ${
                  workflowTab === 'cli'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Local / GitLab CI CLI
              </button>
            </div>

            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(activeSnippet);
                setCopiedCode(true);
                setTimeout(() => setCopiedCode(false), 1800);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" />
              {copiedCode ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>

        <pre className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg text-xs font-mono text-slate-300 overflow-x-auto leading-relaxed">
          {activeSnippet}
        </pre>
      </div>
    </div>
  );
}
