import type {
  BranchInfo,
  ChatTurn,
  DeepResearchStatus,
  DocumentAuditResult,
  FindingStatus,
  RepositoryInfo,
  ScanJobResult,
  ScanMode,
  SemanticMatchItem,
  UnifiedFinding,
} from '../../shared/types';

type TokenProvider = (() => Promise<string | null>) | null;
let authTokenProvider: TokenProvider = null;

export function setAuthTokenProvider(provider: TokenProvider): void {
  authTokenProvider = provider;
}

async function getAuthHeaders(extra?: Record<string, string>): Promise<Record<string, string>> {
  const headers: Record<string, string> = { ...(extra || {}) };
  if (authTokenProvider) {
    const token = await authTokenProvider();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
  }
  return headers;
}

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const baseHeaders = (options?.headers as Record<string, string> | undefined) || {};
  const headers = await getAuthHeaders(baseHeaders);
  const resp = await fetch(url, { ...options, headers });
  const data = (await resp.json().catch(() => ({}))) as T & { error?: string };
  if (!resp.ok) {
    throw new Error(data.error || `Request failed (${resp.status})`);
  }
  return data;
}

export const api = {
  registerLocal: (payload: { username: string; password: string; displayName?: string }) =>
    requestJson<{
      token: string;
      user: {
        uid: string;
        email: string;
        name: string;
        emailVerified: boolean;
        provider: 'local';
        username: string;
      };
    }>('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  loginLocal: (payload: { username: string; password: string }) =>
    requestJson<{
      token: string;
      user: {
        uid: string;
        email: string;
        name: string;
        emailVerified: boolean;
        provider: 'local';
        username: string;
      };
    }>('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  logoutLocal: () =>
    requestJson<{ signedOut: boolean }>('/api/auth/logout', {
      method: 'POST',
    }),

  getRepositories: () =>
    requestJson<{ repositories: RepositoryInfo[] }>('/api/repositories'),

  connectRepository: (payload: { url: string; accessToken?: string; branch?: string }) =>
    requestJson<{ repository: RepositoryInfo; branches: BranchInfo[] }>(
      '/api/repositories/connect',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
    ),

  getBranches: (repoId: string) =>
    requestJson<{ branches: BranchInfo[] }>(`/api/repositories/${encodeURIComponent(repoId)}/branches`),

  deleteRepository: (repoId: string) =>
    requestJson<{ deleted: boolean }>(`/api/repositories/${encodeURIComponent(repoId)}`, {
      method: 'DELETE',
    }),

  getScans: (repoId?: string) =>
    requestJson<{ scans: ScanJobResult[] }>(
      repoId ? `/api/scans?repoId=${encodeURIComponent(repoId)}` : '/api/scans',
    ),

  getScan: (scanId: string) =>
    requestJson<{ scan: ScanJobResult }>(`/api/scans/${encodeURIComponent(scanId)}`),

  getScanArchitecture: (scanId: string) =>
    requestJson<{
      architecture: import('../../shared/types').ArchitectureGraph;
      source: string;
      repoFullName?: string;
      branch?: string;
      commitSha?: string;
    }>(`/api/scans/${encodeURIComponent(scanId)}/architecture`),

  startScan: (payload: {
    repoId: string;
    branch: string;
    commitSha?: string;
    scanMode: ScanMode;
    prNumber?: number;
    baseCommitSha?: string;
    aiEnabled: boolean;
  }) =>
    requestJson<{ scan: ScanJobResult }>('/api/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  cancelScan: (scanId: string) =>
    requestJson<{ cancelled: boolean }>(`/api/scans/${encodeURIComponent(scanId)}/cancel`, {
      method: 'POST',
    }),

  getOverviewAnalytics: (scanId?: string) =>
    requestJson<{
      activeScan: ScanJobResult | null;
      history: {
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
      }[];
      recurringIssues: {
        title: string;
        category: string;
        count: number;
        severity: string;
      }[];
    }>(
      scanId
        ? `/api/analytics/overview?scanId=${encodeURIComponent(scanId)}`
        : '/api/analytics/overview',
    ),

  updateFindingStatus: (findingId: string, status: FindingStatus, reason?: string) =>
    requestJson<{ finding: UnifiedFinding; updatedScores: ScanJobResult['scores'] }>(
      `/api/findings/${encodeURIComponent(findingId)}/status`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status, reason }),
      },
    ),

  getCicdWorkflow: (repo: string, branch: string) =>
    requestJson<{ yaml: string; cliSnippet: string; endpointUrl: string }>(
      `/api/cicd/workflow?repo=${encodeURIComponent(repo)}&branch=${encodeURIComponent(branch)}`,
    ),

  getIngestTokens: () =>
    requestJson<{ tokens: import('../../shared/types').IngestTokenMeta[] }>('/api/ingest/tokens'),

  createIngestToken: (payload: { label: string; repoScope?: string }) =>
    requestJson<{ token: string; meta: import('../../shared/types').IngestTokenMeta }>(
      '/api/ingest/tokens',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
    ),

  revokeIngestToken: (tokenId: string) =>
    requestJson<{ revoked: boolean }>(`/api/ingest/tokens/${encodeURIComponent(tokenId)}`, {
      method: 'DELETE',
    }),

  uploadZeroPullReport: async (params: {
    file?: File;
    repoFullName: string;
    branch: string;
    commitSha?: string;
    useSampleSarif?: boolean;
  }) => {
    const form = new FormData();
    form.append('repoFullName', params.repoFullName);
    form.append('branch', params.branch);
    if (params.commitSha) form.append('commitSha', params.commitSha);
    if (params.useSampleSarif) form.append('useSampleSarif', 'true');
    if (params.file) form.append('report', params.file);

    const headers = await getAuthHeaders();
    const resp = await fetch('/api/ingest/upload', {
      method: 'POST',
      headers,
      body: form,
    });
    const data = (await resp.json().catch(() => ({}))) as {
      ingested: boolean;
      scan: ScanJobResult;
      repository: RepositoryInfo;
      scanners: string[];
      error?: string;
    };
    if (!resp.ok) throw new Error(data.error || `SARIF ingestion failed (${resp.status})`);
    return data;
  },

  quickTriage: (payload: {
    title: string;
    severity: string;
    filePath: string;
    codeSnippet: string;
    question?: string;
  }) =>
    requestJson<{ summary: string; quickFix: string; latencyMs: number; model: string }>(
      '/api/ai/quick-triage',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
    ),

  sendChat: (payload: {
    model: string;
    history: ChatTurn[];
    message: string;
    scanId?: string;
  }) =>
    requestJson<{ reply: string; model: string; latencyMs: number }>('/api/ai/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  getDocuments: () =>
    requestJson<{ documents: DocumentAuditResult[] }>('/api/ai/documents'),

  deleteDocument: (docId: string) =>
    requestJson<{ deleted: boolean }>(`/api/ai/documents/${encodeURIComponent(docId)}`, {
      method: 'DELETE',
    }),

  analyzeDocument: async (file: File, question?: string) => {
    const form = new FormData();
    form.append('file', file);
    if (question?.trim()) form.append('question', question.trim());
    const headers = await getAuthHeaders();
    const resp = await fetch('/api/ai/analyze-document', {
      method: 'POST',
      headers,
      body: form,
    });
    const data = (await resp.json().catch(() => ({}))) as {
      audit: DocumentAuditResult;
      answer?: string;
      error?: string;
    };
    if (!resp.ok) throw new Error(data.error || `Document analysis failed (${resp.status})`);
    return data;
  },

  semanticSearch: (payload: { query: string; scanId?: string }) =>
    requestJson<{ matches: SemanticMatchItem[]; indexedCount?: number; note?: string }>(
      '/api/ai/semantic-search',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
    ),

  runResearch: (topic: string) =>
    requestJson<DeepResearchStatus>('/api/ai/research', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ topic }),
    }),

  getReportDownloadUrl: (scanId: string, format: 'pdf' | 'html' | 'csv' | 'json') =>
    `/api/reports/${encodeURIComponent(scanId)}/download?format=${format}`,

  downloadReport: async (scanId: string, format: 'pdf' | 'html' | 'csv' | 'json') => {
    const headers = await getAuthHeaders();
    const resp = await fetch(
      `/api/reports/${encodeURIComponent(scanId)}/download?format=${format}`,
      { headers },
    );
    if (!resp.ok) {
      const errData = (await resp.json().catch(() => ({}))) as { error?: string };
      throw new Error(errData.error || `Report download failed (${resp.status})`);
    }
    const blob = await resp.blob();
    const contentDisp = resp.headers.get('Content-Disposition') || '';
    const match = contentDisp.match(/filename="([^"]+)"/);
    const filename = match?.[1] || `codesentinel_${scanId}.${format}`;
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
  },

  streamScanProgress: async (
    scanId: string,
    signal: AbortSignal,
    onFrame: (payload: {
      status: string;
      progress: number;
      stages: import('../../shared/types').ScanStageState[];
    }) => void,
    onError: () => void,
  ) => {
    try {
      const headers = await getAuthHeaders({ Accept: 'text/event-stream' });
      const resp = await fetch(`/api/scans/${encodeURIComponent(scanId)}/progress`, {
        headers,
        signal,
      });
      if (!resp.ok || !resp.body) {
        onError();
        return;
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const events = buffer.split('\n\n');
        buffer = events.pop() || '';
        for (const evt of events) {
          const line = evt
            .split('\n')
            .find((l) => l.startsWith('data:'));
          if (!line) continue;
          const jsonStr = line.slice(5).trim();
          if (!jsonStr) continue;
          try {
            onFrame(JSON.parse(jsonStr));
          } catch {
            // ignore malformed frame
          }
        }
      }
    } catch {
      if (!signal.aborted) {
        onError();
      }
    }
  },
};
