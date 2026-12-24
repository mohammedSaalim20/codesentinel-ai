import { useEffect, useRef, useState } from 'react';
import {
  ExternalLink,
  FileText,
  Globe,
  Loader2,
  MessageSquare,
  Search,
  Send,
  Trash2,
  Upload,
} from 'lucide-react';
import type {
  ChatTurn,
  DeepResearchStatus,
  DocumentAuditResult,
  ScanJobResult,
  SemanticMatchItem,
} from '../../shared/types';
import { api } from '../services/api';

interface AiSecurityWorkspaceProps {
  activeScan: ScanJobResult | null;
  initialTab?: 'chat' | 'documents' | 'search' | 'research';
}

export function AiSecurityWorkspace({
  activeScan,
  initialTab = 'chat',
}: AiSecurityWorkspaceProps) {
  const [tab, setTab] = useState<'chat' | 'documents' | 'search' | 'research'>(initialTab);

  // Multi-turn Chat State
  const [chatModel, setChatModel] = useState<'gemini-4-hydrogen' | 'gemini-3.1-flash-lite'>(
    'gemini-4-hydrogen',
  );
  const [chatHistory, setChatHistory] = useState<ChatTurn[]>([
    {
      role: 'model',
      text: 'I am CodeSentinel AI, grounded in your active repository scan. Ask me to prioritize remediations, explain attack paths, refactor N+1 queries, or draft secure unit tests.',
      model: 'gemini-4-hydrogen',
      timestamp: new Date().toISOString(),
    },
  ]);
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const chatEndRef = useRef<HTMLDivElement | null>(null);

  // Document Audit State
  const [documents, setDocuments] = useState<DocumentAuditResult[]>([]);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [docQuestion, setDocQuestion] = useState('');
  const [docLoading, setDocLoading] = useState(false);
  const [docError, setDocError] = useState<string | null>(null);
  const [latestAnswer, setLatestAnswer] = useState<string | null>(null);
  const [activeDoc, setActiveDoc] = useState<DocumentAuditResult | null>(null);

  // Semantic Search State
  const [searchQuery, setSearchQuery] = useState('');
  const [searchMatches, setSearchMatches] = useState<SemanticMatchItem[]>([]);
  const [searchIndexed, setSearchIndexed] = useState<number>(0);
  const [searchLoading, setSearchLoading] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);

  // Free Web-Grounded Research State
  const [researchTopic, setResearchTopic] = useState('');
  const [researchLoading, setResearchLoading] = useState(false);
  const [researchResult, setResearchResult] = useState<DeepResearchStatus | null>(null);
  const [researchError, setResearchError] = useState<string | null>(null);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    api
      .getDocuments()
      .then((res) => {
        setDocuments(res.documents);
        if (res.documents[0] && !activeDoc) setActiveDoc(res.documents[0]);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [chatHistory]);

  async function handleSendChat(e: React.FormEvent) {
    e.preventDefault();
    if (!chatInput.trim() || chatLoading) return;
    const message = chatInput.trim();
    const userTurn: ChatTurn = {
      role: 'user',
      text: message,
      timestamp: new Date().toISOString(),
    };
    const nextHistory = [...chatHistory, userTurn];
    setChatHistory(nextHistory);
    setChatInput('');
    setChatLoading(true);
    setChatError(null);

    try {
      const res = await api.sendChat({
        model: chatModel,
        history: chatHistory,
        message,
        scanId: activeScan?.id,
      });
      setChatHistory([
        ...nextHistory,
        {
          role: 'model',
          text: res.reply,
          model: `${res.model} · ${res.latencyMs}ms`,
          timestamp: new Date().toISOString(),
        },
      ]);
    } catch (err) {
      setChatError(err instanceof Error ? err.message : 'Chat request failed.');
    } finally {
      setChatLoading(false);
    }
  }

  async function handleAnalyzeDoc(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFile || docLoading) return;
    setDocLoading(true);
    setDocError(null);
    setLatestAnswer(null);

    try {
      const res = await api.analyzeDocument(selectedFile, docQuestion);
      setDocuments((prev) => [res.audit, ...prev]);
      setActiveDoc(res.audit);
      if (res.answer) setLatestAnswer(res.answer);
      setSelectedFile(null);
      setDocQuestion('');
    } catch (err) {
      setDocError(err instanceof Error ? err.message : 'Document analysis failed.');
    } finally {
      setDocLoading(false);
    }
  }

  async function handleDeleteDoc(docId: string) {
    await api.deleteDocument(docId);
    setDocuments((prev) => prev.filter((d) => d.id !== docId));
    if (activeDoc?.id === docId) setActiveDoc(null);
  }

  async function handleSemanticSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!searchQuery.trim() || searchLoading) return;
    setSearchLoading(true);
    setSearchError(null);
    try {
      const res = await api.semanticSearch({
        query: searchQuery.trim(),
        scanId: activeScan?.id,
      });
      setSearchMatches(res.matches);
      setSearchIndexed(res.indexedCount || 0);
      if (res.note) setSearchError(res.note);
    } catch (err) {
      setSearchError(err instanceof Error ? err.message : 'Semantic search failed.');
    } finally {
      setSearchLoading(false);
    }
  }

  async function handleRunResearch(e: React.FormEvent) {
    e.preventDefault();
    if (!researchTopic.trim() || researchLoading) return;
    setResearchLoading(true);
    setResearchError(null);
    try {
      const res = await api.runResearch(researchTopic.trim());
      setResearchResult(res);
    } catch (err) {
      setResearchError(err instanceof Error ? err.message : 'Research request failed.');
    } finally {
      setResearchLoading(false);
    }
  }

  return (
    <div className="space-y-5">
      {/* Sub-tab bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-lg overflow-x-auto max-w-full">
          {(
            [
              ['chat', 'Security Chat', MessageSquare],
              ['documents', 'Document Auditor', FileText],
              ['search', 'Semantic Search', Search],
              ['research', 'Web CVE Research', Globe],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                tab === id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {label}
            </button>
          ))}
        </div>

        <span className="text-xs text-slate-400 font-mono">
          {activeScan
            ? `Context: ${activeScan.repoFullName} (${activeScan.findings.length} findings)`
            : 'No scan context loaded yet'}
        </span>
      </div>

      {/* 1. MULTI-TURN SECURITY CHAT */}
      {tab === 'chat' && (
        <div className="bg-[#111827] border border-slate-800 rounded-xl flex flex-col h-[640px]">
          <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Security Architect & Remediation Assistant
              </h2>
              <p className="text-xs text-slate-400">
                Grounded in your active scan findings using free-tier Gemini models.
              </p>
            </div>
            <div className="inline-flex items-center gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-lg">
              <button
                type="button"
                onClick={() => setChatModel('gemini-4-hydrogen')}
                className={`px-2.5 py-1 text-xs rounded cursor-pointer ${
                  chatModel === 'gemini-4-hydrogen'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Balanced (Hydrogen)
              </button>
              <button
                type="button"
                onClick={() => setChatModel('gemini-3.1-flash-lite')}
                className={`px-2.5 py-1 text-xs rounded cursor-pointer ${
                  chatModel === 'gemini-3.1-flash-lite'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Fast (Flash-Lite)
              </button>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-5 space-y-4">
            {chatHistory.map((turn, idx) => (
              <div
                key={`${turn.timestamp}-${idx}`}
                className={`flex ${turn.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                <div
                  className={`max-w-[82%] rounded-xl px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
                    turn.role === 'user'
                      ? 'bg-blue-600 text-white'
                      : 'bg-[#0B1120] border border-slate-800 text-slate-200'
                  }`}
                >
                  {turn.text}
                  {turn.model && (
                    <div className="mt-2 text-[11px] font-mono text-slate-500">
                      {turn.model}
                    </div>
                  )}
                </div>
              </div>
            ))}
            {chatLoading && (
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Loader2 className="w-4 h-4 animate-spin text-blue-400" />
                Analyzing repository context...
              </div>
            )}
            <div ref={chatEndRef} />
          </div>

          {chatError && (
            <div className="mx-5 mb-2 text-xs text-red-300 bg-red-950/50 border border-red-900/60 rounded-lg p-2.5">
              {chatError}
            </div>
          )}

          <form
            onSubmit={handleSendChat}
            className="p-4 border-t border-slate-800 flex items-center gap-2.5"
          >
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask about SQL injection fixes, N+1 batching, or risk prioritization..."
              className="flex-1 px-3.5 py-2.5 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
            />
            <button
              type="submit"
              disabled={chatLoading || !chatInput.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Send className="w-4 h-4" />
              Send
            </button>
          </form>
        </div>
      )}

      {/* 2. DOCUMENT & FILE SECURITY AUDITOR */}
      {tab === 'documents' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <form
            onSubmit={handleAnalyzeDoc}
            className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4"
          >
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Audit Architecture, Compliance & Pen-Test Files
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Upload PDF, Word (.docx), Excel (.xlsx), PowerPoint (.pptx), or Markdown/Text specs for structured extraction and grounded Q&A using Gemini 4 Hydrogen.
              </p>
            </div>

            <label className="block border border-dashed border-slate-700 hover:border-blue-500 bg-[#0B1120] rounded-lg p-5 text-center cursor-pointer transition-colors">
              <Upload className="w-5 h-5 text-slate-400 mx-auto mb-2" />
              <div className="text-xs font-medium text-slate-200">
                {selectedFile ? selectedFile.name : 'Choose PDF, DOCX, XLSX, PPTX, or TXT file'}
              </div>
              <div className="text-[11px] text-slate-500 mt-1">
                {selectedFile
                  ? `${(selectedFile.size / 1024).toFixed(1)} KB`
                  : 'Up to 15 MB · Analyzed directly on server'}
              </div>
              <input
                type="file"
                accept=".pdf,.docx,.xlsx,.pptx,.txt,.md"
                onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                className="hidden"
              />
            </label>

            <div className="space-y-1.5">
              <label htmlFor="doc-q" className="block text-xs font-medium text-slate-300">
                Specific Question (optional)
              </label>
              <input
                id="doc-q"
                type="text"
                value={docQuestion}
                onChange={(e) => setDocQuestion(e.target.value)}
                placeholder="e.g. Which SOC2 controls or auth boundaries are missing?"
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>

            {docError && (
              <div className="text-xs text-red-300 bg-red-950/50 border border-red-900/60 rounded-lg p-3">
                {docError}
              </div>
            )}

            <button
              type="submit"
              disabled={!selectedFile || docLoading}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg cursor-pointer"
            >
              {docLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileText className="w-4 h-4" />}
              {docLoading ? 'Analyzing Document...' : 'Analyze Document'}
            </button>

            <div className="pt-3 border-t border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-400">
                Analyzed Documents ({documents.length})
              </div>
              <div className="divide-y divide-slate-800/80 max-h-56 overflow-y-auto">
                {documents.map((doc) => (
                  <div
                    key={doc.id}
                    onClick={() => setActiveDoc(doc)}
                    className={`py-2.5 px-2 flex items-center justify-between gap-2 rounded-lg cursor-pointer ${
                      activeDoc?.id === doc.id ? 'bg-slate-800/80' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-200 truncate">{doc.fileName}</div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {doc.riskCount} high/critical · {(doc.sizeBytes / 1024).toFixed(0)} KB
                      </div>
                    </div>
                    <button
                      type="button"
                      aria-label={`Delete ${doc.fileName}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleDeleteDoc(doc.id);
                      }}
                      className="p-1 text-slate-500 hover:text-red-400 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </form>

          <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-5">
            {activeDoc ? (
              <>
                <div className="pb-3 border-b border-slate-800">
                  <h3 className="text-base font-semibold text-slate-100">{activeDoc.fileName}</h3>
                  <div className="text-xs text-slate-400 font-mono mt-1">
                    {activeDoc.mimeType} · {(activeDoc.sizeBytes / 1024).toFixed(1)} KB · Analyzed{' '}
                    {new Date(activeDoc.analyzedAt).toLocaleString()}
                  </div>
                </div>

                {latestAnswer && (
                  <div className="p-4 bg-[#0B1120] border border-blue-900/50 rounded-lg">
                    <div className="text-xs font-semibold text-blue-300 mb-1">Grounded Answer</div>
                    <p className="text-xs text-slate-200 leading-relaxed whitespace-pre-wrap">
                      {latestAnswer}
                    </p>
                  </div>
                )}

                <div>
                  <div className="text-xs font-semibold text-slate-300 mb-1.5">Executive Summary</div>
                  <p className="text-sm text-slate-300 leading-relaxed whitespace-pre-wrap">
                    {activeDoc.summary}
                  </p>
                </div>

                {activeDoc.extractedControls.length > 0 && (
                  <div>
                    <div className="text-xs font-semibold text-slate-300 mb-2">
                      Extracted Controls & Key Points
                    </div>
                    <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                      {activeDoc.extractedControls.map((ctrl, idx) => (
                        <li key={idx}>{ctrl}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {activeDoc.structuredFindings.length > 0 && (
                  <div>
                    <div className="text-xs font-semibold text-slate-300 mb-2">
                      Structured Risk Observations
                    </div>
                    <div className="divide-y divide-slate-800">
                      {activeDoc.structuredFindings.map((sf, idx) => (
                        <div key={idx} className="py-3 space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="font-semibold text-slate-200">{sf.area}</span>
                            <span className="font-mono text-amber-400">{sf.severity}</span>
                          </div>
                          <p className="text-xs text-slate-400">{sf.observation}</p>
                          <p className="text-xs text-emerald-300/90">Fix: {sf.recommendation}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            ) : (
              <p className="text-sm text-slate-400">
                Upload a PDF, Word, Excel, or PowerPoint file to extract security controls and risk observations.
              </p>
            )}
          </div>
        </div>
      )}

      {/* 3. SMART SEMANTIC SEARCH (gemini-embedding-2) */}
      {tab === 'search' && (
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Semantic Findings & Audit Search (Gemini Embedding 2)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Computes server-side vector embeddings and ranks scan findings and audited documents by exact cosine similarity without storing repository source code.
            </p>
          </div>

          <form onSubmit={handleSemanticSearch} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="e.g. database query inside loop causing slow checkout, or hardcoded credentials..."
              className="flex-1 px-3.5 py-2.5 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
            />
            <button
              type="submit"
              disabled={searchLoading || !searchQuery.trim()}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
            >
              {searchLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
              {searchLoading ? 'Computing Embeddings...' : 'Match by Similarity'}
            </button>
          </form>

          {searchError && (
            <div className="text-xs text-amber-300 bg-amber-950/40 border border-amber-900/50 rounded-lg p-3">
              {searchError}
            </div>
          )}

          {searchMatches.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs text-slate-400 font-mono">
                Ranked {searchMatches.length} matches from {searchIndexed} indexed embeddings
              </div>
              <div className="divide-y divide-slate-800">
                {searchMatches.slice(0, 12).map((m) => (
                  <div key={m.id} className="py-3.5 flex items-start justify-between gap-4">
                    <div className="min-w-0">
                      <div className="text-xs font-mono text-slate-400">
                        <span className="text-blue-400 uppercase">{m.type}</span>
                        <span className="mx-1.5">·</span>
                        <span>{m.subtitle}</span>
                      </div>
                      <div className="text-sm font-medium text-slate-100 mt-0.5">{m.title}</div>
                      <p className="text-xs text-slate-400 mt-1 line-clamp-2">{m.snippet}</p>
                    </div>
                    <div className="text-right shrink-0">
                      <div className="text-sm font-mono font-semibold text-emerald-400 tabular-nums">
                        {(m.similarity * 100).toFixed(1)}%
                      </div>
                      <div className="text-[11px] text-slate-500">cosine</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 4. FREE WEB-GROUNDED CVE & SECURITY RESEARCH */}
      {tab === 'research' && (
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Web-Grounded Security & Advisory Research (Free Search Grounding)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Investigates CVEs, framework hardening guides, and dependency upgrade paths using Gemini 4 Hydrogen with live Google Search citations.
            </p>
          </div>

          <form onSubmit={handleRunResearch} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={researchTopic}
              onChange={(e) => setResearchTopic(e.target.value)}
              placeholder="e.g. FastAPI SSRF protection best practices or PyYAML 5.3.1 CVE remediation"
              className="flex-1 px-3.5 py-2.5 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
            />
            <button
              type="submit"
              disabled={researchLoading || !researchTopic.trim()}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
            >
              {researchLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}
              {researchLoading ? 'Researching Web...' : 'Run Research'}
            </button>
          </form>

          {researchError && (
            <div className="text-xs text-red-300 bg-red-950/40 border border-red-900/50 rounded-lg p-3">
              {researchError}
            </div>
          )}

          {researchResult && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-400">
                {researchResult.steps.map((st, idx) => (
                  <span key={idx}>{st.text}</span>
                ))}
              </div>

              <div className="p-5 bg-[#0B1120] border border-slate-800 rounded-lg text-sm text-slate-200 leading-relaxed whitespace-pre-wrap">
                {researchResult.fullOutput}
              </div>

              {researchResult.citations.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-300">
                    Cited Web Sources ({researchResult.citations.length})
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    {researchResult.citations.map((c) => (
                      <a
                        key={c.url}
                        href={c.url}
                        target="_blank"
                        rel="noreferrer"
                        className="p-2.5 bg-[#0B1120] border border-slate-800 hover:border-blue-500/60 rounded-lg flex items-center justify-between gap-2 text-xs text-blue-300"
                      >
                        <span className="truncate">{c.title}</span>
                        <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                      </a>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
