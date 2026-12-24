import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  FileCode2,
  Folder,
  FolderGit2,
  FolderOpen,
  GitBranch,
  GitFork,
  Lightbulb,
  Loader2,
  Maximize2,
  Network,
  Search,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  ArchCallEdge,
  ArchFileEdge,
  ArchFileNode,
  ArchFunctionNode,
  ArchSuggestion,
  ArchitectureGraph,
  ArchTreeNode,
  ScanJobResult,
} from '../../shared/types';
import { api } from '../services/api';

interface ArchitectureExplorerProps {
  activeScan: ScanJobResult | null;
  onOpenFindingsForFile?: (filePath: string) => void;
}

type ArchViewMode = 'files' | 'functions' | 'tree' | 'suggestions';

const LAYER_META: Record<
  ArchFileNode['layer'],
  { label: string; stroke: string; text: string; bg: string; order: number }
> = {
  ui: { label: 'UI / Frontend', stroke: '#8b5cf6', text: 'text-violet-300', bg: '#1e1b4b33', order: 0 },
  entry: { label: 'Entry Point', stroke: '#3b82f6', text: 'text-blue-300', bg: '#17255444', order: 1 },
  api: { label: 'API / Routes', stroke: '#0ea5e9', text: 'text-sky-300', bg: '#0c4a6e33', order: 2 },
  service: { label: 'Services', stroke: '#10b981', text: 'text-emerald-300', bg: '#064e3b33', order: 3 },
  data: { label: 'Data / DB', stroke: '#f59e0b', text: 'text-amber-300', bg: '#78350f33', order: 4 },
  utility: { label: 'Utilities', stroke: '#06b6d4', text: 'text-cyan-300', bg: '#164e6333', order: 4 },
  config: { label: 'Config / Manifest', stroke: '#64748b', text: 'text-slate-300', bg: '#1e293b55', order: 5 },
  external: { label: 'External', stroke: '#475569', text: 'text-slate-400', bg: '#0f172a', order: 6 },
};

const EDGE_KIND_COLOR: Record<ArchFileEdge['kind'], string> = {
  import: '#3b82f6',
  require: '#0ea5e9',
  'http-call': '#f59e0b',
  config: '#64748b',
  manifest: '#64748b',
};

const CALL_KIND_COLOR: Record<ArchCallEdge['kind'], string> = {
  call: '#10b981',
  'async-call': '#06b6d4',
  'cross-file': '#3b82f6',
  'route-handler': '#f59e0b',
};

interface PositionedNode {
  x: number;
  y: number;
  w: number;
  h: number;
}

function truncateLabel(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export function ArchitectureExplorer({
  activeScan,
  onOpenFindingsForFile,
}: ArchitectureExplorerProps) {
  const [graph, setGraph] = useState<ArchitectureGraph | null>(null);
  const [graphSource, setGraphSource] = useState<string>('');
  const [repoMeta, setRepoMeta] = useState<{
    repoFullName: string;
    branch: string;
    commitSha?: string;
  } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [viewMode, setViewMode] = useState<ArchViewMode>('files');
  const [search, setSearch] = useState('');
  const [layerFilter, setLayerFilter] = useState<string>('all');
  const [fnFileFilter, setFnFileFilter] = useState<string>('all');
  const [callScope, setCallScope] = useState<'all' | 'cross' | 'intra'>('all');

  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [selectedFuncId, setSelectedFuncId] = useState<string | null>(null);
  const [hoveredEdgeText, setHoveredEdgeText] = useState<string | null>(null);
  const [expandedFolders, setExpandedFolders] = useState<Set<string>>(new Set());

  // Improvement suggestions filters
  const [sugCategoryFilter, setSugCategoryFilter] = useState<string>('all');
  const [sugPriorityFilter, setSugPriorityFilter] = useState<string>('all');

  // Interactive Pan & Zoom state
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragStateRef = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  useEffect(() => {
    const targetId = activeScan?.id || 'fixture';
    let active = true;
    setLoading(true);
    setError(null);

    api
      .getScanArchitecture(targetId)
      .then((res) => {
        if (!active) return;
        setGraph(res.architecture);
        setGraphSource(res.source);
        if (res.repoFullName || res.branch) {
          setRepoMeta({
            repoFullName: res.repoFullName || activeScan?.repoFullName || 'Repository',
            branch: res.branch || activeScan?.branch || 'main',
            commitSha: res.commitSha || activeScan?.commitSha,
          });
        } else {
          setRepoMeta(null);
        }
        // Auto-expand top-level folders in tree view
        const initialExpanded = new Set<string>();
        const collect = (nodes: ArchTreeNode[], depth: number) => {
          for (const n of nodes) {
            if (n.type === 'folder' && depth < 3) {
              initialExpanded.add(n.id);
              if (n.children) collect(n.children, depth + 1);
            }
          }
        };
        collect(res.architecture.tree, 0);
        setExpandedFolders(initialExpanded);
        setSelectedFileId(res.architecture.files[0]?.id || null);
        setSelectedFuncId(null);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load architecture map.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [activeScan?.id]);

  // Reset pan/zoom when switching views
  useEffect(() => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setHoveredEdgeText(null);
  }, [viewMode, fnFileFilter]);

  const fileMap = useMemo(() => {
    const m = new Map<string, ArchFileNode>();
    for (const f of graph?.files || []) m.set(f.id, f);
    return m;
  }, [graph]);

  const funcMap = useMemo(() => {
    const m = new Map<string, ArchFunctionNode>();
    for (const fn of graph?.functions || []) m.set(fn.id, fn);
    return m;
  }, [graph]);

  // Filtered files for File Connections Graph
  const visibleFiles = useMemo(() => {
    if (!graph) return [];
    const q = search.trim().toLowerCase();
    return graph.files.filter((f) => {
      if (layerFilter !== 'all' && f.layer !== layerFilter) return false;
      if (q && !`${f.path} ${f.language} ${f.functions.map((fn) => fn.name).join(' ')}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [graph, layerFilter, search]);

  const visibleFileIds = useMemo(() => new Set(visibleFiles.map((f) => f.id)), [visibleFiles]);

  const visibleFileEdges = useMemo(() => {
    if (!graph) return [];
    return graph.fileEdges.filter(
      (e) => !e.isExternal && visibleFileIds.has(e.sourceId) && visibleFileIds.has(e.targetId),
    );
  }, [graph, visibleFileIds]);

  // Deterministic Layered Layout for File Graph
  const fileLayout = useMemo(() => {
    const NODE_W = 224;
    const NODE_H = 74;
    const COL_GAP = 104;
    const ROW_GAP = 28;
    const PAD_X = 48;
    const PAD_Y = 58;

    const grouped = new Map<number, ArchFileNode[]>();
    for (const f of visibleFiles) {
      const colOrder = LAYER_META[f.layer]?.order ?? 3;
      const list = grouped.get(colOrder) || [];
      list.push(f);
      grouped.set(colOrder, list);
    }

    const sortedCols = Array.from(grouped.keys()).sort((a, b) => a - b);
    const positions = new Map<string, PositionedNode>();
    const columnHeaders: { x: number; label: string; count: number }[] = [];

    let maxHeight = 0;
    sortedCols.forEach((colOrder, colIdx) => {
      const colFiles = (grouped.get(colOrder) || []).sort((a, b) => a.path.localeCompare(b.path));
      const x = PAD_X + colIdx * (NODE_W + COL_GAP);
      const colHeight = colFiles.length * NODE_H + Math.max(0, colFiles.length - 1) * ROW_GAP;
      if (colHeight > maxHeight) maxHeight = colHeight;

      const labelEntry = Object.values(LAYER_META).find((m) => m.order === colOrder);
      columnHeaders.push({ x, label: labelEntry?.label || 'Modules', count: colFiles.length });

      colFiles.forEach((file, rowIdx) => {
        const y = PAD_Y + rowIdx * (NODE_H + ROW_GAP);
        positions.set(file.id, { x, y, w: NODE_W, h: NODE_H });
      });
    });

    const width = Math.max(760, PAD_X * 2 + sortedCols.length * NODE_W + Math.max(0, sortedCols.length - 1) * COL_GAP);
    const height = Math.max(420, PAD_Y + maxHeight + 48);

    return { positions, columnHeaders, width, height };
  }, [visibleFiles]);

  // Function Call Graph filtering & swimlane layout
  const fnGraphData = useMemo(() => {
    if (!graph) {
      return { funcs: [] as ArchFunctionNode[], edges: [] as ArchCallEdge[], lanes: [] as { fileId: string; path: string; name: string; x: number; y: number; w: number; h: number }[], positions: new Map<string, PositionedNode>(), width: 760, height: 420 };
    }

    const q = search.trim().toLowerCase();
    let baseEdges = graph.callEdges.filter((e) => {
      if (callScope === 'cross') return e.sourceFileId !== e.targetFileId;
      if (callScope === 'intra') return e.sourceFileId === e.targetFileId;
      return true;
    });

    let candidateFuncs: ArchFunctionNode[];
    if (fnFileFilter !== 'all') {
      const direct = graph.functions.filter((fn) => fn.fileId === fnFileFilter);
      const directIds = new Set(direct.map((fn) => fn.id));
      const connectedIds = new Set<string>(directIds);
      for (const e of baseEdges) {
        if (directIds.has(e.sourceId)) connectedIds.add(e.targetId);
        if (directIds.has(e.targetId)) connectedIds.add(e.sourceId);
      }
      candidateFuncs = graph.functions.filter((fn) => connectedIds.has(fn.id));
    } else {
      candidateFuncs = graph.functions;
    }

    if (q) {
      const matchIds = new Set(
        candidateFuncs
          .filter((fn) => `${fn.name} ${fn.signature} ${fn.filePath} ${fn.kind}`.toLowerCase().includes(q))
          .map((fn) => fn.id),
      );
      candidateFuncs = candidateFuncs.filter((fn) => matchIds.has(fn.id));
    }

    const candidateIds = new Set(candidateFuncs.map((fn) => fn.id));
    baseEdges = baseEdges.filter((e) => candidateIds.has(e.sourceId) && candidateIds.has(e.targetId));

    // Group functions into file swimlanes
    const byFile = new Map<string, ArchFunctionNode[]>();
    for (const fn of candidateFuncs) {
      const list = byFile.get(fn.fileId) || [];
      list.push(fn);
      byFile.set(fn.fileId, list);
    }

    const LANE_W = 248;
    const LANE_GAP = 64;
    const FN_W = 216;
    const FN_H = 54;
    const FN_GAP = 16;
    const PAD_X = 36;
    const PAD_Y = 36;
    const LANE_HEAD_H = 44;

    const sortedFileIds = Array.from(byFile.keys()).sort((a, b) => {
      const fa = fileMap.get(a);
      const fb = fileMap.get(b);
      const oa = fa ? LAYER_META[fa.layer].order : 5;
      const ob = fb ? LAYER_META[fb.layer].order : 5;
      if (oa !== ob) return oa - ob;
      return (fa?.path || a).localeCompare(fb?.path || b);
    });

    const lanes: { fileId: string; path: string; name: string; x: number; y: number; w: number; h: number }[] = [];
    const positions = new Map<string, PositionedNode>();
    let maxLaneH = 0;

    sortedFileIds.forEach((fid, idx) => {
      const funcs = (byFile.get(fid) || []).sort((a, b) => a.startLine - b.startLine);
      const file = fileMap.get(fid);
      const x = PAD_X + idx * (LANE_W + LANE_GAP);
      const h = LANE_HEAD_H + funcs.length * FN_H + Math.max(0, funcs.length - 1) * FN_GAP + 24;
      if (h > maxLaneH) maxLaneH = h;
      lanes.push({
        fileId: fid,
        path: file?.path || fid,
        name: file?.name || fid,
        x,
        y: PAD_Y,
        w: LANE_W,
        h,
      });

      funcs.forEach((fn, fIdx) => {
        positions.set(fn.id, {
          x: x + (LANE_W - FN_W) / 2,
          y: PAD_Y + LANE_HEAD_H + fIdx * (FN_H + FN_GAP),
          w: FN_W,
          h: FN_H,
        });
      });
    });

    const width = Math.max(760, PAD_X * 2 + sortedFileIds.length * LANE_W + Math.max(0, sortedFileIds.length - 1) * LANE_GAP);
    const height = Math.max(420, PAD_Y * 2 + maxLaneH);

    return { funcs: candidateFuncs, edges: baseEdges, lanes, positions, width, height };
  }, [graph, fnFileFilter, callScope, search, fileMap]);

  // Selection neighbors for visual highlighting
  const selectedFile = selectedFileId ? fileMap.get(selectedFileId) || null : null;
  const selectedFunc = selectedFuncId ? funcMap.get(selectedFuncId) || null : null;

  const fileNeighbors = useMemo(() => {
    const inbound: ArchFileEdge[] = [];
    const outbound: ArchFileEdge[] = [];
    if (!selectedFileId || !graph) return { inbound, outbound, relatedIds: new Set<string>() };
    const relatedIds = new Set<string>([selectedFileId]);
    for (const e of graph.fileEdges) {
      if (e.isExternal) continue;
      if (e.targetId === selectedFileId) {
        inbound.push(e);
        relatedIds.add(e.sourceId);
      }
      if (e.sourceId === selectedFileId) {
        outbound.push(e);
        relatedIds.add(e.targetId);
      }
    }
    return { inbound, outbound, relatedIds };
  }, [selectedFileId, graph]);

  const funcNeighbors = useMemo(() => {
    const callers: ArchCallEdge[] = [];
    const callees: ArchCallEdge[] = [];
    if (!selectedFuncId || !graph) return { callers, callees, relatedIds: new Set<string>() };
    const relatedIds = new Set<string>([selectedFuncId]);
    for (const e of graph.callEdges) {
      if (e.targetId === selectedFuncId) {
        callers.push(e);
        relatedIds.add(e.sourceId);
      }
      if (e.sourceId === selectedFuncId) {
        callees.push(e);
        relatedIds.add(e.targetId);
      }
    }
    return { callers, callees, relatedIds };
  }, [selectedFuncId, graph]);

  const allSuggestions: ArchSuggestion[] = useMemo(
    () => graph?.suggestions || [],
    [graph],
  );

  const filteredSuggestions = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allSuggestions.filter((s) => {
      if (sugCategoryFilter !== 'all' && s.category !== sugCategoryFilter) return false;
      if (sugPriorityFilter !== 'all' && s.priority !== sugPriorityFilter) return false;
      if (
        q &&
        !`${s.title} ${s.category} ${s.evidence} ${s.recommendation} ${s.targetFilePaths.join(' ')}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [allSuggestions, sugCategoryFilter, sugPriorityFilter, search]);

  const suggestionCategories = useMemo(
    () => Array.from(new Set(allSuggestions.map((s) => s.category))),
    [allSuggestions],
  );

  const toggleFolder = (folderId: string) => {
    setExpandedFolders((prev) => {
      const next = new Set(prev);
      if (next.has(folderId)) next.delete(folderId);
      else next.add(folderId);
      return next;
    });
  };

  const handleCanvasMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest('[data-node-interactive="true"]')) return;
    dragStateRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      origX: pan.x,
      origY: pan.y,
    };
    setIsDragging(true);
  };

  const handleCanvasMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (!dragStateRef.current) return;
    setPan({
      x: dragStateRef.current.origX + (e.clientX - dragStateRef.current.startX),
      y: dragStateRef.current.origY + (e.clientY - dragStateRef.current.startY),
    });
  };

  const handleCanvasMouseUp = () => {
    dragStateRef.current = null;
    setIsDragging(false);
  };

  const renderTreeRows = (nodes: ArchTreeNode[], depth = 0): React.ReactNode => {
    const q = search.trim().toLowerCase();
    return nodes.map((node) => {
      if (node.type === 'folder') {
        const isExpanded = expandedFolders.has(node.id);
        return (
          <div key={node.id}>
            <button
              type="button"
              onClick={() => toggleFolder(node.id)}
              className="w-full flex items-center justify-between gap-3 py-2 px-3 hover:bg-slate-800/50 rounded-lg text-left transition-colors cursor-pointer"
              style={{ paddingLeft: `${12 + depth * 20}px` }}
            >
              <div className="flex items-center gap-2 min-w-0">
                {isExpanded ? (
                  <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                )}
                {isExpanded ? (
                  <FolderOpen className="w-4 h-4 text-blue-400 shrink-0" />
                ) : (
                  <Folder className="w-4 h-4 text-slate-400 shrink-0" />
                )}
                <span className="text-xs font-medium text-slate-200 truncate">{node.name}</span>
              </div>
              <div className="text-[11px] font-mono text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                {node.functionCount || 0} fn · {node.linesOfCode || 0} loc
                {(node.issueCount || 0) > 0 ? ` · ${node.issueCount} issues` : ''}
              </div>
            </button>
            {isExpanded && node.children && renderTreeRows(node.children, depth + 1)}
          </div>
        );
      }

      if (q && !`${node.path} ${node.language || ''}`.toLowerCase().includes(q)) return null;
      const isSelected = selectedFileId === node.id;
      const layer = node.layer ? LAYER_META[node.layer] : LAYER_META.service;

      return (
        <button
          key={node.id}
          type="button"
          onClick={() => {
            setSelectedFileId(node.id);
            setSelectedFuncId(null);
          }}
          className={`w-full flex items-center justify-between gap-3 py-2 px-3 rounded-lg text-left transition-colors cursor-pointer ${
            isSelected ? 'bg-slate-800 text-slate-100' : 'hover:bg-slate-800/40 text-slate-300'
          }`}
          style={{ paddingLeft: `${28 + depth * 20}px` }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <FileCode2 className={`w-4 h-4 shrink-0 ${layer.text}`} />
            <span className="text-xs font-mono truncate">{node.name}</span>
            <span className="text-[11px] text-slate-500 hidden sm:inline whitespace-nowrap">
              {layer.label}
            </span>
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums whitespace-nowrap shrink-0">
            {node.inboundCount || 0} in · {node.outboundCount || 0} out · {node.functionCount || 0} fn
            {(node.issueCount || 0) > 0 && (
              <span className="text-amber-400 ml-1.5">· {node.issueCount} issues</span>
            )}
          </div>
        </button>
      );
    });
  };

  if (loading) {
    return (
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-12 flex items-center justify-center gap-3 text-sm text-slate-400">
        <Loader2 className="w-5 h-5 animate-spin text-blue-400" />
        Building project layout, file connections, and function call graph...
      </div>
    );
  }

  if (error || !graph) {
    return (
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-8">
        <h2 className="text-base font-semibold text-slate-100">Architecture map unavailable</h2>
        <p className="text-sm text-slate-400 mt-1">
          {error || 'Run a repository scan to generate a project layout and dependency map.'}
        </p>
      </div>
    );
  }

  const activeFilesWithFunctions = graph.files.filter((f) => f.functionCount > 0);

  const displayRepoName =
    activeScan?.repoFullName || repoMeta?.repoFullName || 'Benchmark Preview';
  const displayBranch = activeScan?.branch || repoMeta?.branch || 'main';
  const displayCommit = (activeScan?.commitSha || repoMeta?.commitSha || '').slice(0, 7);

  return (
    <div className="space-y-5">
      {/* Top Summary Strip */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl px-5 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <h2 className="text-base font-semibold text-slate-100 whitespace-nowrap">
              Project Layout & Connection Map
            </h2>
            <span className="text-slate-600 hidden sm:inline">·</span>
            <span className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-200 min-w-0">
              <FolderGit2 className="w-3.5 h-3.5 text-blue-400 shrink-0" />
              <span className="truncate">{displayRepoName}</span>
            </span>
            <span className="inline-flex items-center gap-1 text-xs font-mono text-emerald-300 whitespace-nowrap">
              <GitBranch className="w-3.5 h-3.5 shrink-0" />
              {displayBranch}
            </span>
            {displayCommit && (
              <span className="text-xs font-mono text-slate-500 whitespace-nowrap">
                @{displayCommit}
              </span>
            )}
            {graphSource === 'fixture-preview' && (
              <span className="text-[11px] font-mono text-amber-400 whitespace-nowrap">
                (preview)
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400">
            {graph.summaryNote}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-mono tabular-nums text-slate-300">
          <span>
            <strong className="text-slate-100">{graph.totalFolders}</strong> folders
          </span>
          <span>
            <strong className="text-slate-100">{graph.totalFiles}</strong> files
          </span>
          <span>
            <strong className="text-slate-100">{graph.totalFileEdges}</strong> file links
          </span>
          <span>
            <strong className="text-slate-100">{graph.totalFunctions}</strong> functions
          </span>
          <span>
            <strong className="text-slate-100">{graph.totalCallEdges}</strong> calls
          </span>
          <button
            type="button"
            onClick={() => setViewMode('suggestions')}
            className="text-amber-300 hover:text-amber-200 underline-offset-4 hover:underline cursor-pointer whitespace-nowrap"
          >
            <strong>{allSuggestions.length}</strong> suggestions
          </button>
        </div>
      </div>

      {/* Controls Toolbar */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          {/* View Mode Segmented Switch */}
          <div className="inline-flex items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => {
                setViewMode('files');
                setSelectedFuncId(null);
              }}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                viewMode === 'files' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Network className="w-3.5 h-3.5" />
              File Connections
            </button>
            <button
              type="button"
              onClick={() => setViewMode('functions')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                viewMode === 'functions' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <GitFork className="w-3.5 h-3.5" />
              Function Calls
            </button>
            <button
              type="button"
              onClick={() => setViewMode('tree')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                viewMode === 'tree' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FolderOpen className="w-3.5 h-3.5" />
              Layout Tree
            </button>
            <button
              type="button"
              onClick={() => setViewMode('suggestions')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                viewMode === 'suggestions' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Lightbulb className="w-3.5 h-3.5" />
              Improvements ({allSuggestions.length})
            </button>
          </div>

          {/* Search */}
          <div className="relative min-w-[210px]">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={
                viewMode === 'functions'
                  ? 'Filter functions or files...'
                  : viewMode === 'suggestions'
                    ? 'Search improvement suggestions...'
                    : 'Filter files or folders...'
              }
              className="w-full pl-8 pr-3 py-2 text-xs bg-[#111827] border border-slate-800 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
            />
          </div>

          {viewMode === 'files' && (
            <select
              aria-label="Filter architectural layer"
              value={layerFilter}
              onChange={(e) => setLayerFilter(e.target.value)}
              className="px-3 py-2 text-xs bg-[#111827] border border-slate-800 rounded-lg text-slate-200"
            >
              <option value="all">Layer: All</option>
              {Object.entries(LAYER_META)
                .filter(([k]) => k !== 'external')
                .map(([key, meta]) => (
                  <option key={key} value={key}>
                    {meta.label}
                  </option>
                ))}
            </select>
          )}

          {viewMode === 'functions' && (
            <>
              <select
                aria-label="Filter functions by file"
                value={fnFileFilter}
                onChange={(e) => setFnFileFilter(e.target.value)}
                className="px-3 py-2 text-xs bg-[#111827] border border-slate-800 rounded-lg text-slate-200 font-mono max-w-[240px]"
              >
                <option value="all">All Project Files</option>
                {activeFilesWithFunctions.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.path} ({f.functionCount})
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter call edge scope"
                value={callScope}
                onChange={(e) => setCallScope(e.target.value as 'all' | 'cross' | 'intra')}
                className="px-3 py-2 text-xs bg-[#111827] border border-slate-800 rounded-lg text-slate-200"
              >
                <option value="all">Edges: All Calls</option>
                <option value="cross">Edges: Cross-File Only</option>
                <option value="intra">Edges: Intra-File Only</option>
              </select>
            </>
          )}

          {viewMode === 'suggestions' && (
            <>
              <select
                aria-label="Filter suggestion category"
                value={sugCategoryFilter}
                onChange={(e) => setSugCategoryFilter(e.target.value)}
                className="px-3 py-2 text-xs bg-[#111827] border border-slate-800 rounded-lg text-slate-200"
              >
                <option value="all">Category: All</option>
                {suggestionCategories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter suggestion priority"
                value={sugPriorityFilter}
                onChange={(e) => setSugPriorityFilter(e.target.value)}
                className="px-3 py-2 text-xs bg-[#111827] border border-slate-800 rounded-lg text-slate-200"
              >
                <option value="all">Priority: All</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </>
          )}
        </div>

        {/* Zoom Controls for Graph Views */}
        {(viewMode === 'files' || viewMode === 'functions') && (
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              aria-label="Zoom out"
              onClick={() => setZoom((z) => Math.max(0.45, Number((z - 0.15).toFixed(2))))}
              className="p-2 bg-[#111827] border border-slate-800 hover:bg-slate-800 rounded-lg text-slate-300 cursor-pointer"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <span className="text-xs font-mono tabular-nums text-slate-400 w-12 text-center">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              aria-label="Zoom in"
              onClick={() => setZoom((z) => Math.min(2, Number((z + 0.15).toFixed(2))))}
              className="p-2 bg-[#111827] border border-slate-800 hover:bg-slate-800 rounded-lg text-slate-300 cursor-pointer"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              aria-label="Reset view"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-2 text-xs bg-[#111827] border border-slate-800 hover:bg-slate-800 rounded-lg text-slate-300 cursor-pointer whitespace-nowrap"
            >
              <Maximize2 className="w-3.5 h-3.5" />
              Reset
            </button>
          </div>
        )}
      </div>

      {/* Main Split: Visual Canvas + Details Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left: Graph Canvas or Tree */}
        <div className="lg:col-span-8 bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
          {viewMode === 'files' && (
            <div>
              <div
                onMouseDown={handleCanvasMouseDown}
                onMouseMove={handleCanvasMouseMove}
                onMouseUp={handleCanvasMouseUp}
                onMouseLeave={handleCanvasMouseUp}
                className={`relative h-[580px] bg-[#0B1120] overflow-hidden select-none ${
                  isDragging ? 'cursor-grabbing' : 'cursor-grab'
                }`}
              >
                {/* Subtle blueprint grid */}
                <svg
                  className="w-full h-full"
                  viewBox={`0 0 ${fileLayout.width} ${fileLayout.height}`}
                >
                  <defs>
                    <pattern id="arch-grid" width="28" height="28" patternUnits="userSpaceOnUse">
                      <path
                        d="M 28 0 L 0 0 0 28"
                        fill="none"
                        stroke="#1e293b"
                        strokeWidth="0.6"
                        opacity="0.55"
                      />
                    </pattern>
                    {(['import', 'require', 'http-call', 'config', 'manifest'] as const).map((kind) => (
                      <marker
                        key={kind}
                        id={`arrow-${kind}`}
                        viewBox="0 0 10 10"
                        refX="8.5"
                        refY="5"
                        markerWidth="6.5"
                        markerHeight="6.5"
                        orient="auto-start-reverse"
                      >
                        <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill={EDGE_KIND_COLOR[kind]} />
                      </marker>
                    ))}
                  </defs>

                  <rect width="100%" height="100%" fill="url(#arch-grid)" />

                  <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                    {/* Column Layer Headers */}
                    {fileLayout.columnHeaders.map((hdr) => (
                      <text
                        key={hdr.label}
                        x={hdr.x}
                        y={32}
                        fill="#94a3b8"
                        fontSize="11"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight="600"
                      >
                        {hdr.label} ({hdr.count})
                      </text>
                    ))}

                    {/* File-to-File Edges */}
                    {visibleFileEdges.map((edge) => {
                      const src = fileLayout.positions.get(edge.sourceId);
                      const tgt = fileLayout.positions.get(edge.targetId);
                      if (!src || !tgt) return null;

                      const isSelectedEdge =
                        selectedFileId === edge.sourceId || selectedFileId === edge.targetId;
                      const dimmed = selectedFileId !== null && !isSelectedEdge;
                      const sameCol = Math.abs(src.x - tgt.x) < 10;

                      let pathD = '';
                      if (sameCol) {
                        const xEdge = src.x + src.w;
                        const y1 = src.y + src.h / 2;
                        const y2 = tgt.y + tgt.h / 2;
                        pathD = `M ${xEdge} ${y1} C ${xEdge + 54} ${y1}, ${xEdge + 54} ${y2}, ${xEdge} ${y2}`;
                      } else if (src.x < tgt.x) {
                        const x1 = src.x + src.w;
                        const y1 = src.y + src.h / 2;
                        const x2 = tgt.x;
                        const y2 = tgt.y + tgt.h / 2;
                        const cx = Math.max(48, (x2 - x1) * 0.48);
                        pathD = `M ${x1} ${y1} C ${x1 + cx} ${y1}, ${x2 - cx} ${y2}, ${x2} ${y2}`;
                      } else {
                        const x1 = src.x;
                        const y1 = src.y + src.h / 2;
                        const x2 = tgt.x + tgt.w;
                        const y2 = tgt.y + tgt.h / 2;
                        const cx = Math.max(48, (x1 - x2) * 0.48);
                        pathD = `M ${x1} ${y1} C ${x1 - cx} ${y1}, ${x2 + cx} ${y2}, ${x2} ${y2}`;
                      }

                      return (
                        <g
                          key={edge.id}
                          opacity={dimmed ? 0.14 : isSelectedEdge ? 1 : 0.65}
                          onMouseEnter={() => {
                            const sName = fileMap.get(edge.sourceId)?.name || edge.sourceId;
                            const tName = fileMap.get(edge.targetId)?.name || edge.targetId;
                            setHoveredEdgeText(`${sName} → ${tName} · ${edge.label} (line ${edge.line})`);
                          }}
                          onMouseLeave={() => setHoveredEdgeText(null)}
                          className="transition-opacity duration-150"
                        >
                          <path
                            d={pathD}
                            fill="none"
                            stroke="transparent"
                            strokeWidth="12"
                            style={{ cursor: 'pointer' }}
                          />
                          <path
                            d={pathD}
                            fill="none"
                            stroke={EDGE_KIND_COLOR[edge.kind]}
                            strokeWidth={isSelectedEdge ? 2.4 : 1.5}
                            strokeDasharray={edge.kind === 'http-call' ? '6 4' : edge.kind === 'config' ? '3 3' : undefined}
                            markerEnd={`url(#arrow-${edge.kind})`}
                          />
                        </g>
                      );
                    })}

                    {/* File Nodes */}
                    {visibleFiles.map((file) => {
                      const pos = fileLayout.positions.get(file.id);
                      if (!pos) return null;
                      const meta = LAYER_META[file.layer];
                      const isSelected = selectedFileId === file.id;
                      const isRelated = fileNeighbors.relatedIds.has(file.id);
                      const dimmed = selectedFileId !== null && !isRelated;

                      return (
                        <g
                          key={file.id}
                          data-node-interactive="true"
                          opacity={dimmed ? 0.28 : 1}
                          onClick={() => {
                            setSelectedFileId(file.id);
                            setSelectedFuncId(null);
                          }}
                          className="cursor-pointer transition-opacity duration-150"
                        >
                          <rect
                            x={pos.x}
                            y={pos.y}
                            width={pos.w}
                            height={pos.h}
                            rx={10}
                            fill={isSelected ? '#1e293b' : '#111827'}
                            stroke={isSelected ? '#60a5fa' : meta.stroke}
                            strokeWidth={isSelected ? 2.2 : 1.2}
                          />
                          <rect
                            x={pos.x}
                            y={pos.y}
                            width={pos.w}
                            height={4}
                            rx={2}
                            fill={meta.stroke}
                            opacity={0.9}
                          />
                          <text
                            x={pos.x + 12}
                            y={pos.y + 24}
                            fill="#f8fafc"
                            fontSize="12.5"
                            fontWeight="600"
                            fontFamily="JetBrains Mono, monospace"
                          >
                            {truncateLabel(file.name, 23)}
                          </text>
                          <text
                            x={pos.x + 12}
                            y={pos.y + 42}
                            fill="#94a3b8"
                            fontSize="10.5"
                            fontFamily="JetBrains Mono, monospace"
                          >
                            {truncateLabel(file.directory || '(root)', 26)}
                          </text>
                          <text
                            x={pos.x + 12}
                            y={pos.y + 60}
                            fill={file.issueCount > 0 ? '#fbbf24' : '#64748b'}
                            fontSize="10"
                            fontFamily="JetBrains Mono, monospace"
                          >
                            {file.functionCount} fn · {file.dependentCount} in · {file.importCount} out
                            {file.issueCount > 0 ? ` · ${file.issueCount}!` : ''}
                          </text>
                        </g>
                      );
                    })}
                  </g>
                </svg>

                {hoveredEdgeText && (
                  <div className="absolute bottom-3 left-3 px-3 py-1.5 bg-[#111827]/95 border border-slate-700 rounded-lg text-xs font-mono text-slate-200 pointer-events-none">
                    {hoveredEdgeText}
                  </div>
                )}
              </div>

              {/* Clean Legend */}
              <div className="px-4 py-2.5 border-t border-slate-800 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11px] text-slate-400">
                <span>Solid blue: import / require</span>
                <span>Dashed amber: HTTP API call</span>
                <span>Dotted slate: config / manifest link</span>
                <span className="ml-auto text-slate-500">Click any file to trace connections · Drag canvas to pan</span>
              </div>
            </div>
          )}

          {viewMode === 'functions' && (
            <div>
              {fnGraphData.funcs.length === 0 ? (
                <div className="p-10 text-center space-y-2">
                  <div className="text-sm font-medium text-slate-200">
                    No inner function call graph available for this scan
                  </div>
                  <p className="text-xs text-slate-400 max-w-md mx-auto">
                    {graphSource === 'metadata-only'
                      ? 'This scan came from Zero-Pull CI/CD results without source access. Run a repository scan to map inner functions and call edges without saving code.'
                      : 'No functions matched your current filter. Clear the search or select "All Project Files".'}
                  </p>
                </div>
              ) : (
                <div
                  onMouseDown={handleCanvasMouseDown}
                  onMouseMove={handleCanvasMouseMove}
                  onMouseUp={handleCanvasMouseUp}
                  onMouseLeave={handleCanvasMouseUp}
                  className={`relative h-[580px] bg-[#0B1120] overflow-hidden select-none ${
                    isDragging ? 'cursor-grabbing' : 'cursor-grab'
                  }`}
                >
                  <svg
                    className="w-full h-full"
                    viewBox={`0 0 ${fnGraphData.width} ${fnGraphData.height}`}
                  >
                    <defs>
                      <pattern id="fn-grid" width="24" height="24" patternUnits="userSpaceOnUse">
                        <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#1e293b" strokeWidth="0.5" opacity="0.5" />
                      </pattern>
                      {(['call', 'async-call', 'cross-file', 'route-handler'] as const).map((kind) => (
                        <marker
                          key={kind}
                          id={`fn-arrow-${kind}`}
                          viewBox="0 0 10 10"
                          refX="8.5"
                          refY="5"
                          markerWidth="6"
                          markerHeight="6"
                          orient="auto-start-reverse"
                        >
                          <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill={CALL_KIND_COLOR[kind]} />
                        </marker>
                      ))}
                    </defs>

                    <rect width="100%" height="100%" fill="url(#fn-grid)" />

                    <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                      {/* File Swimlanes */}
                      {fnGraphData.lanes.map((lane) => (
                        <g key={lane.fileId}>
                          <rect
                            x={lane.x}
                            y={lane.y}
                            width={lane.w}
                            height={lane.h}
                            rx={12}
                            fill="#111827"
                            fillOpacity="0.55"
                            stroke="#1e293b"
                            strokeWidth="1"
                          />
                          <text
                            x={lane.x + 14}
                            y={lane.y + 22}
                            fill="#e2e8f0"
                            fontSize="11.5"
                            fontWeight="600"
                            fontFamily="JetBrains Mono, monospace"
                          >
                            {truncateLabel(lane.name, 26)}
                          </text>
                          <text
                            x={lane.x + 14}
                            y={lane.y + 35}
                            fill="#64748b"
                            fontSize="9.5"
                            fontFamily="JetBrains Mono, monospace"
                          >
                            {truncateLabel(lane.path, 34)}
                          </text>
                        </g>
                      ))}

                      {/* Function Call Edges */}
                      {fnGraphData.edges.map((edge) => {
                        const src = fnGraphData.positions.get(edge.sourceId);
                        const tgt = fnGraphData.positions.get(edge.targetId);
                        if (!src || !tgt) return null;

                        const isSelectedEdge =
                          selectedFuncId === edge.sourceId || selectedFuncId === edge.targetId;
                        const dimmed = selectedFuncId !== null && !isSelectedEdge;
                        const sameLane = edge.sourceFileId === edge.targetFileId;

                        let d = '';
                        if (sameLane) {
                          const xR = src.x + src.w;
                          const y1 = src.y + src.h / 2;
                          const y2 = tgt.y + tgt.h / 2;
                          const bow = Math.min(48, 22 + Math.abs(y2 - y1) * 0.18);
                          d = `M ${xR} ${y1} C ${xR + bow} ${y1}, ${xR + bow} ${y2}, ${xR} ${y2}`;
                        } else if (src.x < tgt.x) {
                          const x1 = src.x + src.w;
                          const y1 = src.y + src.h / 2;
                          const x2 = tgt.x;
                          const y2 = tgt.y + tgt.h / 2;
                          const cx = Math.max(36, (x2 - x1) * 0.48);
                          d = `M ${x1} ${y1} C ${x1 + cx} ${y1}, ${x2 - cx} ${y2}, ${x2} ${y2}`;
                        } else {
                          const x1 = src.x;
                          const y1 = src.y + src.h / 2;
                          const x2 = tgt.x + tgt.w;
                          const y2 = tgt.y + tgt.h / 2;
                          const cx = Math.max(36, (x1 - x2) * 0.48);
                          d = `M ${x1} ${y1} C ${x1 - cx} ${y1}, ${x2 + cx} ${y2}, ${x2} ${y2}`;
                        }

                        return (
                          <g
                            key={edge.id}
                            opacity={dimmed ? 0.12 : isSelectedEdge ? 1 : 0.72}
                            onMouseEnter={() => {
                              const sn = funcMap.get(edge.sourceId)?.name || edge.sourceId;
                              const tn = funcMap.get(edge.targetId)?.name || edge.targetId;
                              setHoveredEdgeText(`${sn}() → ${tn}() · ${edge.label} (line ${edge.line})`);
                            }}
                            onMouseLeave={() => setHoveredEdgeText(null)}
                          >
                            <path d={d} fill="none" stroke="transparent" strokeWidth="10" />
                            <path
                              d={d}
                              fill="none"
                              stroke={CALL_KIND_COLOR[edge.kind]}
                              strokeWidth={isSelectedEdge ? 2.3 : 1.5}
                              strokeDasharray={edge.kind === 'route-handler' ? '5 4' : edge.kind === 'cross-file' ? '4 2' : undefined}
                              markerEnd={`url(#fn-arrow-${edge.kind})`}
                            />
                          </g>
                        );
                      })}

                      {/* Function Nodes */}
                      {fnGraphData.funcs.map((fn) => {
                        const pos = fnGraphData.positions.get(fn.id);
                        if (!pos) return null;
                        const isSelected = selectedFuncId === fn.id;
                        const isRelated = funcNeighbors.relatedIds.has(fn.id);
                        const dimmed = selectedFuncId !== null && !isRelated;
                        const borderStroke = isSelected
                          ? '#60a5fa'
                          : fn.kind === 'route'
                            ? '#0ea5e9'
                            : fn.kind === 'component'
                              ? '#8b5cf6'
                              : fn.kind === 'class'
                                ? '#f59e0b'
                                : '#10b981';

                        return (
                          <g
                            key={fn.id}
                            data-node-interactive="true"
                            opacity={dimmed ? 0.25 : 1}
                            onClick={() => {
                              setSelectedFuncId(fn.id);
                              setSelectedFileId(fn.fileId);
                            }}
                            className="cursor-pointer transition-opacity duration-150"
                          >
                            <rect
                              x={pos.x}
                              y={pos.y}
                              width={pos.w}
                              height={pos.h}
                              rx={8}
                              fill={isSelected ? '#1e293b' : '#0f172a'}
                              stroke={borderStroke}
                              strokeWidth={isSelected ? 2 : 1.1}
                            />
                            <text
                              x={pos.x + 10}
                              y={pos.y + 21}
                              fill="#f8fafc"
                              fontSize="11.5"
                              fontWeight="600"
                              fontFamily="JetBrains Mono, monospace"
                            >
                              {truncateLabel(fn.routePath || `${fn.name}()`, 25)}
                            </text>
                            <text
                              x={pos.x + 10}
                              y={pos.y + 39}
                              fill={fn.issueCount > 0 ? '#fbbf24' : '#94a3b8'}
                              fontSize="9.8"
                              fontFamily="JetBrains Mono, monospace"
                            >
                              {fn.kind} · L{fn.startLine}–{fn.endLine}
                              {fn.issueCount > 0 ? ` · ${fn.issueCount} issue${fn.issueCount > 1 ? 's' : ''}` : ''}
                            </text>
                          </g>
                        );
                      })}
                    </g>
                  </svg>

                  {hoveredEdgeText && (
                    <div className="absolute bottom-3 left-3 px-3 py-1.5 bg-[#111827]/95 border border-slate-700 rounded-lg text-xs font-mono text-slate-200 pointer-events-none">
                      {hoveredEdgeText}
                    </div>
                  )}
                </div>
              )}

              <div className="px-4 py-2.5 border-t border-slate-800 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11px] text-slate-400">
                <span>Solid emerald: inner file call</span>
                <span>Cyan: async await call</span>
                <span>Dashed blue: cross-file call</span>
                <span>Dashed amber: HTTP route call</span>
              </div>
            </div>
          )}

          {viewMode === 'tree' && (
            <div className="p-4 max-h-[616px] overflow-y-auto space-y-0.5">
              {renderTreeRows(graph.tree)}
            </div>
          )}

          {viewMode === 'suggestions' && (
            <div className="divide-y divide-slate-800/90 max-h-[625px] overflow-y-auto">
              {filteredSuggestions.length === 0 ? (
                <div className="p-10 text-center space-y-2">
                  <div className="text-sm font-medium text-slate-200">
                    No suggestions match your filters
                  </div>
                  <p className="text-xs text-slate-400">
                    Clear the search or switch category/priority filters to view all code and workflow recommendations.
                  </p>
                </div>
              ) : (
                filteredSuggestions.map((sug, idx) => {
                  const priorityColor =
                    sug.priority === 'High'
                      ? 'text-red-400'
                      : sug.priority === 'Medium'
                        ? 'text-amber-400'
                        : 'text-sky-400';

                  return (
                    <div key={sug.id} className="p-5 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                          <span className={`font-semibold ${priorityColor}`}>
                            {sug.priority} priority
                          </span>
                          <span className="text-slate-600">·</span>
                          <span className="text-slate-300">{sug.category}</span>
                          <span className="text-slate-600">·</span>
                          <span className="text-slate-400">{sug.effort} effort</span>
                        </div>
                        <span className="text-slate-500 tabular-nums">#{idx + 1}</span>
                      </div>

                      <h3 className="text-base font-semibold text-slate-100 leading-snug">
                        {sug.title}
                      </h3>

                      <p className="text-xs font-mono text-blue-300 leading-relaxed">
                        Evidence: {sug.evidence}
                      </p>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1 text-xs">
                        <div>
                          <div className="font-semibold text-slate-300 mb-1">Why this matters</div>
                          <p className="text-slate-400 leading-relaxed">{sug.whyItMatters}</p>
                        </div>
                        <div>
                          <div className="font-semibold text-slate-300 mb-1">Suggested improvement</div>
                          <p className="text-slate-300 leading-relaxed">{sug.recommendation}</p>
                        </div>
                      </div>

                      {sug.actionSteps.length > 0 && (
                        <div className="pt-1">
                          <div className="text-xs font-semibold text-slate-300 mb-1.5">
                            Recommended workflow steps
                          </div>
                          <ol className="space-y-1 text-xs text-slate-400 list-decimal pl-4">
                            {sug.actionSteps.map((step, sIdx) => (
                              <li key={sIdx}>{step}</li>
                            ))}
                          </ol>
                        </div>
                      )}

                      {(sug.targetFileIds.length > 0 || sug.targetFunctionIds.length > 0) && (
                        <div className="pt-2 flex flex-wrap items-center gap-2">
                          {sug.targetFileIds.slice(0, 3).map((fid, fIdx) => {
                            const fPath = sug.targetFilePaths[fIdx] || fileMap.get(fid)?.path || fid;
                            return (
                              <button
                                key={fid}
                                type="button"
                                onClick={() => {
                                  setSelectedFileId(fid);
                                  setSelectedFuncId(null);
                                  setViewMode('files');
                                }}
                                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors cursor-pointer"
                              >
                                <Network className="w-3 h-3 text-blue-400 shrink-0" />
                                <span className="truncate max-w-[200px]">{fPath}</span>
                              </button>
                            );
                          })}
                          {sug.targetFunctionIds.length > 0 && (
                            <button
                              type="button"
                              onClick={() => {
                                const firstFn = funcMap.get(sug.targetFunctionIds[0]);
                                if (firstFn) {
                                  setFnFileFilter(firstFn.fileId);
                                  setSelectedFuncId(firstFn.id);
                                  setSelectedFileId(firstFn.fileId);
                                  setViewMode('functions');
                                }
                              }}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-emerald-200 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors cursor-pointer"
                            >
                              <GitFork className="w-3 h-3 text-emerald-400 shrink-0" />
                              Trace affected calls
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          )}
        </div>

        {/* Right: Inspector Details Drawer */}
        <div className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5 max-h-[625px] overflow-y-auto">
          {viewMode === 'functions' && selectedFunc ? (
            <>
              <div className="pb-3.5 border-b border-slate-800 space-y-1">
                <div className="text-[11px] font-mono text-blue-300">
                  {selectedFunc.kind} · Lines {selectedFunc.startLine}–{selectedFunc.endLine}
                  {selectedFunc.isExported ? ' · exported' : ''}
                </div>
                <h3 className="text-base font-semibold text-slate-100 font-mono break-all">
                  {selectedFunc.routePath || `${selectedFunc.name}()`}
                </h3>
                <div className="text-xs font-mono text-slate-400 break-all">
                  {selectedFunc.filePath}
                </div>
                <code className="block mt-2 p-2.5 bg-[#0B1120] border border-slate-800 rounded-lg text-[11px] font-mono text-slate-300 overflow-x-auto">
                  {selectedFunc.signature}
                </code>
              </div>

              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-200">
                  Called By ({funcNeighbors.callers.length})
                </div>
                {funcNeighbors.callers.length === 0 ? (
                  <p className="text-xs text-slate-500">No internal callers detected (entry point or external export).</p>
                ) : (
                  <div className="divide-y divide-slate-800/80">
                    {funcNeighbors.callers.map((e) => {
                      const caller = funcMap.get(e.sourceId);
                      return (
                        <button
                          key={e.id}
                          type="button"
                          onClick={() => setSelectedFuncId(e.sourceId)}
                          className="w-full py-2 text-left hover:bg-slate-800/40 px-2 -mx-2 rounded transition-colors cursor-pointer"
                        >
                          <div className="text-xs font-mono text-emerald-300 truncate">
                            {caller?.routePath || `${caller?.name || e.sourceId}()`}
                          </div>
                          <div className="text-[11px] text-slate-500 font-mono">
                            {caller?.filePath}:{e.line} · {e.label}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-200">
                  Calls ({funcNeighbors.callees.length})
                </div>
                {funcNeighbors.callees.length === 0 ? (
                  <p className="text-xs text-slate-500">Leaf function — calls only external libraries or built-ins.</p>
                ) : (
                  <div className="divide-y divide-slate-800/80">
                    {funcNeighbors.callees.map((e) => {
                      const callee = funcMap.get(e.targetId);
                      return (
                        <button
                          key={e.id}
                          type="button"
                          onClick={() => setSelectedFuncId(e.targetId)}
                          className="w-full py-2 text-left hover:bg-slate-800/40 px-2 -mx-2 rounded transition-colors cursor-pointer"
                        >
                          <div className="text-xs font-mono text-blue-300 truncate">
                            {callee?.routePath || `${callee?.name || e.targetId}()`}
                          </div>
                          <div className="text-[11px] text-slate-500 font-mono">
                            {callee?.filePath} · line {e.line} · {e.label}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </>
          ) : selectedFile ? (
            <>
              <div className="pb-3.5 border-b border-slate-800 space-y-1.5">
                <div className="flex flex-wrap items-center gap-x-2 text-[11px] font-mono text-slate-400">
                  <span className={LAYER_META[selectedFile.layer].text}>
                    {LAYER_META[selectedFile.layer].label}
                  </span>
                  <span>·</span>
                  <span>{selectedFile.language}</span>
                  <span>·</span>
                  <span className="tabular-nums">{selectedFile.linesOfCode} LOC</span>
                </div>
                <h3 className="text-base font-semibold text-slate-100 font-mono break-all">
                  {selectedFile.name}
                </h3>
                <div className="text-xs font-mono text-slate-400 break-all">{selectedFile.path}</div>

                <div className="pt-2 flex flex-wrap items-center gap-2">
                  {selectedFile.functionCount > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        setFnFileFilter(selectedFile.id);
                        setViewMode('functions');
                        setSelectedFuncId(selectedFile.functions[0]?.id || null);
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg cursor-pointer"
                    >
                      <GitFork className="w-3.5 h-3.5" />
                      Inspect Inner Calls
                    </button>
                  )}
                  {selectedFile.issueCount > 0 && onOpenFindingsForFile && (
                    <button
                      type="button"
                      onClick={() => onOpenFindingsForFile(selectedFile.path)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-amber-200 bg-slate-800 hover:bg-slate-700 rounded-lg cursor-pointer"
                    >
                      View {selectedFile.issueCount} Finding{selectedFile.issueCount > 1 ? 's' : ''}
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>

              {/* Used By (Inbound) */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-200">
                  Connected From / Used By ({fileNeighbors.inbound.length})
                </div>
                {fileNeighbors.inbound.length === 0 ? (
                  <p className="text-xs text-slate-500">Top-level entry point or standalone module.</p>
                ) : (
                  <div className="divide-y divide-slate-800/80">
                    {fileNeighbors.inbound.map((edge) => {
                      const src = fileMap.get(edge.sourceId);
                      return (
                        <button
                          key={edge.id}
                          type="button"
                          onClick={() => setSelectedFileId(edge.sourceId)}
                          className="w-full py-2 text-left hover:bg-slate-800/40 px-2 -mx-2 rounded transition-colors cursor-pointer"
                        >
                          <div className="text-xs font-mono text-sky-300 truncate">
                            {src?.path || edge.sourceId}
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono truncate">
                            via {edge.label} · line {edge.line}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Depends On (Outbound) */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-200">
                  Connects To / Depends On ({fileNeighbors.outbound.length})
                </div>
                {fileNeighbors.outbound.length === 0 ? (
                  <p className="text-xs text-slate-500">No internal repository file imports detected.</p>
                ) : (
                  <div className="divide-y divide-slate-800/80">
                    {fileNeighbors.outbound.map((edge) => {
                      const tgt = fileMap.get(edge.targetId);
                      return (
                        <button
                          key={edge.id}
                          type="button"
                          onClick={() => setSelectedFileId(edge.targetId)}
                          className="w-full py-2 text-left hover:bg-slate-800/40 px-2 -mx-2 rounded transition-colors cursor-pointer"
                        >
                          <div className="text-xs font-mono text-emerald-300 truncate">
                            {tgt?.path || edge.targetId}
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono truncate">
                            via {edge.label} · line {edge.line}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Inner Functions */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-200">
                  Inner Functions & Routes ({selectedFile.functions.length})
                </div>
                {selectedFile.functions.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    No functions declared in this file (configuration, manifest, or script).
                  </p>
                ) : (
                  <div className="divide-y divide-slate-800/80">
                    {selectedFile.functions.map((fn) => (
                      <button
                        key={fn.id}
                        type="button"
                        onClick={() => {
                          setFnFileFilter(selectedFile.id);
                          setSelectedFuncId(fn.id);
                          setViewMode('functions');
                        }}
                        className="w-full py-2 text-left hover:bg-slate-800/40 px-2 -mx-2 rounded transition-colors cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-mono text-slate-200 truncate">
                            {fn.routePath || `${fn.name}()`}
                          </span>
                          <span className="text-[11px] font-mono text-slate-500 tabular-nums shrink-0">
                            L{fn.startLine}–{fn.endLine}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500 font-mono">
                          {fn.kind}
                          {fn.issueCount > 0 ? ` · ${fn.issueCount} issue${fn.issueCount > 1 ? 's' : ''}` : ''}
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {graph.externalPackages.length > 0 && (
                <div className="pt-3 border-t border-slate-800 space-y-1.5">
                  <div className="text-xs font-semibold text-slate-300">
                    External Packages Referenced
                  </div>
                  <p className="text-[11px] font-mono text-slate-400 leading-relaxed">
                    {graph.externalPackages.join(' · ')}
                  </p>
                </div>
              )}
            </>
          ) : (
            <div className="space-y-3 text-xs text-slate-400">
              <div className="text-sm font-semibold text-slate-100">Inspect connections</div>
              <p>
                Select any file node, function node, or directory entry on the left to trace who calls it, what it depends on, and how data flows across modules.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
