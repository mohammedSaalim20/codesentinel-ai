import {
  ArchCallEdge,
  ArchFileEdge,
  ArchFileNode,
  ArchFunctionNode,
  ArchSuggestion,
  ArchitectureGraph,
  ArchTreeNode,
  FileMetric,
  RepoFile,
  SeverityLevel,
  UnifiedFinding,
} from '../../shared/types.ts';

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Informational: 1,
};

const JS_TS_KEYWORDS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'typeof', 'void',
  'delete', 'await', 'async', 'function', 'class', 'constructor', 'super',
  'import', 'export', 'from', 'require', 'throw', 'try', 'finally', 'else',
  'case', 'default', 'in', 'of', 'instanceof', 'yield', 'with', 'do',
]);

const PY_KEYWORDS = new Set([
  'if', 'for', 'while', 'with', 'return', 'def', 'class', 'import', 'from',
  'except', 'raise', 'assert', 'print', 'len', 'str', 'int', 'float', 'bool',
  'list', 'dict', 'set', 'tuple', 'range', 'enumerate', 'zip', 'sum', 'min',
  'max', 'open', 'isinstance', 'getattr', 'setattr', 'hasattr', 'bytes', 'type',
  'super', 'await', 'async', 'elif', 'else', 'try', 'finally', 'lambda', 'yield',
]);

function classifyLayer(filePath: string, language: string): ArchFileNode['layer'] {
  const lower = filePath.toLowerCase();
  const base = lower.split('/').pop() || lower;

  if (language === 'Manifest' || language === 'Dockerfile' || language === 'YAML' || language === 'TOML' || language === 'JSON') {
    return 'config';
  }
  if (/^(main|index|app|server|entrypoint)\.(py|ts|tsx|js|jsx|go|rs)$/.test(base) || base === 'expressapp.ts') {
    return 'entry';
  }
  if (/\/(api|routes?|controllers?|handlers?|gateway|endpoints?)\//.test(`/${lower}`)) {
    return 'api';
  }
  if (/\/(db|database|models?|repositories|repository|migrations?|schemas?|store)\//.test(`/${lower}`) || /repository|session|store|model/.test(base)) {
    return 'data';
  }
  if (/\.(tsx|jsx)$/.test(lower) || /\/(components?|pages?|views?|frontend|ui|screens?|hooks?)\//.test(`/${lower}`)) {
    return 'ui';
  }
  if (/\/(services?|domain|core|workers?|pipelines?|scanners?|ai|auth|billing|orders)\//.test(`/${lower}`)) {
    return 'service';
  }
  if (/\/(utils?|helpers?|lib|common|shared|security)\//.test(`/${lower}`)) {
    return 'utility';
  }
  return 'service';
}

function normalizePosix(input: string): string {
  const parts = input.replace(/\\/g, '/').split('/');
  const out: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      out.pop();
    } else {
      out.push(part);
    }
  }
  return out.join('/');
}

function dirname(filePath: string): string {
  const idx = filePath.lastIndexOf('/');
  return idx === -1 ? '' : filePath.slice(0, idx);
}

function basename(filePath: string): string {
  const idx = filePath.lastIndexOf('/');
  return idx === -1 ? filePath : filePath.slice(idx + 1);
}

function resolveImportPath(
  fromFile: string,
  rawSpec: string,
  filePathSet: Set<string>,
  language: string,
): string | null {
  const spec = rawSpec.trim();
  if (!spec) return null;

  // Python module dot paths (e.g. app.services.auth or .auth)
  if (language === 'Python') {
    if (spec.startsWith('.')) {
      const dots = spec.match(/^\.+/)?.[0].length || 1;
      const rest = spec.slice(dots).replace(/\./g, '/');
      let baseDir = dirname(fromFile);
      for (let i = 1; i < dots; i++) {
        baseDir = dirname(baseDir);
      }
      const candidateBase = normalizePosix(baseDir ? `${baseDir}/${rest}` : rest);
      const candidates = [
        `${candidateBase}.py`,
        `${candidateBase}/__init__.py`,
      ];
      return candidates.find((c) => filePathSet.has(c)) || null;
    }
    const asPath = spec.replace(/\./g, '/');
    const candidates = [`${asPath}.py`, `${asPath}/__init__.py`];
    for (const c of candidates) {
      if (filePathSet.has(c)) return c;
    }
    // Suffix match for src/ layouts
    for (const known of filePathSet) {
      if (known.endsWith(`/${asPath}.py`) || known.endsWith(`/${asPath}/__init__.py`)) {
        return known;
      }
    }
    return null;
  }

  // JS/TS relative imports
  if (spec.startsWith('.') || spec.startsWith('@/')) {
    const base = spec.startsWith('@/')
      ? normalizePosix(spec.slice(2))
      : normalizePosix(`${dirname(fromFile)}/${spec}`);
    const exts = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.tsx', '/index.js'];
    for (const ext of exts) {
      const candidate = normalizePosix(`${base}${ext}`);
      if (filePathSet.has(candidate)) return candidate;
    }
    // Handle explicit .js referencing .ts
    if (spec.endsWith('.js')) {
      const tsCand = normalizePosix(`${base.slice(0, -3)}.ts`);
      if (filePathSet.has(tsCand)) return tsCand;
      const tsxCand = normalizePosix(`${base.slice(0, -3)}.tsx`);
      if (filePathSet.has(tsxCand)) return tsxCand;
    }
  }

  // Go relative/suffix matching
  if (language === 'Go') {
    for (const known of filePathSet) {
      if (known.endsWith('.go') && spec.includes(dirname(known)) && dirname(known).length > 1) {
        return known;
      }
    }
  }

  return null;
}

function estimateBlockEnd(lines: string[], startIdx: number, language: string): number {
  const maxScan = Math.min(lines.length, startIdx + 120);
  if (language === 'Python') {
    const baseIndent = (lines[startIdx].match(/^\s*/)?.[0].length) ?? 0;
    let endIdx = startIdx;
    for (let i = startIdx + 1; i < maxScan; i++) {
      const line = lines[i];
      if (!line.trim() || line.trim().startsWith('#')) continue;
      const indent = line.match(/^\s*/)?.[0].length ?? 0;
      if (indent <= baseIndent) break;
      endIdx = i;
    }
    return endIdx + 1;
  }

  let depth = 0;
  let seenBrace = false;
  for (let i = startIdx; i < maxScan; i++) {
    const line = lines[i];
    for (const ch of line) {
      if (ch === '{') {
        depth += 1;
        seenBrace = true;
      } else if (ch === '}') {
        depth -= 1;
        if (seenBrace && depth <= 0) {
          return i + 1;
        }
      }
    }
    if (!seenBrace && i > startIdx + 6) break;
  }
  return Math.min(lines.length, startIdx + 15);
}

interface ExtractedImport {
  spec: string;
  symbols: string[];
  kind: ArchFileEdge['kind'];
  line: number;
}

function extractImports(file: RepoFile): ExtractedImport[] {
  const lines = file.content.split(/\r?\n/);
  const imports: ExtractedImport[] = [];

  if (file.language === 'Python') {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      const fromMatch = line.match(/^from\s+([.\w]+)\s+import\s+(.+)$/);
      if (fromMatch) {
        const spec = fromMatch[1];
        const rawSyms = fromMatch[2]
          .replace(/\(|\)/g, '')
          .split(',')
          .map((s) => s.trim().split(/\s+as\s+/)[0].trim())
          .filter((s) => s && s !== '*');
        imports.push({ spec, symbols: rawSyms.slice(0, 6), kind: 'import', line: i + 1 });
        continue;
      }
      const impMatch = line.match(/^import\s+([\w.,\s]+)/);
      if (impMatch) {
        const mods = impMatch[1].split(',').map((m) => m.trim().split(/\s+as\s+/)[0].trim());
        for (const mod of mods) {
          if (mod) imports.push({ spec: mod, symbols: [], kind: 'import', line: i + 1 });
        }
      }
    }
    return imports;
  }

  if (file.language === 'TypeScript' || file.language === 'JavaScript') {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      // import { a, b } from './mod'  OR  import Foo from './mod'
      const esmMatch = line.match(/^\s*import\s+(?:type\s+)?(?:(.+?)\s+from\s+)?['"]([^'"]+)['"]/);
      if (esmMatch) {
        const rawClause = (esmMatch[1] || '').trim();
        const spec = esmMatch[2];
        const symbols: string[] = [];
        const braceMatch = rawClause.match(/\{([^}]+)\}/);
        if (braceMatch) {
          braceMatch[1].split(',').forEach((s) => {
            const clean = s.replace(/\btype\s+/, '').trim().split(/\s+as\s+/)[0].trim();
            if (clean) symbols.push(clean);
          });
        }
        const defaultName = rawClause.replace(/\{[^}]*\}/, '').replace(/,/g, '').trim();
        if (defaultName && !defaultName.startsWith('*')) {
          symbols.push(defaultName);
        }
        imports.push({ spec, symbols: symbols.slice(0, 6), kind: 'import', line: i + 1 });
        continue;
      }
      // require('./mod')
      const reqMatch = line.match(/(?:const|let|var)\s+(?:\{([^}]+)\}|(\w+))\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/);
      if (reqMatch) {
        const syms = reqMatch[1]
          ? reqMatch[1].split(',').map((s) => s.trim()).filter(Boolean)
          : reqMatch[2]
            ? [reqMatch[2]]
            : [];
        imports.push({ spec: reqMatch[3], symbols: syms.slice(0, 6), kind: 'require', line: i + 1 });
      }
    }
    return imports;
  }

  if (file.language === 'Go') {
    let inBlock = false;
    for (let i = 0; i < lines.length; i++) {
      const trimmed = lines[i].trim();
      if (trimmed.startsWith('import (')) {
        inBlock = true;
        continue;
      }
      if (inBlock && trimmed === ')') {
        inBlock = false;
        continue;
      }
      const m = trimmed.match(/^(?:import\s+)?(?:[\w.]+\s+)?"([^"]+)"/);
      if (m && (inBlock || trimmed.startsWith('import '))) {
        imports.push({ spec: m[1], symbols: [], kind: 'import', line: i + 1 });
      }
    }
    return imports;
  }

  if (file.language === 'Dockerfile') {
    for (let i = 0; i < lines.length; i++) {
      const trimmed = lines[i].trim();
      const pipReq = trimmed.match(/pip\s+install.*-r\s+(\S+)/i);
      if (pipReq) imports.push({ spec: pipReq[1], symbols: ['pip install'], kind: 'config', line: i + 1 });
      const npmReq = trimmed.match(/(npm|pnpm|yarn)\s+(install|ci)/i);
      if (npmReq) imports.push({ spec: 'package.json', symbols: [npmReq[0]], kind: 'config', line: i + 1 });
    }
  }

  return imports;
}

function extractFunctions(
  file: RepoFile,
  fileId: string,
  fileFindings: UnifiedFinding[],
): ArchFunctionNode[] {
  const lines = file.content.split(/\r?\n/);
  const funcs: ArchFunctionNode[] = [];
  const seen = new Set<string>();

  const countIssuesInRange = (startLine: number, endLine: number) =>
    fileFindings.filter((f) => f.startLine >= startLine && f.startLine <= endLine).length;

  const pushFunc = (
    name: string,
    kind: ArchFunctionNode['kind'],
    startIdx: number,
    signature: string,
    isExported: boolean,
    routePath?: string,
  ) => {
    const key = `${name}:${startIdx + 1}`;
    if (!name || seen.has(key)) return;
    seen.add(key);
    const startLine = startIdx + 1;
    const endLine = Math.max(startLine, estimateBlockEnd(lines, startIdx, file.language));
    funcs.push({
      id: `${fileId}::${name}`,
      fileId,
      filePath: file.path,
      name,
      kind,
      signature: signature.trim().slice(0, 110),
      startLine,
      endLine,
      isExported,
      routePath,
      issueCount: countIssuesInRange(startLine, endLine),
    });
  };

  if (file.language === 'Python') {
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();
      const defMatch = raw.match(/^(\s*)(async\s+)?def\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)/);
      if (defMatch) {
        const isAsync = Boolean(defMatch[2]);
        const name = defMatch[3];
        const params = defMatch[4].trim().slice(0, 60);
        const prevLine = i > 0 ? lines[i - 1].trim() : '';
        const routeMatch = prevLine.match(/@\w+\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]/i);
        const isIndented = defMatch[1].length >= 2;
        const kind: ArchFunctionNode['kind'] = routeMatch
          ? 'route'
          : isIndented
            ? 'method'
            : isAsync
              ? 'async-function'
              : 'function';
        const sig = `${isAsync ? 'async ' : ''}def ${name}(${params})`;
        pushFunc(
          name,
          kind,
          i,
          sig,
          !name.startsWith('_'),
          routeMatch ? `${routeMatch[1].toUpperCase()} ${routeMatch[2]}` : undefined,
        );
        continue;
      }
      const clsMatch = trimmed.match(/^class\s+([A-Z]\w*)(?:\(([^)]*)\))?:/);
      if (clsMatch) {
        pushFunc(clsMatch[1], 'class', i, `class ${clsMatch[1]}${clsMatch[2] ? `(${clsMatch[2]})` : ''}`, !clsMatch[1].startsWith('_'));
      }
    }
    return funcs;
  }

  if (file.language === 'TypeScript' || file.language === 'JavaScript') {
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();

      // Express / Fastify route handlers: app.get('/api/users', async (req, res) => {
      const routeMatch = trimmed.match(/\b(app|router)\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]/i);
      if (routeMatch) {
        const method = routeMatch[2].toUpperCase();
        const rPath = routeMatch[3];
        const handlerName = `${method} ${rPath}`;
        pushFunc(handlerName, 'route', i, `${routeMatch[1]}.${routeMatch[2]}('${rPath}', handler)`, true, handlerName);
        continue;
      }

      // Named function declarations
      const fnMatch = raw.match(/^\s*(export\s+(?:default\s+)?)?(async\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/);
      if (fnMatch) {
        const isExported = Boolean(fnMatch[1]);
        const isAsync = Boolean(fnMatch[2]);
        const name = fnMatch[3];
        const params = fnMatch[4].trim().slice(0, 60);
        const kind: ArchFunctionNode['kind'] =
          file.path.endsWith('.tsx') && /^[A-Z]/.test(name)
            ? 'component'
            : /^use[A-Z]/.test(name)
              ? 'hook'
              : isAsync
                ? 'async-function'
                : 'function';
        pushFunc(name, kind, i, `${isAsync ? 'async ' : ''}function ${name}(${params})`, isExported);
        continue;
      }

      // Arrow functions: export const foo = async (...) => {
      const arrowMatch = raw.match(/^\s*(export\s+)?(?:const|let)\s+([A-Za-z_]\w*)\s*=\s*(async\s+)?\(([^)]*)\)\s*(?::[^=]+)?=>/);
      if (arrowMatch) {
        const isExported = Boolean(arrowMatch[1]);
        const name = arrowMatch[2];
        const isAsync = Boolean(arrowMatch[3]);
        const params = arrowMatch[4].trim().slice(0, 50);
        const kind: ArchFunctionNode['kind'] =
          file.path.endsWith('.tsx') && /^[A-Z]/.test(name)
            ? 'component'
            : /^use[A-Z]/.test(name)
              ? 'hook'
              : isAsync
                ? 'async-function'
                : 'function';
        pushFunc(name, kind, i, `${isAsync ? 'async ' : ''}const ${name} = (${params}) =>`, isExported);
        continue;
      }

      // Class declarations
      const clsMatch = raw.match(/^\s*(export\s+)?class\s+([A-Z]\w*)/);
      if (clsMatch) {
        pushFunc(clsMatch[2], 'class', i, `class ${clsMatch[2]}`, Boolean(clsMatch[1]));
      }
    }
    return funcs;
  }

  if (file.language === 'Go') {
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)\s*\(([^)]*)\)/);
      if (m) {
        pushFunc(m[1], 'function', i, `func ${m[1]}(${m[2].slice(0, 50)})`, /^[A-Z]/.test(m[1]));
      }
    }
  }

  return funcs;
}

function buildDirectoryTree(files: ArchFileNode[]): { tree: ArchTreeNode[]; totalFolders: number } {
  const rootChildren: ArchTreeNode[] = [];
  const folderMap = new Map<string, ArchTreeNode>();

  const ensureFolder = (folderPath: string): ArchTreeNode => {
    const existing = folderMap.get(folderPath);
    if (existing) return existing;

    const parts = folderPath.split('/');
    const name = parts[parts.length - 1];
    const node: ArchTreeNode = {
      id: `dir:${folderPath}`,
      name,
      path: folderPath,
      type: 'folder',
      children: [],
      functionCount: 0,
      issueCount: 0,
      linesOfCode: 0,
    };
    folderMap.set(folderPath, node);

    if (parts.length === 1) {
      rootChildren.push(node);
    } else {
      const parentPath = parts.slice(0, -1).join('/');
      const parent = ensureFolder(parentPath);
      parent.children = parent.children || [];
      parent.children.push(node);
    }
    return node;
  };

  for (const file of files) {
    const fileNode: ArchTreeNode = {
      id: file.id,
      name: file.name,
      path: file.path,
      type: 'file',
      language: file.language,
      layer: file.layer,
      linesOfCode: file.linesOfCode,
      functionCount: file.functionCount,
      inboundCount: file.dependentCount,
      outboundCount: file.importCount,
      issueCount: file.issueCount,
    };

    if (!file.directory) {
      rootChildren.push(fileNode);
    } else {
      const folder = ensureFolder(file.directory);
      folder.children = folder.children || [];
      folder.children.push(fileNode);
      // Roll up metrics to ancestor folders
      const segs = file.directory.split('/');
      for (let i = 1; i <= segs.length; i++) {
        const anc = folderMap.get(segs.slice(0, i).join('/'));
        if (anc) {
          anc.functionCount = (anc.functionCount || 0) + file.functionCount;
          anc.issueCount = (anc.issueCount || 0) + file.issueCount;
          anc.linesOfCode = (anc.linesOfCode || 0) + file.linesOfCode;
        }
      }
    }
  }

  const sortNodes = (nodes: ArchTreeNode[]) => {
    nodes.sort((a, b) => {
      if (a.type !== b.type) return a.type === 'folder' ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    for (const n of nodes) {
      if (n.children) sortNodes(n.children);
    }
  };
  sortNodes(rootChildren);

  return { tree: rootChildren, totalFolders: folderMap.size };
}

/**
 * Extracts strictly structural metadata (directory layout, file imports/dependencies,
 * and intra-/cross-file function call edges) WITHOUT retaining any raw source code.
 */
export function buildArchitectureGraph(
  files: RepoFile[],
  findings: UnifiedFinding[],
): ArchitectureGraph {
  const filePathSet = new Set(files.map((f) => normalizePosix(f.path)));
  const fileIdByPath = new Map<string, string>();
  const fileNodes: ArchFileNode[] = [];
  const fileEdges: ArchFileEdge[] = [];
  const allFunctions: ArchFunctionNode[] = [];
  const callEdges: ArchCallEdge[] = [];
  const externalPackages = new Set<string>();

  const findingsByFile = new Map<string, UnifiedFinding[]>();
  for (const f of findings) {
    const key = normalizePosix(f.filePath);
    const list = findingsByFile.get(key) || [];
    list.push(f);
    findingsByFile.set(key, list);
  }

  // Pass 1: Create file nodes and extract inner functions
  for (const file of files) {
    const normPath = normalizePosix(file.path);
    const fileId = `file:${normPath}`;
    fileIdByPath.set(normPath, fileId);
    const fileFindings = findingsByFile.get(normPath) || [];
    let highestSeverity: SeverityLevel | undefined;
    for (const ff of fileFindings) {
      if (!highestSeverity || SEVERITY_RANK[ff.severity] > SEVERITY_RANK[highestSeverity]) {
        highestSeverity = ff.severity;
      }
    }

    const funcs = extractFunctions({ ...file, path: normPath }, fileId, fileFindings);
    allFunctions.push(...funcs);

    const loc = file.content.split(/\r?\n/).filter((l) => l.trim().length > 0).length;
    fileNodes.push({
      id: fileId,
      path: normPath,
      name: basename(normPath),
      directory: dirname(normPath),
      language: file.language,
      layer: classifyLayer(normPath, file.language),
      linesOfCode: loc,
      functionCount: funcs.length,
      importCount: 0,
      dependentCount: 0,
      issueCount: fileFindings.length,
      highestSeverity,
      functions: funcs,
    });
  }

  // Lookup maps for function resolution
  const funcsByFile = new Map<string, ArchFunctionNode[]>();
  const funcsByName = new Map<string, ArchFunctionNode[]>();
  for (const fn of allFunctions) {
    const fl = funcsByFile.get(fn.fileId) || [];
    fl.push(fn);
    funcsByFile.set(fn.fileId, fl);

    if (!fn.routePath) {
      const nl = funcsByName.get(fn.name) || [];
      nl.push(fn);
      funcsByName.set(fn.name, nl);
    }
  }

  // Map route paths -> route handler function for HTTP fetch() linkage
  const routeHandlers: ArchFunctionNode[] = allFunctions.filter((fn) => Boolean(fn.routePath));

  // Pass 2: Extract file-to-file edges (imports, requires, config refs, HTTP API links)
  const fileEdgeKeySet = new Set<string>();
  const importedTargetsByFile = new Map<string, Set<string>>();

  const addFileEdge = (
    sourceId: string,
    targetId: string,
    kind: ArchFileEdge['kind'],
    symbols: string[],
    line: number,
    isExternal: boolean,
  ) => {
    if (sourceId === targetId) return;
    const key = `${sourceId}->${targetId}:${kind}`;
    if (fileEdgeKeySet.has(key)) return;
    fileEdgeKeySet.add(key);

    const cleanSymbols = Array.from(new Set(symbols)).slice(0, 5);
    const label =
      kind === 'http-call'
        ? `calls API ${cleanSymbols[0] || ''}`.trim()
        : kind === 'config'
          ? `uses ${cleanSymbols[0] || 'manifest'}`
          : cleanSymbols.length > 0
            ? `${kind} { ${cleanSymbols.join(', ')} }`
            : kind;

    fileEdges.push({
      id: `fedge_${fileEdges.length + 1}`,
      sourceId,
      targetId,
      kind,
      symbols: cleanSymbols,
      label,
      line,
      isExternal,
    });

    if (!isExternal) {
      const set = importedTargetsByFile.get(sourceId) || new Set<string>();
      set.add(targetId);
      importedTargetsByFile.set(sourceId, set);
    }
  };

  for (const file of files) {
    const normPath = normalizePosix(file.path);
    const sourceId = fileIdByPath.get(normPath)!;
    const extracted = extractImports({ ...file, path: normPath });

    for (const imp of extracted) {
      const resolved = resolveImportPath(normPath, imp.spec, filePathSet, file.language);
      if (resolved) {
        const targetId = fileIdByPath.get(resolved)!;
        addFileEdge(sourceId, targetId, imp.kind, imp.symbols, imp.line, false);
      } else {
        // Track major external packages (without cluttering internal graph edges)
        const pkgName = imp.spec.startsWith('@')
          ? imp.spec.split('/').slice(0, 2).join('/')
          : imp.spec.split('/')[0].split('.')[0];
        if (pkgName && !imp.spec.startsWith('.')) {
          externalPackages.add(pkgName);
        }
      }
    }

    // Detect Dockerfile/config referencing manifest files
    if (file.language === 'Dockerfile') {
      const lines = file.content.split(/\r?\n/);
      lines.forEach((ln, idx) => {
        if (ln.includes('app.main:app') && fileIdByPath.has('app/main.py')) {
          addFileEdge(sourceId, fileIdByPath.get('app/main.py')!, 'config', ['uvicorn entrypoint'], idx + 1, false);
        }
      });
    }

    // Detect cross-layer HTTP calls from frontend/services to backend route handlers
    if (file.language === 'TypeScript' || file.language === 'JavaScript' || file.language === 'Python') {
      const lines = file.content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const m = lines[i].match(/(?:fetch|axios\.(?:get|post|put|delete)|requests\.(?:get|post))\(\s*['"`](\/[a-zA-Z0-9_/\-{}]+)['"`]/i);
        if (!m) continue;
        const callPath = m[1];
        for (const rh of routeHandlers) {
          const cleanRoute = rh.routePath?.replace(/^(GET|POST|PUT|DELETE|PATCH)\s+/i, '') || '';
          if (cleanRoute && callPath.startsWith(cleanRoute) && rh.fileId !== sourceId) {
            addFileEdge(sourceId, rh.fileId, 'http-call', [callPath], i + 1, false);
          }
        }
      }
    }
  }

  // Pass 3: Detect inner function-to-function & cross-file call edges
  const callEdgeKeySet = new Set<string>();
  for (const file of files) {
    const normPath = normalizePosix(file.path);
    const sourceFileId = fileIdByPath.get(normPath)!;
    const localFuncs = funcsByFile.get(sourceFileId) || [];
    if (localFuncs.length === 0) continue;

    const lines = file.content.split(/\r?\n/);
    const importedFiles = importedTargetsByFile.get(sourceFileId) || new Set<string>();
    const kwSet = file.language === 'Python' ? PY_KEYWORDS : JS_TS_KEYWORDS;

    for (const caller of localFuncs) {
      const bodyStart = caller.startLine; // skip definition line (1-indexed -> startLine is next line)
      const bodyEnd = Math.min(lines.length, caller.endLine);

      for (let lineIdx = bodyStart; lineIdx < bodyEnd; lineIdx++) {
        const lineText = lines[lineIdx];
        const trimmed = lineText.trim();
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#')) continue;

        // Match HTTP route calls from inside a function body
        const httpMatch = trimmed.match(/(?:fetch|axios\.(?:get|post|put|delete)|requests\.(?:get|post))\(\s*['"`](\/[a-zA-Z0-9_/\-{}]+)['"`]/i);
        if (httpMatch) {
          const targetPath = httpMatch[1];
          for (const rh of routeHandlers) {
            const cleanRoute = rh.routePath?.replace(/^(GET|POST|PUT|DELETE|PATCH)\s+/i, '') || '';
            if (cleanRoute && targetPath.startsWith(cleanRoute) && rh.id !== caller.id) {
              const key = `${caller.id}->${rh.id}`;
              if (!callEdgeKeySet.has(key)) {
                callEdgeKeySet.add(key);
                callEdges.push({
                  id: `cedge_${callEdges.length + 1}`,
                  sourceId: caller.id,
                  targetId: rh.id,
                  sourceFileId,
                  targetFileId: rh.fileId,
                  kind: 'route-handler',
                  line: lineIdx + 1,
                  label: `requests ${cleanRoute}`,
                });
              }
            }
          }
        }

        // Match identifier(...) invocations
        const callRegex = /\b([A-Za-z_]\w*)\s*\(/g;
        let match: RegExpExecArray | null;
        while ((match = callRegex.exec(lineText)) !== null) {
          const calleeName = match[1];
          if (calleeName === caller.name || kwSet.has(calleeName)) continue;

          // Prefer same-file target first, then imported-file targets
          const localTarget = localFuncs.find((f) => f.name === calleeName && !f.routePath);
          let target: ArchFunctionNode | undefined = localTarget;
          let isCrossFile = false;

          if (!target) {
            const candidates = funcsByName.get(calleeName) || [];
            target = candidates.find((c) => importedFiles.has(c.fileId));
            if (target) isCrossFile = true;
          }

          if (!target || target.id === caller.id) continue;

          const key = `${caller.id}->${target.id}`;
          if (callEdgeKeySet.has(key)) continue;
          callEdgeKeySet.add(key);

          const isAsync = /\bawait\s+[A-Za-z_.]*$/.test(lineText.slice(0, match.index));
          callEdges.push({
            id: `cedge_${callEdges.length + 1}`,
            sourceId: caller.id,
            targetId: target.id,
            sourceFileId,
            targetFileId: target.fileId,
            kind: isCrossFile ? 'cross-file' : isAsync ? 'async-call' : 'call',
            line: lineIdx + 1,
            label: isCrossFile ? `cross-file call` : isAsync ? 'awaits' : 'calls',
          });
        }
      }
    }
  }

  // Pass 4: Populate inbound/outbound degree counts on file nodes
  const inMap = new Map<string, number>();
  const outMap = new Map<string, number>();
  for (const edge of fileEdges) {
    if (edge.isExternal) continue;
    outMap.set(edge.sourceId, (outMap.get(edge.sourceId) || 0) + 1);
    inMap.set(edge.targetId, (inMap.get(edge.targetId) || 0) + 1);
  }
  for (const node of fileNodes) {
    node.importCount = outMap.get(node.id) || 0;
    node.dependentCount = inMap.get(node.id) || 0;
  }

  const { tree, totalFolders } = buildDirectoryTree(fileNodes);
  const suggestions = generateArchitectureSuggestions({
    files: fileNodes,
    fileEdges,
    functions: allFunctions,
    callEdges,
    findings,
    externalPackages: Array.from(externalPackages),
  });

  return {
    generatedAt: new Date().toISOString(),
    totalFiles: fileNodes.length,
    totalFolders,
    totalFunctions: allFunctions.length,
    totalFileEdges: fileEdges.filter((e) => !e.isExternal).length,
    totalCallEdges: callEdges.length,
    externalPackages: Array.from(externalPackages).sort().slice(0, 24),
    files: fileNodes,
    fileEdges,
    functions: allFunctions,
    callEdges,
    tree,
    suggestions,
    summaryNote: 'Structural metadata only (file paths, imports, function signatures, and call links). Zero source code is retained.',
  };
}

/**
 * Generates concrete, evidence-backed code quality, architecture, performance,
 * security hygiene, testing, and workflow improvement suggestions strictly from
 * structural metadata and finding summaries (zero source code needed).
 */
export function generateArchitectureSuggestions(params: {
  files: ArchFileNode[];
  fileEdges: ArchFileEdge[];
  functions: ArchFunctionNode[];
  callEdges: ArchCallEdge[];
  findings: UnifiedFinding[];
  externalPackages: string[];
}): ArchSuggestion[] {
  const { files, fileEdges, functions, callEdges, findings, externalPackages } = params;
  const suggestions: ArchSuggestion[] = [];
  const fileById = new Map(files.map((f) => [f.id, f]));
  const internalEdges = fileEdges.filter((e) => !e.isExternal);

  const push = (item: Omit<ArchSuggestion, 'id'>) => {
    suggestions.push({
      id: `sug_${suggestions.length + 1}`,
      ...item,
    });
  };

  // 1. Circular Dependency Detection (DFS)
  const adj = new Map<string, string[]>();
  for (const e of internalEdges) {
    const list = adj.get(e.sourceId) || [];
    list.push(e.targetId);
    adj.set(e.sourceId, list);
  }
  const visited = new Set<string>();
  const stack = new Set<string>();
  const pathStack: string[] = [];
  const cycleKeys = new Set<string>();

  const dfs = (nodeId: string) => {
    visited.add(nodeId);
    stack.add(nodeId);
    pathStack.push(nodeId);
    for (const next of adj.get(nodeId) || []) {
      if (!visited.has(next)) {
        dfs(next);
      } else if (stack.has(next)) {
        const startIdx = pathStack.indexOf(next);
        const cycle = pathStack.slice(startIdx);
        const sortedKey = [...cycle].sort().join('|');
        if (cycle.length >= 2 && !cycleKeys.has(sortedKey)) {
          cycleKeys.add(sortedKey);
          const cycleFiles = cycle.map((id) => fileById.get(id)).filter(Boolean) as ArchFileNode[];
          push({
            title: `Break circular dependency between ${cycleFiles.map((f) => f.name).join(' ↔ ')}`,
            category: 'Architecture',
            priority: 'High',
            effort: 'Medium',
            evidence: `Detected import cycle: ${cycleFiles.map((f) => f.path).join(' → ')} → ${cycleFiles[0]?.path}.`,
            whyItMatters: 'Circular imports cause initialization bugs, break tree-shaking, and force unrelated modules to change and retest together.',
            recommendation: 'Extract shared types, interfaces, or helper functions into a dedicated module that both files import one-way.',
            actionSteps: [
              'Identify the shared symbols referenced by both sides of the cycle.',
              'Move those shared types or pure helpers into a new neutral module (e.g., types/ or common/).',
              'Add a lint rule (import/no-cycle or ruff/import-linter) in CI to block future cycles.',
            ],
            targetFileIds: cycleFiles.map((f) => f.id),
            targetFilePaths: cycleFiles.map((f) => f.path),
            targetFunctionIds: [],
          });
        }
      }
    }
    pathStack.pop();
    stack.delete(nodeId);
  };
  for (const f of files) {
    if (!visited.has(f.id)) dfs(f.id);
  }

  // 2. Layering & Boundary Violations (API/UI jumping straight into Data/DB layer)
  for (const edge of internalEdges) {
    const src = fileById.get(edge.sourceId);
    const tgt = fileById.get(edge.targetId);
    if (!src || !tgt) continue;

    if ((src.layer === 'api' || src.layer === 'ui') && tgt.layer === 'data') {
      push({
        title: `Route ${src.name} through a service layer instead of directly calling ${tgt.name}`,
        category: 'Architecture',
        priority: 'Medium',
        effort: 'Medium',
        evidence: `${src.path} (${src.layer}) directly imports ${tgt.path} (data) at line ${edge.line} via ${edge.label}.`,
        whyItMatters: 'Direct route-to-database coupling spreads query logic and validation rules across handlers, making refactoring, caching, and authorization audits harder.',
        recommendation: 'Introduce or route through a dedicated domain service module between API/UI handlers and database/session helpers.',
        actionSteps: [
          `Create a service method encapsulating the business logic and authorization checks currently inside ${src.name}.`,
          `Have ${src.name} call the service layer, and let only the service layer import ${tgt.name}.`,
          'Write unit tests against the service layer with a mocked database repository.',
        ],
        targetFileIds: [src.id, tgt.id],
        targetFilePaths: [src.path, tgt.path],
        targetFunctionIds: [],
      });
    }
  }

  // 3. Risk Concentration / High-Impact Hub Files (high fan-in OR many findings)
  const riskyHubs = files
    .filter((f) => f.issueCount >= 2 && (f.dependentCount >= 1 || f.importCount >= 2))
    .sort((a, b) => b.issueCount * (b.dependentCount + b.importCount + 1) - a.issueCount * (a.dependentCount + a.importCount + 1));

  for (const hub of riskyHubs.slice(0, 2)) {
    const hubFindings = findings.filter((f) => f.filePath.replace(/\\/g, '/') === hub.path);
    const critHigh = hubFindings.filter((f) => f.severity === 'Critical' || f.severity === 'High').length;
    push({
      title: `Split responsibilities & harden hotspot file ${hub.name}`,
      category: 'Code Structure',
      priority: critHigh > 0 ? 'High' : 'Medium',
      effort: 'Medium',
      evidence: `${hub.path} combines ${hub.issueCount} findings (${critHigh} Critical/High), ${hub.functionCount} functions, ${hub.dependentCount} inbound caller(s), and ${hub.importCount} outbound import(s).`,
      whyItMatters: 'When a single well-connected file handles too many responsibilities, any security bug or regression cascades into every module that depends on it.',
      recommendation: `Break ${hub.name} into focused, single-responsibility modules (e.g., validation/schemas, business logic, I/O adapters) and require mandatory PR reviews on it.`,
      actionSteps: [
        `Separate pure business helpers from external I/O (DB, HTTP, shell, filesystem) in ${hub.name}.`,
        'Add a CODEOWNERS entry requiring senior/security review on changes to this module.',
        'Remediate the highest-severity findings first before refactoring internals.',
      ],
      targetFileIds: [hub.id],
      targetFilePaths: [hub.path],
      targetFunctionIds: hub.functions.filter((fn) => fn.issueCount > 0).map((fn) => fn.id).slice(0, 4),
    });
  }

  // 4. High Fan-In Testing Priority (files relied upon by multiple modules)
  const sharedCore = files
    .filter((f) => f.dependentCount >= 2 && f.layer !== 'config')
    .sort((a, b) => b.dependentCount - a.dependentCount);
  if (sharedCore.length > 0) {
    const top = sharedCore.slice(0, 3);
    push({
      title: `Prioritize automated test coverage on shared core modules`,
      category: 'Testing',
      priority: 'High',
      effort: 'Medium',
      evidence: `${top.map((f) => `${f.path} (${f.dependentCount} dependents)`).join(', ')} are imported by multiple files across the codebase.`,
      whyItMatters: 'Changes in high fan-in modules carry the widest blast radius—a single subtle bug breaks several features simultaneously.',
      recommendation: 'Add fast unit and contract tests covering edge cases, invalid inputs, and failure modes for these shared modules, and run them on every pull request.',
      actionSteps: [
        `Create targeted unit tests for exported functions in ${top[0].name} first (covering both happy paths and malformed inputs).`,
        'Gate pull request merges on passing tests for these core modules in CI.',
        'Track coverage specifically on high-fan-in files rather than only a global average.',
      ],
      targetFileIds: top.map((f) => f.id),
      targetFilePaths: top.map((f) => f.path),
      targetFunctionIds: top.flatMap((f) => f.functions.filter((fn) => fn.isExported).map((fn) => fn.id)).slice(0, 5),
    });
  }

  // 5. Cross-Layer API Contract Improvement (HTTP calls from frontend/client to backend routes)
  const httpEdges = internalEdges.filter((e) => e.kind === 'http-call');
  if (httpEdges.length > 0) {
    const uniquePairs = Array.from(
      new Set(
        httpEdges.map((e) => {
          const s = fileById.get(e.sourceId)?.name || e.sourceId;
          const t = fileById.get(e.targetId)?.name || e.targetId;
          return `${s} → ${t} (${e.symbols.join(', ')})`;
        }),
      ),
    );
    const affectedIds = Array.from(new Set(httpEdges.flatMap((e) => [e.sourceId, e.targetId])));
    const affectedPaths = affectedIds.map((id) => fileById.get(id)?.path || id);
    push({
      title: 'Introduce a shared API schema / typed client contract across frontend and backend',
      category: 'Workflow',
      priority: 'Medium',
      effort: 'Medium',
      evidence: `Detected direct HTTP route coupling: ${uniquePairs.slice(0, 3).join('; ')}.`,
      whyItMatters: 'Hardcoded endpoint URLs and untyped responses drift silently when backend route signatures change, causing runtime 404s or broken payloads.',
      recommendation: 'Generate OpenAPI/TypeScript types from the backend routes and wrap fetch calls inside a single typed API client module.',
      actionSteps: [
        'Expose an OpenAPI JSON schema (FastAPI generates this automatically) or Zod/Pydantic contract definitions.',
        'Generate TypeScript request/response types in a CI step so breaking API changes fail at compile time.',
        'Replace raw fetch("/api/...") calls with centralized client helper functions that enforce timeouts and error handling.',
      ],
      targetFileIds: affectedIds,
      targetFilePaths: affectedPaths,
      targetFunctionIds: callEdges.filter((c) => c.kind === 'route-handler').map((c) => c.sourceId).slice(0, 4),
    });
  }

  // 6. Function-Level Refactoring (long functions or multi-issue functions)
  const hotFunctions = functions
    .filter((fn) => (fn.endLine - fn.startLine >= 28) || fn.issueCount >= 2)
    .sort((a, b) => b.issueCount * 10 + (b.endLine - b.startLine) - (a.issueCount * 10 + (a.endLine - a.startLine)));

  if (hotFunctions.length > 0) {
    const topFns = hotFunctions.slice(0, 3);
    push({
      title: `Decompose complex or issue-dense functions (${topFns.map((f) => f.name).join(', ')})`,
      category: 'Code Structure',
      priority: topFns.some((f) => f.issueCount >= 2) ? 'High' : 'Low',
      effort: 'Low',
      evidence: topFns
        .map((fn) => `${fn.filePath}:${fn.startLine} ${fn.name}() (${fn.endLine - fn.startLine + 1} lines, ${fn.issueCount} issue${fn.issueCount === 1 ? '' : 's'})`)
        .join(' · '),
      whyItMatters: 'Functions that mix input parsing, database queries, external calls, and error handling are harder to review securely and easier to regress.',
      recommendation: 'Extract cohesive helper functions with clear inputs and outputs so each function handles one logical step and can be tested independently.',
      actionSteps: [
        'Extract input validation and sanitization to the top boundary before any DB/OS call.',
        'Isolate data transformation into pure functions free of side effects.',
        'Replace bare/empty exception blocks with explicit error logging and structured HTTP responses.',
      ],
      targetFileIds: Array.from(new Set(topFns.map((f) => f.fileId))),
      targetFilePaths: Array.from(new Set(topFns.map((f) => f.filePath))),
      targetFunctionIds: topFns.map((f) => f.id),
    });
  }

  // 7. Potentially Uncalled Internal Helper Functions
  const calledTargetIds = new Set(callEdges.map((c) => c.targetId));
  const orphanHelpers = functions.filter(
    (fn) =>
      fn.kind !== 'route' &&
      fn.kind !== 'component' &&
      fn.kind !== 'class' &&
      !fn.isExported &&
      !calledTargetIds.has(fn.id),
  );
  if (orphanHelpers.length > 0) {
    push({
      title: `Audit ${orphanHelpers.length} potentially unused internal helper function${orphanHelpers.length > 1 ? 's' : ''}`,
      category: 'Code Structure',
      priority: 'Low',
      effort: 'Low',
      evidence: `Zero internal callers detected for: ${orphanHelpers.slice(0, 4).map((f) => `${f.name}() in ${f.filePath}`).join(', ')}.`,
      whyItMatters: 'Dead code increases maintenance overhead, confuses new contributors tracing the call graph, and can hide outdated insecure patterns.',
      recommendation: 'Verify whether these helpers are invoked dynamically (reflection/callbacks); otherwise remove them or document their entry point.',
      actionSteps: [
        'Run a repository-wide reference check before deleting.',
        'Enable unused-symbol rules in ESLint/TypeScript/Ruff so dead code is flagged automatically in pull requests.',
      ],
      targetFileIds: Array.from(new Set(orphanHelpers.slice(0, 4).map((f) => f.fileId))),
      targetFilePaths: Array.from(new Set(orphanHelpers.slice(0, 4).map((f) => f.filePath))),
      targetFunctionIds: orphanHelpers.slice(0, 4).map((f) => f.id),
    });
  }

  // 8. Standalone / Disconnected Modules Check
  const connectedFileIds = new Set(internalEdges.flatMap((e) => [e.sourceId, e.targetId]));
  const isolatedFiles = files.filter(
    (f) => !connectedFileIds.has(f.id) && f.layer !== 'entry' && f.layer !== 'config' && f.layer !== 'ui',
  );
  if (isolatedFiles.length > 0) {
    push({
      title: `Review ${isolatedFiles.length} disconnected module${isolatedFiles.length > 1 ? 's' : ''} with no mapped imports`,
      category: 'Code Structure',
      priority: 'Low',
      effort: 'Low',
      evidence: `No inbound or outbound internal file links found for: ${isolatedFiles.slice(0, 4).map((f) => f.path).join(', ')}.`,
      whyItMatters: 'Unreferenced files may be abandoned prototypes, duplicate logic, or missing integration points in the project layout.',
      recommendation: 'Confirm each module is actively wired via framework auto-discovery/CLI scripts, or archive/delete obsolete files.',
      actionSteps: [
        'Verify whether these files are loaded dynamically or invoked by CI scripts.',
        'Update repository README architecture docs if they are intentional standalone utilities.',
      ],
      targetFileIds: isolatedFiles.slice(0, 4).map((f) => f.id),
      targetFilePaths: isolatedFiles.slice(0, 4).map((f) => f.path),
      targetFunctionIds: [],
    });
  }

  // 9. Performance & Data-Access Workflow Suggestions (from Performance findings + call chains)
  const perfFindings = findings.filter((f) => f.category === 'Performance');
  if (perfFindings.length > 0) {
    const perfFiles = Array.from(new Set(perfFindings.map((f) => f.filePath.replace(/\\/g, '/'))));
    const perfFileIds = perfFiles.map((p) => `file:${p}`).filter((id) => fileById.has(id));
    push({
      title: `Eliminate N+1 queries and blocking I/O bottlenecks across ${perfFiles.length} file${perfFiles.length > 1 ? 's' : ''}`,
      category: 'Performance',
      priority: perfFindings.some((f) => f.severity === 'Critical' || f.severity === 'High') ? 'High' : 'Medium',
      effort: 'Medium',
      evidence: `${perfFindings.length} performance finding(s) detected in ${perfFiles.slice(0, 3).join(', ')}.`,
      whyItMatters: 'Nested loops, blocking filesystem/sleep calls inside async handlers, and per-row DB queries degrade p95 latency sharply under concurrent load.',
      recommendation: 'Batch database lookups with IN-clauses or eager loading, convert sync I/O inside async handlers to non-blocking alternatives, and add latency benchmarks in CI.',
      actionSteps: [
        'Replace loop-scoped DB queries with a single batched query or ORM eager load.',
        'Use async I/O APIs or offload CPU/blocking work to background worker queues.',
        'Track endpoint p95 latency and query counts per request in staging before release.',
      ],
      targetFileIds: perfFileIds,
      targetFilePaths: perfFiles.slice(0, 4),
      targetFunctionIds: [],
    });
  }

  // 10. Security & Secrets CI/CD Workflow Automation
  const secretFindings = findings.filter((f) => f.category === 'Secrets');
  const secFindings = findings.filter((f) => f.category === 'Security');
  if (secretFindings.length > 0) {
    const secFiles = Array.from(new Set(secretFindings.map((f) => f.filePath.replace(/\\/g, '/'))));
    push({
      title: 'Add pre-commit & Zero-Pull secret scanning workflow before code reaches Git',
      category: 'Security Hygiene',
      priority: 'High',
      effort: 'Low',
      evidence: `${secretFindings.length} secret/credential pattern(s) detected in ${secFiles.slice(0, 3).join(', ')}.`,
      whyItMatters: 'Secrets committed to repository history remain exposed even after later edits unless immediately rotated and blocked upstream.',
      recommendation: 'Enable local pre-commit hooks with Gitleaks and keep Zero-Pull GitHub Actions scanning active on every pull request.',
      actionSteps: [
        'Rotate any real credential immediately and move it into environment secrets or a vault.',
        'Add a pre-commit hook running gitleaks protect --staged on developer machines.',
        'Enable the Zero-Pull CI/CD workflow so only stripped SARIF alerts leave your runner.',
      ],
      targetFileIds: secFiles.map((p) => `file:${p}`).filter((id) => fileById.has(id)),
      targetFilePaths: secFiles.slice(0, 4),
      targetFunctionIds: [],
    });
  } else if (secFindings.length > 0) {
    const secFiles = Array.from(new Set(secFindings.map((f) => f.filePath.replace(/\\/g, '/'))));
    push({
      title: 'Enforce automated SAST pull-request gates to stop recurring vulnerabilities',
      category: 'Workflow',
      priority: 'High',
      effort: 'Low',
      evidence: `${secFindings.length} security findings concentrated across ${secFiles.slice(0, 3).join(', ')}.`,
      whyItMatters: 'Fixing security bugs manually after merges costs far more than catching injection, auth, or CORS flaws directly in pull requests.',
      recommendation: 'Add a branch-protection rule requiring the Zero-Pull CI/CD security check to pass before merging to main.',
      actionSteps: [
        'Use the Zero-Pull CI/CD tab to install the GitHub Actions workflow.',
        'Fail PR checks on newly introduced Critical or High severity findings while burning down existing backlog.',
      ],
      targetFileIds: secFiles.map((p) => `file:${p}`).filter((id) => fileById.has(id)),
      targetFilePaths: secFiles.slice(0, 4),
      targetFunctionIds: [],
    });
  }

  // 11. Dependency Upgrade & Lockfile Hygiene Workflow
  const depFindings = findings.filter((f) => f.category === 'Dependency');
  if (depFindings.length > 0) {
    const depFiles = Array.from(new Set(depFindings.map((f) => f.filePath.replace(/\\/g, '/'))));
    push({
      title: 'Automate dependency patching & lockfile verification in weekly CI workflow',
      category: 'Workflow',
      priority: depFindings.some((f) => f.severity === 'Critical' || f.severity === 'High') ? 'High' : 'Medium',
      effort: 'Low',
      evidence: `${depFindings.length} vulnerable package advisories tied to ${depFiles.slice(0, 3).join(', ')}.`,
      whyItMatters: 'Unpinned or stale third-party packages introduce known exploitable CVEs even when your own application code is clean.',
      recommendation: 'Enable automated upgrade PRs (Dependabot or Renovate) grouped by minor/patch versions, paired with lockfile integrity checks and OSV-Scanner in CI.',
      actionSteps: [
        `Upgrade the vulnerable packages listed in ${depFiles.join(', ')} and regenerate lockfiles.`,
        'Commit lockfiles (package-lock.json / poetry.lock) so builds remain reproducible.',
        'Schedule weekly automated OSV-Scanner runs in your Zero-Pull workflow.',
      ],
      targetFileIds: depFiles.map((p) => `file:${p}`).filter((id) => fileById.has(id)),
      targetFilePaths: depFiles.slice(0, 4),
      targetFunctionIds: [],
    });
  }

  // 12. Container / Production Config Hardening (when Dockerfile exists)
  const dockerFile = files.find((f) => f.language === 'Dockerfile');
  if (dockerFile) {
    push({
      title: 'Harden container build & multi-stage deployment workflow',
      category: 'Workflow',
      priority: dockerFile.issueCount > 0 ? 'Medium' : 'Low',
      effort: 'Low',
      evidence: `Found ${dockerFile.path} (${dockerFile.issueCount} finding${dockerFile.issueCount === 1 ? '' : 's'}) referencing ${externalPackages.length > 0 ? 'project runtime dependencies' : 'app runtime'}.`,
      whyItMatters: 'Single-stage containers running with debug flags or root privileges expand both image size and runtime attack surface.',
      recommendation: 'Use multi-stage Docker builds, run as a non-root user, disable debug mode via environment config, and scan images in CI before pushing.',
      actionSteps: [
        'Pin base image digests and switch runtime stage to a minimal slim/distroless image.',
        'Add a dedicated non-root USER instruction and set production env flags outside the Dockerfile.',
        'Run container vulnerability checks (e.g., Trivy) inside your CI runner alongside source scans.',
      ],
      targetFileIds: [dockerFile.id],
      targetFilePaths: [dockerFile.path],
      targetFunctionIds: [],
    });
  }

  // Sort by Priority (High -> Medium -> Low)
  const prioRank: Record<ArchSuggestion['priority'], number> = { High: 3, Medium: 2, Low: 1 };
  return suggestions.sort((a, b) => prioRank[b.priority] - prioRank[a.priority]);
}

/**
 * Fallback layout builder for Zero-Pull CI/CD scans or older persisted scans
 * where source files were never pulled into the server.
 */
export function buildArchitectureFromMetadata(
  fileMetrics: FileMetric[],
  findings: UnifiedFinding[],
  dependencies: { name: string }[] = [],
): ArchitectureGraph {
  const pathSet = new Set<string>();
  for (const m of fileMetrics) pathSet.add(normalizePosix(m.filePath));
  for (const f of findings) pathSet.add(normalizePosix(f.filePath));

  const findingsByFile = new Map<string, UnifiedFinding[]>();
  for (const f of findings) {
    const key = normalizePosix(f.filePath);
    const list = findingsByFile.get(key) || [];
    list.push(f);
    findingsByFile.set(key, list);
  }

  const metricByFile = new Map<string, FileMetric>(
    fileMetrics.map((m) => [normalizePosix(m.filePath), m]),
  );

  const fileNodes: ArchFileNode[] = Array.from(pathSet).map((normPath) => {
    const m = metricByFile.get(normPath);
    const ff = findingsByFile.get(normPath) || [];
    const lang = m?.language || 'Manifest';
    let highestSeverity: SeverityLevel | undefined;
    for (const item of ff) {
      if (!highestSeverity || SEVERITY_RANK[item.severity] > SEVERITY_RANK[highestSeverity]) {
        highestSeverity = item.severity;
      }
    }
    return {
      id: `file:${normPath}`,
      path: normPath,
      name: basename(normPath),
      directory: dirname(normPath),
      language: lang,
      layer: classifyLayer(normPath, lang),
      linesOfCode: m?.linesOfCode || 0,
      functionCount: 0,
      importCount: 0,
      dependentCount: 0,
      issueCount: ff.length,
      highestSeverity,
      functions: [],
    };
  });

  // Connect files sharing the same architectural flow (entry/gateway -> service -> data/config) when no AST was supplied
  const fileEdges: ArchFileEdge[] = [];
  const entries = fileNodes.filter((f) => f.layer === 'entry' || f.layer === 'api');
  const services = fileNodes.filter((f) => f.layer === 'service');
  const dataConfigs = fileNodes.filter((f) => f.layer === 'data' || f.layer === 'config');

  for (const e of entries) {
    for (const s of services.slice(0, 3)) {
      fileEdges.push({
        id: `fedge_${fileEdges.length + 1}`,
        sourceId: e.id,
        targetId: s.id,
        kind: 'config',
        symbols: ['layer link'],
        label: 'inferred layer link',
        line: 1,
        isExternal: false,
      });
    }
  }
  for (const s of services) {
    for (const d of dataConfigs.slice(0, 2)) {
      fileEdges.push({
        id: `fedge_${fileEdges.length + 1}`,
        sourceId: s.id,
        targetId: d.id,
        kind: 'manifest',
        symbols: ['depends on'],
        label: 'inferred dependency',
        line: 1,
        isExternal: false,
      });
    }
  }

  for (const edge of fileEdges) {
    const src = fileNodes.find((n) => n.id === edge.sourceId);
    const tgt = fileNodes.find((n) => n.id === edge.targetId);
    if (src) src.importCount += 1;
    if (tgt) tgt.dependentCount += 1;
  }

  const { tree, totalFolders } = buildDirectoryTree(fileNodes);
  const suggestions = generateArchitectureSuggestions({
    files: fileNodes,
    fileEdges,
    functions: [],
    callEdges: [],
    findings,
    externalPackages: dependencies.map((d) => d.name),
  });

  return {
    generatedAt: new Date().toISOString(),
    totalFiles: fileNodes.length,
    totalFolders,
    totalFunctions: 0,
    totalFileEdges: fileEdges.length,
    totalCallEdges: 0,
    externalPackages: dependencies.map((d) => d.name).slice(0, 24),
    files: fileNodes,
    fileEdges,
    functions: [],
    callEdges: [],
    tree,
    suggestions,
    summaryNote: 'Directory layout built from Zero-Pull metadata only. Run a full scan or upload an architecture map JSON to see inner function call graphs.',
  };
}
