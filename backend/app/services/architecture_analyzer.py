from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ..security import create_fingerprint
from ..store import utc_now_iso

_SEVERITY_RANK = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}

_SOURCE_EXTS = ["", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".java"]

_PY_FROM_RE = re.compile(r"^\s*from\s+(\.{0,3}[a-zA-Z0-9_.]*)\s+import\s+(.+)$")
_PY_IMP_RE = re.compile(r"^\s*import\s+([a-zA-Z0-9_.,\s]+)$")
_JS_FROM_RE = re.compile(
    r"""^\s*(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]"""
)
_JS_REQ_RE = re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)""")
_FETCH_RE = re.compile(r"""\bfetch\(\s*['"`](/api/[^'"`?]+)""")
_AXIOS_RE = re.compile(r"""\baxios\.(?:get|post|put|patch|delete)\(\s*['"`](/api/[^'"`?]+)""")

_PY_DEF_RE = re.compile(r"^(\s*)(async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)")
_PY_CLASS_RE = re.compile(r"^(\s*)class\s+([a-zA-Z_][a-zA-Z0-9_]*)")
_PY_ROUTE_RE = re.compile(r"""^\s*@(?:app|router)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]""")

_JS_FUNC_RE = re.compile(
    r"""^\s*(export\s+)?(default\s+)?(async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(([^)]*)\)"""
)
_JS_ARROW_RE = re.compile(
    r"""^\s*(export\s+)?(?:const|let)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(async\s+)?\(([^)]*)\)\s*(?::[^=]+)?=>"""
)
_JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]"""
)
_CALL_RE = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(")

_SKIP_CALL_NAMES = {
    "if", "for", "while", "switch", "catch", "return", "def", "class",
    "function", "print", "len", "str", "int", "float", "dict", "list",
    "set", "tuple", "bool", "range", "isinstance", "super", "require",
    "import", "console", "log", "error", "warn", "info", "json", "parse",
    "stringify", "map", "filter", "reduce", "forEach", "push", "pop",
    "slice", "split", "join", "replace", "match", "test", "trim", "fetch",
}


def _classify_layer(file_path: str, language: str) -> str:
    lower = file_path.lower()
    base = lower.rsplit("/", 1)[-1]
    if base in ("main.py", "app.py", "index.ts", "index.tsx", "server.ts", "server.js", "main.tsx", "main.ts", "expressapp.ts"):
        return "entry"
    if language in ("Manifest", "Dockerfile", "YAML", "TOML", "JSON", "Env") or "config" in lower or base.startswith("dockerfile"):
        return "config"
    if any(k in lower for k in ("/api/", "/routes/", "/controllers/", "router", "views.py", "endpoints")):
        return "api"
    if any(k in lower for k in ("/db/", "/database/", "/models/", "session.py", "repository", "schema", "migration")):
        return "data"
    if any(k in lower for k in ("/components/", "/pages/", "/ui/", "frontend/", ".tsx", ".jsx")):
        return "ui"
    if any(k in lower for k in ("/services/", "/service/", "/ai/", "/scanners/", "/handlers/")):
        return "service"
    return "utility"


def _normalize_posix(path: str) -> str:
    parts: List[str] = []
    for seg in path.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _dirname(file_path: str) -> str:
    idx = file_path.rfind("/")
    return "" if idx == -1 else file_path[:idx]


def _basename(file_path: str) -> str:
    idx = file_path.rfind("/")
    return file_path if idx == -1 else file_path[idx + 1 :]


def _resolve_import_path(source_path: str, spec: str, all_paths: Set[str]) -> Optional[str]:
    clean = spec.strip()
    if not clean:
        return None

    # Python dotted module or relative dot import
    if "/" not in clean and ("." in clean or not clean.startswith(".")):
        candidate_base = clean.replace(".", "/")
        for ext in _SOURCE_EXTS:
            c = _normalize_posix(candidate_base + ext)
            if c in all_paths:
                return c
            c_init = _normalize_posix(candidate_base + "/__init__.py")
            if c_init in all_paths:
                return c_init

    # Relative path import (JS/TS or Python .foo)
    if clean.startswith("."):
        base_dir = _dirname(source_path)
        joined = _normalize_posix(f"{base_dir}/{clean}" if base_dir else clean)
        for ext in _SOURCE_EXTS:
            c = joined + ext
            if c in all_paths:
                return c
            for idx_name in ("/index.ts", "/index.tsx", "/index.js", "/__init__.py"):
                ci = joined + idx_name
                if ci in all_paths:
                    return ci

    # Exact match from repo root
    norm = _normalize_posix(clean)
    for ext in _SOURCE_EXTS:
        if (norm + ext) in all_paths:
            return norm + ext
    return None


def _extract_imports(file: Dict[str, Any]) -> List[Dict[str, Any]]:
    content = str(file.get("content", ""))
    language = str(file.get("language", ""))
    lines = content.splitlines()
    imports: List[Dict[str, Any]] = []

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if language == "Python":
            m_from = _PY_FROM_RE.match(line)
            if m_from:
                spec = m_from.group(1)
                syms = [s.strip().split(" as ")[0].strip() for s in m_from.group(2).split(",") if s.strip()]
                imports.append({"spec": spec, "symbols": syms[:6], "kind": "import", "line": line_no})
                continue
            m_imp = _PY_IMP_RE.match(line)
            if m_imp:
                for mod in m_imp.group(1).split(","):
                    mod_name = mod.strip().split(" as ")[0].strip()
                    if mod_name:
                        imports.append({"spec": mod_name, "symbols": [], "kind": "import", "line": line_no})
        elif language in ("TypeScript", "JavaScript"):
            m_js = _JS_FROM_RE.match(line)
            if m_js:
                imports.append({"spec": m_js.group(1), "symbols": [], "kind": "import", "line": line_no})
            for m_req in _JS_REQ_RE.finditer(line):
                imports.append({"spec": m_req.group(1), "symbols": [], "kind": "require", "line": line_no})

        for m_http in _FETCH_RE.finditer(line):
            imports.append({"spec": m_http.group(1), "symbols": [], "kind": "http-call", "line": line_no})
        for m_ax in _AXIOS_RE.finditer(line):
            imports.append({"spec": m_ax.group(1), "symbols": [], "kind": "http-call", "line": line_no})

    return imports


def _extract_functions(
    file: Dict[str, Any],
    file_id: str,
    file_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    content = str(file.get("content", ""))
    language = str(file.get("language", ""))
    file_path = str(file.get("path", ""))
    lines = content.splitlines()
    funcs: List[Dict[str, Any]] = []
    pending_route: Optional[str] = None

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if language == "Python":
            m_route = _PY_ROUTE_RE.match(line)
            if m_route:
                pending_route = f"{m_route.group(1).upper()} {m_route.group(2)}"
                continue
            m_def = _PY_DEF_RE.match(line)
            if m_def:
                is_async = bool(m_def.group(2))
                name = m_def.group(3)
                params = m_def.group(4).strip()[:60]
                end_line = _estimate_block_end(lines, idx, language)
                kind = "route" if pending_route else ("async-function" if is_async else "function")
                issue_count = sum(
                    1 for f in file_findings
                    if line_no <= int(f.get("startLine", 0)) <= end_line
                )
                fn_id = f"fn_{create_fingerprint([file_id, name, str(line_no)])[:12]}"
                funcs.append(
                    {
                        "id": fn_id,
                        "fileId": file_id,
                        "filePath": file_path,
                        "name": name,
                        "kind": kind,
                        "signature": f"{'async ' if is_async else ''}def {name}({params})",
                        "startLine": line_no,
                        "endLine": end_line,
                        "isExported": not name.startswith("_"),
                        "routePath": pending_route,
                        "issueCount": issue_count,
                    }
                )
                pending_route = None
                continue
            m_cls = _PY_CLASS_RE.match(line)
            if m_cls:
                name = m_cls.group(2)
                end_line = _estimate_block_end(lines, idx, language)
                fn_id = f"fn_{create_fingerprint([file_id, name, str(line_no)])[:12]}"
                funcs.append(
                    {
                        "id": fn_id,
                        "fileId": file_id,
                        "filePath": file_path,
                        "name": name,
                        "kind": "class",
                        "signature": f"class {name}",
                        "startLine": line_no,
                        "endLine": end_line,
                        "isExported": not name.startswith("_"),
                        "issueCount": 0,
                    }
                )
                pending_route = None

        elif language in ("TypeScript", "JavaScript"):
            m_route = _JS_ROUTE_RE.search(line)
            if m_route:
                route_path = f"{m_route.group(1).upper()} {m_route.group(2)}"
                end_line = _estimate_block_end(lines, idx, language)
                name = f"{m_route.group(1).lower()}_{m_route.group(2).strip('/').replace('/', '_') or 'root'}"
                issue_count = sum(
                    1 for f in file_findings
                    if line_no <= int(f.get("startLine", 0)) <= end_line
                )
                fn_id = f"fn_{create_fingerprint([file_id, name, str(line_no)])[:12]}"
                funcs.append(
                    {
                        "id": fn_id,
                        "fileId": file_id,
                        "filePath": file_path,
                        "name": name,
                        "kind": "route",
                        "signature": route_path,
                        "startLine": line_no,
                        "endLine": end_line,
                        "isExported": True,
                        "routePath": route_path,
                        "issueCount": issue_count,
                    }
                )
                continue
            m_fn = _JS_FUNC_RE.match(line)
            if m_fn:
                is_exp = bool(m_fn.group(1))
                is_async = bool(m_fn.group(3))
                name = m_fn.group(4)
                params = m_fn.group(5).strip()[:60]
                end_line = _estimate_block_end(lines, idx, language)
                kind = "component" if name[:1].isupper() and file_path.endswith((".tsx", ".jsx")) else (
                    "hook" if name.startswith("use") and len(name) > 3 and name[3].isupper() else (
                        "async-function" if is_async else "function"
                    )
                )
                issue_count = sum(
                    1 for f in file_findings
                    if line_no <= int(f.get("startLine", 0)) <= end_line
                )
                fn_id = f"fn_{create_fingerprint([file_id, name, str(line_no)])[:12]}"
                funcs.append(
                    {
                        "id": fn_id,
                        "fileId": file_id,
                        "filePath": file_path,
                        "name": name,
                        "kind": kind,
                        "signature": f"{'async ' if is_async else ''}function {name}({params})",
                        "startLine": line_no,
                        "endLine": end_line,
                        "isExported": is_exp,
                        "issueCount": issue_count,
                    }
                )
                continue
            m_arr = _JS_ARROW_RE.match(line)
            if m_arr:
                is_exp = bool(m_arr.group(1))
                name = m_arr.group(2)
                is_async = bool(m_arr.group(3))
                params = m_arr.group(4).strip()[:60]
                end_line = _estimate_block_end(lines, idx, language)
                fn_id = f"fn_{create_fingerprint([file_id, name, str(line_no)])[:12]}"
                funcs.append(
                    {
                        "id": fn_id,
                        "fileId": file_id,
                        "filePath": file_path,
                        "name": name,
                        "kind": "async-function" if is_async else "function",
                        "signature": f"const {name} = ({params}) => ...",
                        "startLine": line_no,
                        "endLine": end_line,
                        "isExported": is_exp,
                        "issueCount": 0,
                    }
                )

    return funcs[:40]


def _estimate_block_end(lines: List[str], start_idx: int, language: str) -> int:
    total = len(lines)
    if language == "Python":
        base_indent = len(lines[start_idx]) - len(lines[start_idx].lstrip())
        end = start_idx + 1
        for i in range(start_idx + 1, min(total, start_idx + 160)):
            stripped = lines[i].strip()
            if not stripped:
                continue
            indent = len(lines[i]) - len(lines[i].lstrip())
            if indent <= base_indent:
                break
            end = i + 1
        return max(start_idx + 1, end)

    depth = 0
    seen_brace = False
    for i in range(start_idx, min(total, start_idx + 180)):
        depth += lines[i].count("{") - lines[i].count("}")
        if "{" in lines[i]:
            seen_brace = True
        if seen_brace and depth <= 0:
            return i + 1
    return min(total, start_idx + 15)


def _build_directory_tree(files: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    root: Dict[str, Any] = {"id": "folder_root", "name": "root", "path": "", "type": "folder", "children": []}
    folder_map: Dict[str, Dict[str, Any]] = {"": root}

    for f in sorted(files, key=lambda x: x["path"]):
        parts = f["path"].split("/")
        cur_path = ""
        parent = root
        for seg in parts[:-1]:
            cur_path = f"{cur_path}/{seg}" if cur_path else seg
            if cur_path not in folder_map:
                node = {
                    "id": f"folder_{create_fingerprint([cur_path])[:10]}",
                    "name": seg,
                    "path": cur_path,
                    "type": "folder",
                    "children": [],
                }
                folder_map[cur_path] = node
                parent["children"].append(node)
            parent = folder_map[cur_path]

        parent["children"].append(
            {
                "id": f["id"],
                "name": f["name"],
                "path": f["path"],
                "type": "file",
                "language": f["language"],
                "layer": f["layer"],
                "linesOfCode": f["linesOfCode"],
                "functionCount": f["functionCount"],
                "inboundCount": f["dependentCount"],
                "outboundCount": f["importCount"],
                "issueCount": f["issueCount"],
            }
        )

    return root["children"], max(0, len(folder_map) - 1)


def generate_architecture_suggestions(
    files: List[Dict[str, Any]],
    file_edges: List[Dict[str, Any]],
    functions: List[Dict[str, Any]],
    call_edges: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    external_packages: List[str],
) -> List[Dict[str, Any]]:
    suggestions: List[Dict[str, Any]] = []
    file_by_id = {f["id"]: f for f in files}

    # 1. High coupling hotspot files
    hotspots = sorted(
        [f for f in files if f.get("importCount", 0) + f.get("dependentCount", 0) >= 3],
        key=lambda x: x.get("importCount", 0) + x.get("dependentCount", 0),
        reverse=True,
    )[:3]
    if hotspots:
        h = hotspots[0]
        total_deg = h.get("importCount", 0) + h.get("dependentCount", 0)
        suggestions.append(
            {
                "id": f"sug_hotspot_{h['id']}",
                "title": f"Decouple high-connectivity hub module ({h['name']})",
                "category": "Architecture",
                "priority": "High" if total_deg >= 5 else "Medium",
                "effort": "Medium",
                "evidence": f"{h['path']} has {h.get('importCount', 0)} outbound and {h.get('dependentCount', 0)} inbound connections.",
                "whyItMatters": "Hub modules amplify blast radius during changes and complicate isolated unit testing.",
                "recommendation": f"Extract cohesive interfaces from {h['name']} so callers depend on narrow contracts instead of the whole module.",
                "actionSteps": [
                    f"Identify distinct responsibilities inside {h['path']}.",
                    "Move shared types/contracts to a lightweight interface module.",
                    "Add unit tests covering the highest fan-in entry points first.",
                ],
                "targetFileIds": [x["id"] for x in hotspots],
                "targetFilePaths": [x["path"] for x in hotspots],
                "targetFunctionIds": [],
            }
        )

    # 2. Issue-dense files
    risky_files = sorted(
        [f for f in files if f.get("issueCount", 0) >= 3],
        key=lambda x: x.get("issueCount", 0),
        reverse=True,
    )[:3]
    if risky_files:
        top = risky_files[0]
        suggestions.append(
            {
                "id": f"sug_risky_{top['id']}",
                "title": f"Prioritize remediation in issue-dense module ({top['name']})",
                "category": "Security Hygiene",
                "priority": "High",
                "effort": "Medium",
                "evidence": f"{top['path']} concentrates {top['issueCount']} active findings.",
                "whyItMatters": "Clustering vulnerabilities in a single file increases likelihood of exploitable chained flaws.",
                "recommendation": f"Audit and harden {top['path']} first, addressing Critical/High security and secret findings before feature work.",
                "actionSteps": [
                    f"Open Finding Explorer filtered to {top['path']}.",
                    "Fix Critical and High severity items with parameterized queries, safe parsing, and secret externalization.",
                    "Re-run scan to verify health score recovery.",
                ],
                "targetFileIds": [x["id"] for x in risky_files],
                "targetFilePaths": [x["path"] for x in risky_files],
                "targetFunctionIds": [],
            }
        )

    # 3. Dependency hygiene
    dep_findings = [f for f in findings if f.get("category") == "Dependency" and f.get("status") == "Open"]
    if dep_findings:
        suggestions.append(
            {
                "id": "sug_deps_upgrade",
                "title": f"Upgrade {len(dep_findings)} vulnerable third-party package(s)",
                "category": "Security Hygiene",
                "priority": "High" if any(f.get("severity") in ("Critical", "High") for f in dep_findings) else "Medium",
                "effort": "Low",
                "evidence": f"{len(dep_findings)} OSV advisories detected across manifests ({len(external_packages)} external packages observed).",
                "whyItMatters": "Known CVEs in direct dependencies are frequently automated targets for supply-chain exploits.",
                "recommendation": "Bump affected dependencies to their patched versions and regenerate lockfiles.",
                "actionSteps": [
                    "Upgrade Critical/High advisory packages first.",
                    "Run automated test suite to verify compatibility.",
                    "Enable Zero-Pull OSV-Scanner checks in CI/CD.",
                ],
                "targetFileIds": [],
                "targetFilePaths": sorted({str(f.get("filePath", "")) for f in dep_findings if f.get("filePath")})[:5],
                "targetFunctionIds": [],
            }
        )

    # 4. Performance bottlenecks
    perf_findings = [f for f in findings if f.get("category") == "Performance" and f.get("status") == "Open"]
    if perf_findings:
        suggestions.append(
            {
                "id": "sug_perf_opt",
                "title": f"Optimize {len(perf_findings)} static performance bottleneck(s)",
                "category": "Performance",
                "priority": "Medium",
                "effort": "Medium",
                "evidence": f"Detected {len(perf_findings)} static performance risks (N+1 queries, nested loops, or blocking async calls).",
                "whyItMatters": "Static algorithmic and I/O bottlenecks degrade latency and throughput under production load.",
                "recommendation": "Batch DB queries, replace blocking I/O inside async functions, and index inner loop lookups with sets/maps.",
                "actionSteps": [
                    "Review flagged Performance findings in Finding Explorer.",
                    "Benchmark hot endpoints before and after refactoring.",
                ],
                "targetFileIds": [],
                "targetFilePaths": sorted({str(f.get("filePath", "")) for f in perf_findings if f.get("filePath")})[:5],
                "targetFunctionIds": [],
            }
        )

    # 5. Zero-Pull CI gate workflow recommendation
    suggestions.append(
        {
            "id": "sug_ci_gate",
            "title": "Enforce Zero-Pull CI/CD security checks on every PR",
            "category": "Workflow",
            "priority": "Low",
            "effort": "Low",
            "evidence": f"Analyzed {len(files)} files, {len(functions)} functions, and {len(file_edges)} dependency links.",
            "whyItMatters": "Catching issues inside pull requests prevents regressions from reaching production while keeping source code isolated.",
            "recommendation": "Add the Zero-Pull GitHub Actions workflow to run Semgrep, Gitleaks, and OSV-Scanner and push stripped SARIF metadata.",
            "actionSteps": [
                "Open the Zero-Pull CI/CD tab to generate a scoped ingest token.",
                "Copy the GitHub Actions YAML into .github/workflows/codesentinel.yml.",
            ],
            "targetFileIds": [],
            "targetFilePaths": [],
            "targetFunctionIds": [],
        }
    )

    # Ensure valid target file references
    for s in suggestions:
        s["targetFileIds"] = [fid for fid in s["targetFileIds"] if fid in file_by_id]

    return suggestions


def build_architecture_graph(
    files: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    all_paths = {str(f["path"]) for f in files}
    file_id_by_path: Dict[str, str] = {}
    findings_by_file: Dict[str, List[Dict[str, Any]]] = {}
    for fnd in findings:
        fp = str(fnd.get("filePath", ""))
        findings_by_file.setdefault(fp, []).append(fnd)

    arch_files: List[Dict[str, Any]] = []
    all_functions: List[Dict[str, Any]] = []

    for f in files:
        path = str(f["path"])
        fid = f"file_{create_fingerprint([path])[:12]}"
        file_id_by_path[path] = fid
        file_findings = findings_by_file.get(path, [])
        highest = None
        if file_findings:
            highest = max(file_findings, key=lambda x: _SEVERITY_RANK.get(str(x.get("severity")), 0)).get("severity")

        funcs = _extract_functions(f, fid, file_findings)
        all_functions.extend(funcs)
        lines_count = len(str(f.get("content", "")).splitlines())
        arch_files.append(
            {
                "id": fid,
                "path": path,
                "name": _basename(path),
                "directory": _dirname(path) or ".",
                "language": str(f.get("language", "Text")),
                "layer": _classify_layer(path, str(f.get("language", "Text"))),
                "linesOfCode": lines_count,
                "functionCount": len(funcs),
                "importCount": 0,
                "dependentCount": 0,
                "issueCount": len(file_findings),
                "highestSeverity": highest,
                "functions": funcs,
            }
        )

    file_by_id = {af["id"]: af for af in arch_files}
    file_edges: List[Dict[str, Any]] = []
    seen_file_edges: Set[str] = set()
    external_pkgs: Set[str] = set()

    for f in files:
        src_path = str(f["path"])
        src_id = file_id_by_path[src_path]
        for imp in _extract_imports(f):
            spec = imp["spec"]
            target_path = _resolve_import_path(src_path, spec, all_paths)
            if target_path and target_path != src_path:
                tgt_id = file_id_by_path[target_path]
                edge_key = f"{src_id}->{tgt_id}:{imp['kind']}"
                if edge_key not in seen_file_edges:
                    seen_file_edges.add(edge_key)
                    file_edges.append(
                        {
                            "id": f"fe_{create_fingerprint([edge_key])[:12]}",
                            "sourceId": src_id,
                            "targetId": tgt_id,
                            "kind": imp["kind"],
                            "symbols": imp["symbols"],
                            "label": ", ".join(imp["symbols"][:2]) if imp["symbols"] else imp["kind"],
                            "line": imp["line"],
                            "isExternal": False,
                        }
                    )
                    file_by_id[src_id]["importCount"] += 1
                    file_by_id[tgt_id]["dependentCount"] += 1
            elif not target_path and imp["kind"] != "http-call" and not spec.startswith("."):
                external_pkgs.add(spec.split(".")[0].split("/")[0])

    # Function call graph (intra-file + cross-file by symbol name)
    funcs_by_name: Dict[str, List[Dict[str, Any]]] = {}
    for fn in all_functions:
        funcs_by_name.setdefault(fn["name"], []).append(fn)

    call_edges: List[Dict[str, Any]] = []
    seen_calls: Set[str] = set()

    for f in files:
        src_path = str(f["path"])
        src_id = file_id_by_path[src_path]
        lines = str(f.get("content", "")).splitlines()
        file_funcs = file_by_id[src_id]["functions"]
        for fn in file_funcs:
            body_start = max(0, fn["startLine"])
            body_end = min(len(lines), fn["endLine"])
            for li in range(body_start, body_end):
                line = lines[li]
                for m in _CALL_RE.finditer(line):
                    callee_name = m.group(1)
                    if callee_name in _SKIP_CALL_NAMES or callee_name == fn["name"]:
                        continue
                    targets = funcs_by_name.get(callee_name)
                    if not targets:
                        continue
                    # Prefer same-file target, else first cross-file target
                    target = next((t for t in targets if t["fileId"] == src_id), targets[0])
                    kind = "cross-file" if target["fileId"] != src_id else ("async-call" if "await " in line else "call")
                    ckey = f"{fn['id']}->{target['id']}"
                    if ckey not in seen_calls:
                        seen_calls.add(ckey)
                        call_edges.append(
                            {
                                "id": f"ce_{create_fingerprint([ckey])[:12]}",
                                "sourceId": fn["id"],
                                "targetId": target["id"],
                                "sourceFileId": src_id,
                                "targetFileId": target["fileId"],
                                "kind": kind,
                                "line": li + 1,
                                "label": f"calls {target['name']}()",
                            }
                        )

    tree, total_folders = _build_directory_tree(arch_files)
    ext_list = sorted(external_pkgs)[:40]
    suggestions = generate_architecture_suggestions(
        files=arch_files,
        file_edges=file_edges,
        functions=all_functions,
        call_edges=call_edges,
        findings=findings,
        external_packages=ext_list,
    )

    return {
        "generatedAt": utc_now_iso(),
        "totalFiles": len(arch_files),
        "totalFolders": total_folders,
        "totalFunctions": len(all_functions),
        "totalFileEdges": len(file_edges),
        "totalCallEdges": len(call_edges),
        "externalPackages": ext_list,
        "files": arch_files,
        "fileEdges": file_edges,
        "functions": all_functions,
        "callEdges": call_edges,
        "tree": tree,
        "suggestions": suggestions,
        "summaryNote": (
            f"Static architecture graph extracted from {len(arch_files)} files "
            f"({len(all_functions)} symbols, {len(file_edges)} file links, {len(call_edges)} call links). "
            "Metadata only — zero source code stored."
        ),
    }


def build_architecture_from_metadata(
    file_metrics: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    dependencies: List[Dict[str, Any]],
) -> Dict[str, Any]:
    paths: Set[str] = set()
    metrics_by_path: Dict[str, Dict[str, Any]] = {}
    for m in file_metrics:
        p = str(m.get("filePath", ""))
        if p:
            paths.add(p)
            metrics_by_path[p] = m
    for f in findings:
        p = str(f.get("filePath", ""))
        if p:
            paths.add(p)

    findings_by_path: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        findings_by_path.setdefault(str(f.get("filePath", "")), []).append(f)

    arch_files: List[Dict[str, Any]] = []
    for p in sorted(paths):
        m = metrics_by_path.get(p) or {}
        ff = findings_by_path.get(p, [])
        lang = str(m.get("language") or "Text")
        highest = (
            max(ff, key=lambda x: _SEVERITY_RANK.get(str(x.get("severity")), 0)).get("severity")
            if ff
            else None
        )
        arch_files.append(
            {
                "id": f"file_{create_fingerprint([p])[:12]}",
                "path": p,
                "name": _basename(p),
                "directory": _dirname(p) or ".",
                "language": lang,
                "layer": _classify_layer(p, lang),
                "linesOfCode": int(m.get("linesOfCode") or 0),
                "functionCount": 0,
                "importCount": 0,
                "dependentCount": 0,
                "issueCount": len(ff),
                "highestSeverity": highest,
                "functions": [],
            }
        )

    tree, total_folders = _build_directory_tree(arch_files)
    ext_list = [str(d.get("name", "")) for d in dependencies if d.get("name")][:40]
    suggestions = generate_architecture_suggestions(
        files=arch_files,
        file_edges=[],
        functions=[],
        call_edges=[],
        findings=findings,
        external_packages=ext_list,
    )

    return {
        "generatedAt": utc_now_iso(),
        "totalFiles": len(arch_files),
        "totalFolders": total_folders,
        "totalFunctions": 0,
        "totalFileEdges": 0,
        "totalCallEdges": 0,
        "externalPackages": ext_list,
        "files": arch_files,
        "fileEdges": [],
        "functions": [],
        "callEdges": [],
        "tree": tree,
        "suggestions": suggestions,
        "summaryNote": "Metadata-only layout reconstructed from finding paths (Zero-Pull mode — no source code retained).",
    }
