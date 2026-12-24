from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import quote

import httpx

from ..security import create_fingerprint


def _clean_semver(raw: str) -> str:
    stripped = re.sub(r"^[\^~>=<\s]+", "", str(raw)).strip()
    return stripped.split()[0] if stripped else ""


def _parse_manifests(files: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    deps: List[Dict[str, str]] = []

    for file in files:
        file_path = str(file.get("path", ""))
        content = str(file.get("content", ""))
        base = file_path.rsplit("/", 1)[-1]

        if base == "package.json":
            try:
                pkg = json.loads(content)
                merged: Dict[str, str] = {}
                if isinstance(pkg.get("dependencies"), dict):
                    merged.update(pkg["dependencies"])
                if isinstance(pkg.get("devDependencies"), dict):
                    merged.update(pkg["devDependencies"])
                for name, raw_ver in merged.items():
                    version = _clean_semver(str(raw_ver))
                    if version and re.match(r"^\d+\.\d+", version):
                        deps.append(
                            {
                                "name": str(name),
                                "version": version,
                                "ecosystem": "npm",
                                "manifestFile": file_path,
                            }
                        )
            except Exception:
                pass

        elif base == "requirements.txt":
            for line in content.splitlines():
                cleaned = line.split("#", 1)[0].strip()
                if not cleaned or cleaned.startswith("-"):
                    continue
                m = re.match(r"^([a-zA-Z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][0-9a-zA-Z._-]*)", cleaned)
                if m:
                    deps.append(
                        {
                            "name": m.group(1).lower(),
                            "version": m.group(2),
                            "ecosystem": "PyPI",
                            "manifestFile": file_path,
                        }
                    )

        elif base == "pyproject.toml":
            for m in re.finditer(
                r'["\']([a-zA-Z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][0-9a-zA-Z._-]*)["\']',
                content,
            ):
                deps.append(
                    {
                        "name": m.group(1).lower(),
                        "version": m.group(2),
                        "ecosystem": "PyPI",
                        "manifestFile": file_path,
                    }
                )

        elif base == "go.mod":
            for line in content.splitlines():
                m = re.match(
                    r"^([a-zA-Z0-9./_-]+/[a-zA-Z0-9./_-]+)\s+v([0-9][0-9a-zA-Z._-]*)",
                    line.strip(),
                )
                if m:
                    deps.append(
                        {
                            "name": m.group(1),
                            "version": m.group(2),
                            "ecosystem": "Go",
                            "manifestFile": file_path,
                        }
                    )

        elif base == "Cargo.toml":
            for line in content.splitlines():
                m = re.match(r'^([a-zA-Z0-9_-]+)\s*=\s*"([0-9][0-9a-zA-Z._-]*)"', line.strip())
                if m and m.group(1) not in ("version", "edition"):
                    deps.append(
                        {
                            "name": m.group(1),
                            "version": m.group(2),
                            "ecosystem": "crates.io",
                            "manifestFile": file_path,
                        }
                    )

    seen = set()
    unique: List[Dict[str, str]] = []
    for d in deps:
        key = f"{d['ecosystem']}:{d['name']}:{d['version']}"
        if key not in seen:
            seen.add(key)
            unique.append(d)
    return unique[:60]


def _map_osv_severity(v: Dict[str, Any]) -> str:
    db_sev = str((v.get("database_specific") or {}).get("severity") or "").upper()
    if db_sev == "CRITICAL":
        return "Critical"
    if db_sev == "HIGH":
        return "High"
    if db_sev in ("MODERATE", "MEDIUM"):
        return "Medium"
    if db_sev == "LOW":
        return "Low"

    sev_list = v.get("severity") or []
    if sev_list and isinstance(sev_list, list):
        cvss = str(sev_list[0].get("score") or "")
        m = re.search(r"(\d+\.\d+)", cvss)
        if m:
            score = float(m.group(1))
            if score >= 9.0:
                return "Critical"
            if score >= 7.0:
                return "High"
            if score >= 4.0:
                return "Medium"
            return "Low"
    return "High"


def _extract_fixed_version(v: Dict[str, Any]) -> str:
    for aff in v.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    return str(ev["fixed"])
    return "Latest patched release"


async def run_dependency_scanner(
    files: List[Dict[str, Any]],
    ctx: Dict[str, str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    parsed = _parse_manifests(files)
    if not parsed:
        return [], []

    batch_results: List[Dict[str, Any]] = [{"vulns": []} for _ in parsed]
    vuln_details: Dict[str, Dict[str, Any]] = {}

    async with httpx.AsyncClient(timeout=15.0) as client:
        try:
            resp = await client.post(
                "https://api.osv.dev/v1/querybatch",
                json={
                    "queries": [
                        {"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]}
                        for d in parsed
                    ]
                },
            )
            if resp.is_success:
                data = resp.json()
                results = data.get("results")
                if isinstance(results, list):
                    batch_results = results
        except Exception:
            pass

        unique_ids: List[str] = []
        seen_ids = set()
        for res in batch_results:
            for v in (res.get("vulns") or [])[:3]:
                vid = v.get("id")
                if vid and vid not in seen_ids and len(unique_ids) < 20:
                    seen_ids.add(vid)
                    unique_ids.append(vid)

        async def _fetch_vuln(vid: str):
            try:
                r = await client.get(f"https://api.osv.dev/v1/vulns/{quote(vid, safe='')}")
                if r.is_success:
                    return r.json()
            except Exception:
                return None
            return None

        for i in range(0, len(unique_ids), 6):
            batch_ids = unique_ids[i : i + 6]
            details = await asyncio.gather(*(_fetch_vuln(vid) for vid in batch_ids))
            for d in details:
                if isinstance(d, dict) and d.get("id"):
                    vuln_details[d["id"]] = d

    dependencies: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for i, dep in enumerate(parsed):
        raw_vulns = ((batch_results[i] if i < len(batch_results) else {}).get("vulns") or [])[:3]
        mapped_vulns: List[Dict[str, Any]] = []

        for rv in raw_vulns:
            vid = str(rv.get("id", ""))
            detail = vuln_details.get(vid) or {}
            aliases = detail.get("aliases") or []
            cve_alias = next((a for a in aliases if isinstance(a, str) and a.startswith("CVE-")), None)
            display_id = f"{cve_alias} ({vid})" if cve_alias else vid
            severity = _map_osv_severity(detail) if detail else "High"
            fixed_version = _extract_fixed_version(detail) if detail else "Latest patched release"
            refs = detail.get("references") or []
            advisory_url = next(
                (r.get("url") for r in refs if r.get("type") == "ADVISORY" and r.get("url")),
                f"https://osv.dev/vulnerability/{quote(vid, safe='')}",
            )
            summary = (
                detail.get("summary")
                or (str(detail.get("details", ""))[:220] if detail.get("details") else "")
                or f"Known OSV vulnerability {vid} affecting {dep['name']}@{dep['version']}."
            )

            mapped_vulns.append(
                {
                    "id": display_id,
                    "summary": summary,
                    "severity": severity,
                    "fixedVersion": fixed_version,
                    "advisoryUrl": advisory_url,
                    "source": "OSV.dev Authoritative Database",
                }
            )

            fp = create_fingerprint([ctx["repoId"], "OSV", dep["name"], dep["version"], vid])
            findings.append(
                {
                    "id": f"fnd_{fp[:14]}",
                    "fingerprint": fp,
                    "category": "Dependency",
                    "title": f"Vulnerable Dependency: {dep['name']}@{dep['version']} ({display_id})",
                    "description": summary,
                    "severity": severity,
                    "confidence": "High",
                    "status": "Open",
                    "repoId": ctx["repoId"],
                    "repoFullName": ctx["repoFullName"],
                    "scanId": ctx["scanId"],
                    "branch": ctx["branch"],
                    "commitSha": ctx["commitSha"],
                    "filePath": dep["manifestFile"],
                    "startLine": 1,
                    "endLine": 1,
                    "codeSnippet": f"{dep['manifestFile']} -> {dep['name']}=={dep['version']} (Ecosystem: {dep['ecosystem']})",
                    "detectionMethod": "osv-advisory",
                    "scannerName": "CodeSentinel-Deps (OSV.dev Live Scanner)",
                    "vulnerabilityId": display_id,
                    "potentialImpact": f"Using vulnerable {dep['name']}@{dep['version']} exposes the application to known supply-chain exploits documented in {display_id}.",
                    "recommendedSolution": f"Upgrade {dep['name']} to version {fixed_version} or newer and regenerate lockfiles.",
                    "suggestedCode": (
                        f'"{dep["name"]}": "^{fixed_version}"'
                        if dep["ecosystem"] == "npm"
                        else f'{dep["name"]}>={fixed_version}'
                    ),
                    "referenceUrl": advisory_url,
                    "priorityScore": 0,
                }
            )

        best_fix = next(
            (v["fixedVersion"] for v in mapped_vulns if v["fixedVersion"] != "Latest patched release"),
            "Latest patched release",
        )
        dependencies.append(
            {
                "name": dep["name"],
                "version": dep["version"],
                "ecosystem": dep["ecosystem"],
                "manifestFile": dep["manifestFile"],
                "isVulnerable": len(mapped_vulns) > 0,
                "vulnerabilities": mapped_vulns,
                "recommendedUpgrade": best_fix if mapped_vulns else "No known OSV advisories",
            }
        )

    return dependencies, findings
