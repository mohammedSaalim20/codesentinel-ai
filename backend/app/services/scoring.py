from __future__ import annotations

from typing import Any, Dict, List

SEVERITY_WEIGHT: Dict[str, float] = {
    "Critical": 18.0,
    "High": 10.0,
    "Medium": 5.0,
    "Low": 2.0,
    "Informational": 0.5,
}

CONFIDENCE_MULT: Dict[str, float] = {
    "High": 1.0,
    "Medium": 0.75,
    "Low": 0.45,
}

CATEGORY_BLAST_MULT: Dict[str, float] = {
    "Secrets": 1.25,
    "Security": 1.2,
    "Dependency": 1.05,
    "Performance": 0.9,
    "Code Quality": 0.75,
}

_BASE_MAP: Dict[str, int] = {
    "Critical": 90,
    "High": 72,
    "Medium": 50,
    "Low": 28,
    "Informational": 12,
}


def compute_priority_score(finding: Dict[str, Any]) -> int:
    severity = str(finding.get("severity", "Medium"))
    confidence = str(finding.get("confidence", "Medium"))
    category = str(finding.get("category", "Security"))
    base = _BASE_MAP.get(severity, 50)
    conf_adj = 8 if confidence == "High" else (2 if confidence == "Medium" else -8)
    blast = CATEGORY_BLAST_MULT.get(category, 1.0)
    raw = round((base + conf_adj) * blast)
    return max(5, min(100, raw))


def _clamp_score(penalty: float) -> int:
    return max(0, min(100, round(100.0 - penalty)))


def calculate_deterministic_scores(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    for f in findings:
        f["priorityScore"] = compute_priority_score(f)

    active = [
        f
        for f in findings
        if f.get("status") not in ("Fixed", "False Positive", "Accepted Risk")
    ]

    critical_count = 0
    high_count = 0
    medium_count = 0
    low_count = 0
    info_count = 0

    security_penalty = 0.0
    reliability_penalty = 0.0
    performance_penalty = 0.0
    dependency_penalty = 0.0

    for f in active:
        sev = str(f.get("severity", "Informational"))
        conf = str(f.get("confidence", "Medium"))
        cat = str(f.get("category", ""))

        if sev == "Critical":
            critical_count += 1
        elif sev == "High":
            high_count += 1
        elif sev == "Medium":
            medium_count += 1
        elif sev == "Low":
            low_count += 1
        else:
            info_count += 1

        penalty = SEVERITY_WEIGHT.get(sev, 0.5) * CONFIDENCE_MULT.get(conf, 0.75)
        if cat in ("Security", "Secrets"):
            security_penalty += penalty
        elif cat == "Code Quality":
            reliability_penalty += penalty
        elif cat == "Performance":
            performance_penalty += penalty
        elif cat == "Dependency":
            dependency_penalty += penalty

    security_score = _clamp_score(security_penalty)
    reliability_score = _clamp_score(reliability_penalty)
    performance_score = _clamp_score(performance_penalty)
    dependency_score = _clamp_score(dependency_penalty)

    overall_score = round(
        security_score * 0.35
        + dependency_score * 0.25
        + reliability_score * 0.2
        + performance_score * 0.2
    )

    return {
        "overallScore": overall_score,
        "securityScore": security_score,
        "reliabilityScore": reliability_score,
        "performanceScore": performance_score,
        "dependencyScore": dependency_score,
        "criticalCount": critical_count,
        "highCount": high_count,
        "mediumCount": medium_count,
        "lowCount": low_count,
        "infoCount": info_count,
        "methodologyNote": (
            "Deterministic weighted rubric: Overall = 35% Security + 25% Dependency + "
            "20% Reliability + 20% Performance. Penalties scale by severity (18/10/5/2/0.5) "
            "x confidence (1.0/0.75/0.45). Fixed, Accepted Risk, and False Positive items are excluded."
        ),
    }
