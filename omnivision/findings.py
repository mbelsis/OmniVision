"""Finding construction and risk scoring."""
from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional

from .config import RISK_LEVELS, SEVERITY_ORDER, get_weight

Finding = Dict[str, object]


def make_finding(
    severity: str,
    category: str,
    finding: str,
    risk_key: Optional[str] = None,
) -> Finding:
    """Create a finding.

    ``risk_key`` is a dotted key into the risk weights. Findings without one
    are informational and do not change the risk score.
    """
    severity = severity.upper()
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"Unknown severity: {severity}")
    result: Finding = {"severity": severity, "category": category, "finding": finding}
    if risk_key:
        result["risk_key"] = risk_key
    return result


def calculate_risk_score(
    findings: Iterable[Mapping[str, object]],
    weights: Optional[Mapping[str, object]] = None,
) -> float:
    """Sum the weights of every finding that carries a risk key."""
    score = 0.0
    for finding in findings:
        key = finding.get("risk_key")
        if isinstance(key, str):
            score += get_weight(key, weights)
    return int(score) if float(score).is_integer() else score


def risk_level(score: float) -> str:
    """Map a risk score to a level name."""
    for threshold, level in RISK_LEVELS:
        if score > threshold:
            return level
    return "INFO"


def group_by_severity(findings: Iterable[Mapping[str, object]]) -> Dict[str, List[Mapping[str, object]]]:
    """Group findings by severity, most severe first. Unknown severities go to INFO."""
    groups: Dict[str, List[Mapping[str, object]]] = {name: [] for name in SEVERITY_ORDER}
    for finding in findings:
        severity = str(finding.get("severity", "INFO")).upper()
        groups[severity if severity in groups else "INFO"].append(finding)
    return groups


def summarize_categories(findings: Iterable[Mapping[str, object]],
                         weights: Optional[Mapping[str, object]] = None) -> List[Dict[str, object]]:
    """Per-category totals, highest risk first: count, score and worst severity."""
    summary: Dict[str, Dict[str, object]] = {}
    for finding in findings:
        category = str(finding.get("category", "Unknown"))
        severity = str(finding.get("severity", "INFO")).upper()
        if severity not in SEVERITY_ORDER:
            severity = "INFO"
        entry = summary.setdefault(category, {"category": category, "count": 0, "score": 0, "worst": "INFO"})
        entry["count"] += 1
        key = finding.get("risk_key")
        if isinstance(key, str):
            entry["score"] += get_weight(key, weights)
        if SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(str(entry["worst"])):
            entry["worst"] = severity
    return sorted(summary.values(),
                  key=lambda e: (-float(e["score"]), SEVERITY_ORDER.index(str(e["worst"])), str(e["category"])))
