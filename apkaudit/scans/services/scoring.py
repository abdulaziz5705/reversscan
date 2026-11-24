"""Deterministic risk scoring. Simple on purpose: explainable in one sentence at a viva."""
from __future__ import annotations

from collections import Counter

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}
CONFIDENCE_FACTOR = {"HIGH": 1.0, "MEDIUM": 0.7, "LOW": 0.4}


def risk_score(findings) -> tuple[int, str]:
    """
    Score = min(100, Σ weight(severity) × factor(confidence)) over non-false-positive findings.
    Grade: A ≤ 5, B ≤ 15, C ≤ 35, D ≤ 65, F otherwise.
    """
    total = 0.0
    for f in findings:
        if getattr(f, "triage_state", "OPEN") == "FALSE_POSITIVE":
            continue
        total += SEVERITY_WEIGHT.get(f.severity, 0) * CONFIDENCE_FACTOR.get(f.confidence, 0.5)
    score = int(min(100, round(total)))
    grade = "A" if score <= 5 else "B" if score <= 15 else "C" if score <= 35 else "D" if score <= 65 else "F"
    return score, grade


def summarise(findings) -> dict:
    by_sev = Counter()
    by_engine = Counter()
    by_masvs = Counter()
    by_attr = Counter()
    for f in findings:
        by_sev[f.severity] += 1
        by_engine[f.engine_id] += 1
        by_attr[f.attribution] += 1
        for c in f.masvs or []:
            by_masvs[c.rsplit("-", 1)[0]] += 1
    return {
        "total": len(findings),
        "by_severity": {s: by_sev.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        "by_engine": dict(by_engine),
        "by_masvs_group": dict(by_masvs),
        "by_attribution": dict(by_attr),
    }
