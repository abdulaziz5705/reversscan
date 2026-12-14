"""
Build the report context once; HTML, PDF, SARIF and JSON all read from it.

The ordering here is the report's argument: evidence the engines proved, then
the AI's reading of it, clearly separated and clearly labelled. Anything the AI
hid is listed in its own section with the reasoning, so a suppressed finding is
visible to the reader even when it is not in the main list.
"""
from __future__ import annotations

from collections import defaultdict

from django.core.exceptions import ObjectDoesNotExist

from apkaudit.findings.models import Finding
from apkaudit.findings.presentation import SEVERITIES, evidence_trail, severity_distribution
from apkaudit.standards.loader import masvs, masvs_group


def _ai_run(scan):
    try:
        return scan.ai_run
    except ObjectDoesNotExist:
        return None


def _ai_audit(scan):
    try:
        return scan.ai_audit_run
    except ObjectDoesNotExist:
        return None


def _assessment(finding):
    try:
        return finding.ai_triage
    except ObjectDoesNotExist:
        return None


def report_context(scan) -> dict:
    findings = list(
        Finding.objects.filter(scan=scan).select_related("triaged_by", "ai_triage")
    )
    for f in findings:
        f.trail = evidence_trail(f)
        f.assessment = _assessment(f)

    visible = [f for f in findings if f.triage_state != "FALSE_POSITIVE" and not f.ai_suppressed]
    suppressed = [f for f in findings if f.triage_state == "FALSE_POSITIVE"]
    ai_suppressed = [f for f in findings if f.ai_suppressed and f.triage_state != "FALSE_POSITIVE"]

    by_sev = {s: [f for f in visible if f.severity == s] for s in SEVERITIES}
    by_group: dict[str, list] = defaultdict(list)
    for f in visible:
        groups = {masvs_group(c) for c in f.masvs} or {"UNMAPPED"}
        for g in groups:
            by_group[g].append(f)
    masvs_data = masvs()
    masvs_rows = [
        {"group": g, "title": masvs_data["groups"].get(g, {}).get("title", g),
         "count": len(by_group.get(g, []))}
        for g in list(masvs_data["groups"].keys()) + (["UNMAPPED"] if by_group.get("UNMAPPED") else [])
    ]
    app_vs_sdk = {
        "APP_CODE": sum(1 for f in visible if f.attribution == "APP_CODE"),
        "THIRD_PARTY_SDK": sum(1 for f in visible if f.attribution == "THIRD_PARTY_SDK"),
        "UNKNOWN": sum(1 for f in visible if f.attribution == "UNKNOWN"),
    }
    counts = {s: len(by_sev[s]) for s in SEVERITIES}

    # What data the app's findings concern, which is the question the project is
    # about. Ordered by how many findings touch each category.
    categories: dict[str, int] = defaultdict(int)
    for f in visible:
        if f.data_category:
            categories[f.data_category] += 1

    return {
        "scan": scan,
        "artifact": scan.artifact,
        "findings": visible,
        "suppressed": suppressed,
        "ai_suppressed": ai_suppressed,
        "by_severity": by_sev,
        "severities": SEVERITIES,
        "distribution": severity_distribution(counts),
        "masvs_rows": masvs_rows,
        "app_vs_sdk": app_vs_sdk,
        "data_categories": sorted(categories.items(), key=lambda kv: (-kv[1], kv[0])),
        "engine_runs": list(scan.engine_runs.all()),
        "envelope_flags": scan.envelope_flags,
        "tool_versions": scan.tool_versions,
        "ai_run": _ai_run(scan),
        "ai_assessed": sum(1 for f in findings if f.assessment is not None),
        "ai_injection": [f for f in findings
                         if f.assessment is not None and f.assessment.injection_suspected],
        "ai_audit": _ai_audit(scan),
    }
