"""Build the report context once; the HTML report and (later) PDF share it."""
from __future__ import annotations

from collections import defaultdict

from apkaudit.findings.models import Finding
from apkaudit.findings.presentation import SEVERITIES, evidence_trail, severity_distribution
from apkaudit.standards.loader import masvs, masvs_group


def report_context(scan) -> dict:
    findings = list(Finding.objects.filter(scan=scan).select_related("triaged_by"))
    for f in findings:
        f.trail = evidence_trail(f)
    visible = [f for f in findings if f.triage_state != "FALSE_POSITIVE"]
    suppressed = [f for f in findings if f.triage_state == "FALSE_POSITIVE"]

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
    return {
        "scan": scan,
        "artifact": scan.artifact,
        "findings": visible,
        "suppressed": suppressed,
        "by_severity": by_sev,
        "severities": SEVERITIES,
        "distribution": severity_distribution(counts),
        "masvs_rows": masvs_rows,
        "app_vs_sdk": app_vs_sdk,
        "engine_runs": list(scan.engine_runs.all()),
        "envelope_flags": scan.envelope_flags,
        "tool_versions": scan.tool_versions,
    }
