"""
SARIF 2.1.0 output.

SARIF is what makes this tool usable outside its own web page: GitHub code
scanning, Azure DevOps, VS Code's SARIF viewer and most CI dashboards read it.
The CLI exits non-zero above a severity threshold and this file is what the job
uploads.

Two mappings deserve naming because they are lossy and SARIF has no better place
for them:

* **Severity and confidence collapse into one `level`.** SARIF levels are
  error/warning/note/none, with no notion of how sure the analyser is. Both
  values are therefore also written to `properties`, and `security-severity`
  carries the numeric score the GitHub UI sorts on.
* **A suppressed finding is exported, not dropped**, as a `suppressions` entry
  with its reason. A consumer that respects suppressions hides it; one that does
  not still sees it. Silently omitting it would make the SARIF disagree with the
  report, which is the one thing an export must never do.
"""
from __future__ import annotations

from apkaudit.engines.registry import all_rules
from apkaudit.findings.models import Finding
from apkaudit.standards.loader import masvs_title

SARIF_VERSION = "2.1.0"
SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
TOOL_URI = "https://github.com/"

LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "1.0"}


def _rule_descriptors(rule_ids: set[str]) -> tuple[list[dict], dict[str, int]]:
    """Descriptors for the rules this scan actually fired, plus their indices."""
    catalogue = all_rules()
    descriptors: list[dict] = []
    index: dict[str, int] = {}
    for rule_id in sorted(rule_ids):
        meta = catalogue.get(rule_id)
        tags = ["security", "android"]
        if meta:
            tags += [f"masvs:{c}" for c in meta.masvs]
            tags += [f"maswe:{m}" for m in meta.maswe]
            tags += [f"cwe:{c}" for c in meta.cwe]
            tags += [f"mastg:{t}" for t in meta.mastg]
        descriptor = {
            "id": rule_id,
            "name": rule_id.replace("_", ""),
            "shortDescription": {"text": meta.title if meta else rule_id},
            "fullDescription": {"text": (meta.description if meta else "")[:1000]},
            "help": {"text": meta.remediation if meta else ""},
            "defaultConfiguration": {
                "level": LEVEL.get(meta.default_severity.value if meta else "INFO", "note")},
            "properties": {
                "tags": tags,
                "security-severity": SECURITY_SEVERITY.get(
                    meta.default_severity.value if meta else "INFO", "1.0"),
                "masvs": list(meta.masvs) if meta else [],
                "masvs_titles": [masvs_title(c) for c in (meta.masvs if meta else [])],
                "cwe": list(meta.cwe) if meta else [],
            },
        }
        if meta and meta.references:
            descriptor["helpUri"] = meta.references[0]
        index[rule_id] = len(descriptors)
        descriptors.append(descriptor)
    return descriptors, index


def _locations(finding: Finding) -> list[dict]:
    """
    SARIF locations from the evidence.

    Most findings are located in bytecode, which has no line number, so the
    class and method go into `logicalLocations` and the physical location is the
    file the evidence names — the manifest, an asset, a resource — when there is
    one. A consumer with no file still gets a fully qualified method name.
    """
    locations: list[dict] = []
    for ev in (finding.evidence or [])[:5]:
        detail = ev.get("detail") or {}
        locator = ev.get("locator") or ""
        uri = detail.get("file") or ""
        if not uri:
            if ev.get("kind") == "MANIFEST_NODE" or locator.startswith("AndroidManifest.xml"):
                uri = "AndroidManifest.xml"
            elif "->" not in locator and "/" in locator and not locator.startswith("L"):
                uri = locator.split(":")[0]
        location: dict = {}
        if uri:
            physical: dict = {"artifactLocation": {"uri": uri}}
            # "file:42" style locators carry a line; SARIF regions are 1-based.
            if ":" in locator and locator.rsplit(":", 1)[-1].isdigit():
                physical["region"] = {"startLine": max(1, int(locator.rsplit(":", 1)[-1]))}
            location["physicalLocation"] = physical
        klass = detail.get("class") or ""
        method = detail.get("method") or ""
        if klass:
            fq = klass[1:-1].replace("/", ".") if klass.startswith("L") and klass.endswith(";") else klass
            logical = {"fullyQualifiedName": f"{fq}.{method}" if method else fq, "kind": "member"}
            if method:
                logical["name"] = method
            location["logicalLocations"] = [logical]
        if location:
            location["message"] = {"text": (ev.get("summary") or locator)[:400]}
            locations.append(location)
    if not locations:
        # Every result needs somewhere to hang; the package itself is the honest
        # answer when the evidence is about the archive rather than a file in it.
        locations.append({"physicalLocation": {"artifactLocation": {"uri": "AndroidManifest.xml"}}})
    return locations


def _suppressions(finding: Finding, assessment) -> list[dict]:
    out: list[dict] = []
    if finding.triage_state == "FALSE_POSITIVE":
        out.append({"kind": "external", "status": "accepted",
                    "justification": (finding.triage_note or "Reviewed and marked a false positive.")[:400]})
    if finding.ai_suppressed and assessment is not None:
        out.append({"kind": "external", "status": "accepted",
                    "justification": f"AI triage ({assessment.model_id}): {assessment.reasoning}"[:400]})
    return out


def sarif_log(scan, context: dict | None = None) -> dict:
    """The whole scan as one SARIF log. `context` is reused when a caller has it."""
    from .html import report_context

    context = context or report_context(scan)
    findings: list[Finding] = list(
        Finding.objects.filter(scan=scan).select_related("ai_triage").order_by("-severity_rank", "rule_id"))
    for f in findings:
        if not hasattr(f, "assessment"):
            f.assessment = getattr(f, "ai_triage", None) if hasattr(f, "ai_triage") else None

    descriptors, index = _rule_descriptors({f.rule_id for f in findings})
    versions = scan.tool_versions or {}
    ai_run = context.get("ai_run")

    results = []
    for f in findings:
        assessment = None
        try:
            assessment = f.ai_triage
        except Exception:  # noqa: BLE001 — no assessment is the normal case
            assessment = None
        properties = {
            "engine": f.engine_id,
            "confidence": f.confidence,
            "attribution": f.attribution,
            "sdk_name": f.sdk_name,
            "data_category": f.data_category,
            "severity": f.severity,
            "security-severity": SECURITY_SEVERITY.get(f.severity, "1.0"),
            "masvs": f.masvs,
            "maswe": f.maswe,
            "cwe": [f"CWE-{c}" for c in (f.cwe or [])],
            "mastg": f.mastg,
            "triage_state": f.triage_state,
        }
        if assessment is not None:
            properties["ai"] = {
                "verdict": assessment.verdict,
                "confidence": assessment.verdict_confidence,
                "model": assessment.model_id,
                "prompt_version": assessment.prompt_version,
                "evidence_sufficient": assessment.evidence_sufficient,
                "injection_suspected": assessment.injection_suspected,
            }
        result = {
            "ruleId": f.rule_id,
            "ruleIndex": index.get(f.rule_id, 0),
            "level": LEVEL.get(f.severity, "note"),
            "message": {"text": f"{f.title}. {f.description or ''}".strip()[:1000]},
            "locations": _locations(f),
            # Position-independent by construction, so the same issue is
            # recognisable across versions of the same app — which is what lets a
            # CI dashboard tell a new finding from a persisting one.
            "partialFingerprints": {"amasRuleFingerprint/v1": f.fingerprint},
            "properties": properties,
        }
        suppressions = _suppressions(f, assessment)
        if suppressions:
            result["suppressions"] = suppressions
        results.append(result)

    notifications = [
        {"level": "note" if run.status == "SUCCEEDED" else "warning",
         "message": {"text": f"{run.engine_id}: {run.status}"
                             + (f" — {run.error}" if run.error else "")},
         "descriptor": {"id": run.engine_id},
         "properties": {"duration_s": run.duration_s, "findings": run.finding_count,
                        "flags": run.flags}}
        for run in context.get("engine_runs", [])
    ]

    return {
        "$schema": SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "AMAS",
                "fullName": "AMAS — Android APK Security Auditor",
                "version": str(versions.get("rule_pack", "0")),
                "informationUri": TOOL_URI,
                "rules": descriptors,
                "properties": {
                    "androguard": versions.get("androguard", ""),
                    "jadx": versions.get("jadx", ""),
                    "ai_provider": (ai_run.provider_used if ai_run else ""),
                    "ai_model": (ai_run.model_id if ai_run else ""),
                },
            }},
            "automationDetails": {"id": f"amas/scan/{scan.pk}"},
            "invocations": [{
                "executionSuccessful": scan.status == "COMPLETED",
                "startTimeUtc": scan.started_at.isoformat() if scan.started_at else None,
                "endTimeUtc": scan.finished_at.isoformat() if scan.finished_at else None,
                "toolExecutionNotifications": notifications,
                "properties": {"status": scan.status, "error": scan.error},
            }],
            "artifacts": [{
                "location": {"uri": scan.artifact.original_filename},
                "hashes": {"sha-256": scan.artifact.sha256},
                "length": scan.artifact.size_bytes,
                "description": {"text": f"{scan.artifact.package_name} "
                                        f"{scan.artifact.version_name or ''}".strip()},
            }],
            "results": results,
            "properties": {
                "riskScore": scan.risk_score,
                "riskGrade": scan.risk_grade,
                # The honest part: what the analysis could not see. A CI job that
                # treats a clean SARIF as proof of safety should read this.
                "analysisConfidenceEnvelope": scan.envelope_flags,
                "summary": scan.summary,
            },
        }],
    }
