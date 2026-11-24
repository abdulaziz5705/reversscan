"""
Raw JSON export: everything the database holds about one scan.

Where SARIF is for tools that consume findings, this is for reproducing a
result. It carries the configuration snapshot, the tool versions, the rule-pack
version, the confidence envelope and the full evidence of every finding —
including the ones that are suppressed — so a scan can be re-examined months
later, and so the evaluation harness can compare two runs without touching the
database.
"""
from __future__ import annotations

from django.core.exceptions import ObjectDoesNotExist

from apkaudit.findings.models import Finding

SCHEMA_VERSION = "amas-report/1"


def _assessment(finding) -> dict | None:
    try:
        a = finding.ai_triage
    except ObjectDoesNotExist:
        return None
    return {
        "verdict": a.verdict,
        "verdict_confidence": a.verdict_confidence,
        "reasoning": a.reasoning,
        "exploitability": a.exploitability,
        "impact": a.impact,
        "remediation": a.remediation,
        "remediation_code": a.remediation_code,
        "evidence_sufficient": a.evidence_sufficient,
        "missing_evidence": a.missing_evidence,
        "provider": a.provider,
        "model_id": a.model_id,
        "prompt_version": a.prompt_version,
        "served_from_cache": a.served_from_cache,
        "suppressed": a.suppressed,
        "injection_suspected": a.injection_suspected,
        "injection_flags": a.injection_flags,
    }


def json_report(scan) -> dict:
    artifact = scan.artifact
    try:
        run = scan.ai_run
    except ObjectDoesNotExist:
        run = None

    findings = Finding.objects.filter(scan=scan).select_related("ai_triage").order_by(
        "-severity_rank", "rule_id", "id")

    return {
        "schema": SCHEMA_VERSION,
        "scan": {
            "id": scan.pk,
            "status": scan.status,
            "created_at": scan.created_at.isoformat(),
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "duration_s": scan.duration_s,
            "decompile": scan.decompile,
            "risk_score": scan.risk_score,
            "risk_grade": scan.risk_grade,
            "summary": scan.summary,
            # Everything needed to reproduce this result, which is the point of
            # the export: the engine configuration as it was, not as it is now.
            "config_snapshot": scan.config_snapshot,
            "tool_versions": scan.tool_versions,
            "analysis_confidence_envelope": scan.envelope_flags,
            "archive_report": scan.archive_report,
            "error": scan.error,
        },
        "artifact": {
            "sha256": artifact.sha256,
            "sha1": artifact.sha1,
            "md5": artifact.md5,
            "size_bytes": artifact.size_bytes,
            "original_filename": artifact.original_filename,
            "package_name": artifact.package_name,
            "version_code": artifact.version_code,
            "version_name": artifact.version_name,
            "app_name": artifact.app_name,
            "min_sdk": artifact.min_sdk,
            "target_sdk": artifact.target_sdk,
            # The attestation is part of the audit record, so it travels with it.
            "authorisation_basis": artifact.authorisation_basis,
            "authorisation_note": artifact.authorisation_note,
            "authorisation_attested_at": artifact.authorisation_attested_at.isoformat(),
        },
        "metadata": scan.metadata,
        "engine_runs": [
            {"engine_id": r.engine_id, "name": r.name, "status": r.status,
             "duration_s": r.duration_s, "finding_count": r.finding_count,
             "stats": r.stats, "flags": r.flags, "error": r.error}
            for r in scan.engine_runs.all()
        ],
        "ai_run": None if run is None else {
            "status": run.status,
            "provider_requested": run.provider_requested,
            "provider_used": run.provider_used,
            "model_id": run.model_id,
            "prompt_version": run.prompt_version,
            "degradation_reason": run.degradation_reason,
            "budget": run.budget,
            "eligible_count": run.eligible_count,
            "selected_count": run.selected_count,
            "assessed_count": run.assessed_count,
            "cached_count": run.cached_count,
            "rejected_count": run.rejected_count,
            "failed_count": run.failed_count,
            "suppressed_count": run.suppressed_count,
            "injection_count": run.injection_count,
            "input_tokens": run.input_tokens,
            "output_tokens": run.output_tokens,
            "error": run.error,
        },
        "findings": [
            {
                "id": f.pk,
                "engine_id": f.engine_id,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "attribution": f.attribution,
                "sdk_name": f.sdk_name,
                "description": f.description,
                "remediation": f.remediation,
                "data_category": f.data_category,
                "fingerprint": f.fingerprint,
                "masvs": f.masvs,
                "maswe": f.maswe,
                "cwe": f.cwe,
                "mastg": f.mastg,
                "evidence": f.evidence,
                "extra": f.extra,
                "triage_state": f.triage_state,
                "triage_note": f.triage_note,
                "ai_suppressed": f.ai_suppressed,
                "ai": _assessment(f),
            }
            for f in findings
        ],
    }
