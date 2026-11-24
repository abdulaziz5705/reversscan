"""
Merge engine outputs into Finding rows: de-duplicate by fingerprint (first engine wins,
evidence is unioned) and attach standards metadata from the rule catalogue.
"""
from __future__ import annotations

from apkaudit.engines.base import EngineResult, RawFinding
from apkaudit.engines.registry import all_rules
from apkaudit.findings.models import SEVERITY_ORDER, Finding


def build_finding_rows(scan, results: list[EngineResult]) -> list[Finding]:
    rules = all_rules()
    merged: dict[str, tuple[str, RawFinding]] = {}
    for res in results:
        for rf in res.findings:
            key = rf.fingerprint
            if key in merged:
                _, existing = merged[key]
                seen = {e.locator for e in existing.evidence}
                existing.evidence.extend(e for e in rf.evidence if e.locator not in seen)
            else:
                merged[key] = (res.engine_id, rf)

    rows: list[Finding] = []
    for fp, (engine_id, rf) in merged.items():
        meta = rules.get(rf.rule_id)
        rows.append(Finding(
            scan=scan,
            engine_id=engine_id,
            rule_id=rf.rule_id,
            title=rf.title[:200],
            severity=rf.severity.value,
            # Set here, not left to Finding.save(): these rows are written with
            # bulk_create, which never calls save(). Leaving it to save() meant
            # every rank was 0 and findings sorted alphabetically by rule id.
            severity_rank=SEVERITY_ORDER.get(rf.severity.value, 0),
            confidence=rf.confidence.value,
            attribution=rf.attribution.value,
            sdk_name=rf.sdk_name or "",
            description=rf.description or (meta.description if meta else ""),
            remediation=meta.remediation if meta else "",
            evidence=[e.to_dict() for e in rf.evidence],
            extra=rf.extra,
            fingerprint=fp,
            masvs=list(meta.masvs) if meta else [],
            maswe=list(meta.maswe) if meta else [],
            cwe=list(meta.cwe) if meta else [],
            mastg=list(meta.mastg) if meta else [],
        ))
    return rows
