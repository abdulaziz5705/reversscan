"""
Version-over-version scan comparison.

This is what `Finding.fingerprint` was built for. The fingerprint is deliberately
position-independent — it hashes the rule id plus a normalised class/method key,
not a line number — so the same issue in two builds of the same app carries the
same fingerprint even when everything around it moved. Comparing two scans'
fingerprint sets therefore answers the question a real audit asks on the second
submission: what did they fix, what did they break, and what is still open.

MobSF cannot do this; it is a concrete, demonstrable result for the write-up, and
it needs no new analysis — only the fingerprints two scans already carry.

The comparison is scan-to-scan and makes no assumption that the two are the same
app: a Project groups an app's versions, but a developer comparing a rewrite
against the original is a legitimate use, so the caller decides what to compare.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from apkaudit.findings.models import Finding

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


@dataclass
class DiffEntry:
    """One finding's place in the comparison, with just enough to render a row."""
    fingerprint: str
    rule_id: str
    title: str
    severity: str
    engine_id: str
    base_pk: int | None = None      # the finding in the older scan
    head_pk: int | None = None      # the finding in the newer scan

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 0)


@dataclass
class ScanDiff:
    base: object                     # the older Scan
    head: object                     # the newer Scan
    fixed: list[DiffEntry] = field(default_factory=list)       # in base, gone in head
    introduced: list[DiffEntry] = field(default_factory=list)  # new in head
    persisting: list[DiffEntry] = field(default_factory=list)  # in both

    @property
    def is_improvement(self) -> bool:
        """
        Fewer weighted findings in head than base.

        Weighted by severity so fixing one CRITICAL and adding one LOW counts as
        an improvement, which matches how an auditor would read it.
        """
        return self._weight(self.head_findings) < self._weight(self.base_findings)

    @property
    def base_findings(self) -> list[DiffEntry]:
        return self.fixed + self.persisting

    @property
    def head_findings(self) -> list[DiffEntry]:
        return self.introduced + self.persisting

    @staticmethod
    def _weight(entries: list[DiffEntry]) -> int:
        return sum(e.severity_rank for e in entries)

    def summary(self) -> dict:
        def by_sev(entries):
            out = {s: 0 for s in SEVERITY_RANK}
            for e in entries:
                out[e.severity] = out.get(e.severity, 0) + 1
            return out
        return {
            "fixed": len(self.fixed),
            "introduced": len(self.introduced),
            "persisting": len(self.persisting),
            "fixed_by_severity": by_sev(self.fixed),
            "introduced_by_severity": by_sev(self.introduced),
            "is_improvement": self.is_improvement,
            # The headline number: net change in weighted risk. Negative is better.
            "net_weighted_change": self._weight(self.head_findings) - self._weight(self.base_findings),
        }


def _entry(finding: Finding, *, base=False) -> DiffEntry:
    return DiffEntry(
        fingerprint=finding.fingerprint,
        rule_id=finding.rule_id,
        title=finding.title,
        severity=finding.severity,
        engine_id=finding.engine_id,
        base_pk=finding.pk if base else None,
        head_pk=None if base else finding.pk,
    )


def diff_scans(base_scan, head_scan) -> ScanDiff:
    """
    Compare two completed scans by finding fingerprint.

    Suppressed findings (human or AI) are excluded from both sides: the diff is
    about the audit's conclusions, and a finding hidden on both sides is not a
    change the reader cares about. A finding suppressed on one side but not the
    other does show up — correctly, because the conclusion genuinely differs.
    """
    base = {f.fingerprint: f for f in Finding.objects.filter(scan=base_scan).visible()}
    head = {f.fingerprint: f for f in Finding.objects.filter(scan=head_scan).visible()}

    diff = ScanDiff(base=base_scan, head=head_scan)
    for fp, finding in base.items():
        if fp in head:
            # Prefer the head copy for the row, but record both ids so the UI can
            # link either scan's finding page.
            entry = _entry(head[fp])
            entry.base_pk = finding.pk
            diff.persisting.append(entry)
        else:
            diff.fixed.append(_entry(finding, base=True))
    for fp, finding in head.items():
        if fp not in base:
            diff.introduced.append(_entry(finding))

    for bucket in (diff.fixed, diff.introduced, diff.persisting):
        bucket.sort(key=lambda e: (-e.severity_rank, e.rule_id))
    return diff
