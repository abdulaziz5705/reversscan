"""
Generating, storing and re-serving report artefacts.

The one interesting decision is staleness. A report is built from a scan, its
findings and its AI assessments, and all three can change after the scan
finishes — the triage pass runs later, a reader marks something a false
positive. So each stored file records a digest of the state it was built from,
and `get_or_build` compares it: unchanged means serve the stored bytes, changed
means rebuild. The alternative, a time-based cache, would hand somebody a report
that disagrees with the page they are looking at.
"""
from __future__ import annotations

import hashlib
import json
import logging

from django.conf import settings
from django.core.exceptions import ObjectDoesNotExist

from apkaudit.findings.models import Finding

from .html import report_context
from .models import Report, ReportFormat

log = logging.getLogger(__name__)


def source_digest(scan) -> str:
    """
    A fingerprint of everything a report is built from.

    Deliberately includes the triage states and the AI verdicts, not just the
    scan: those are exactly what changes under a finished scan.
    """
    rows = list(
        Finding.objects.filter(scan=scan)
        .order_by("id")
        .values_list("id", "triage_state", "triage_note", "ai_verdict", "ai_suppressed")
    )
    try:
        ai = scan.ai_run
        ai_state = [ai.status, ai.assessed_count, ai.suppressed_count,
                    ai.finished_at.isoformat() if ai.finished_at else ""]
    except ObjectDoesNotExist:
        ai_state = []
    material = json.dumps({
        "scan": [scan.pk, scan.status, scan.risk_score, scan.risk_grade,
                 scan.finished_at.isoformat() if scan.finished_at else ""],
        "tools": scan.tool_versions,
        "findings": rows,
        "ai": ai_state,
    }, sort_keys=True, default=str)
    return hashlib.sha256(material.encode()).hexdigest()


def render(scan, fmt: str) -> bytes:
    """The bytes of one format. Raises PdfUnavailable for PDF without WeasyPrint."""
    if fmt == ReportFormat.PDF:
        from .pdf import render_pdf
        return render_pdf(scan)
    if fmt == ReportFormat.SARIF:
        from .sarif import sarif_log
        return json.dumps(sarif_log(scan), indent=2, ensure_ascii=False, default=str).encode()
    if fmt == ReportFormat.JSON:
        from .json_export import json_report
        return json.dumps(json_report(scan), indent=2, ensure_ascii=False, default=str).encode()
    if fmt == ReportFormat.HTML:
        from django.template.loader import render_to_string

        from .pdf import STATIC_DIR
        context = report_context(scan)
        # A saved HTML report is a standalone document: same template as the PDF,
        # so the file somebody archives does not depend on this server still
        # being up to serve a stylesheet.
        context["print_css"] = (STATIC_DIR / "css" / "report-print.css").read_text(encoding="utf-8")
        return render_to_string("report/pdf.html", context).encode()
    raise ValueError(f"unknown report format {fmt!r}")


def build(scan, fmt: str, *, actor=None) -> Report:
    """Render, store under REPORT_ROOT, and record the checksum."""
    data = render(scan, fmt)
    relpath = f"{scan.pk}/report.{fmt}"
    path = settings.REPORT_ROOT / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    # Reports are read by the server and downloaded by people; nothing else on
    # the box needs them.
    try:
        path.chmod(0o640)
    except OSError:          # Windows, and any filesystem without POSIX modes
        pass

    report, _ = Report.objects.update_or_create(
        scan=scan, fmt=fmt,
        defaults={"relpath": relpath, "sha256": hashlib.sha256(data).hexdigest(),
                  "size_bytes": len(data), "source_digest": source_digest(scan),
                  "generated_by": actor},
    )
    log.info("scan %s: built %s report (%d bytes)", scan.pk, fmt, len(data))
    return report


def get_or_build(scan, fmt: str, *, actor=None) -> Report:
    """
    The stored report when it is still current and intact, a fresh one otherwise.

    Three ways a stored file is rejected: the scan changed under it, the file is
    gone, or its bytes no longer hash to what was recorded.
    """
    existing = Report.objects.filter(scan=scan, fmt=fmt).first()
    if existing is not None:
        if existing.source_digest == source_digest(scan) and existing.verify():
            return existing
        log.info("scan %s: %s report is stale or unverifiable, rebuilding", scan.pk, fmt)
    return build(scan, fmt, actor=actor)
