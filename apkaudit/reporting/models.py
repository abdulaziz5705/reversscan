"""
Generated report artefacts.

A row per (scan, format). Three reasons it is a table rather than a file on disk
with a predictable name:

* **Checksum.** An audit report that gets emailed around should be verifiable;
  the SHA-256 of the exact bytes delivered is stored next to it.
* **Reuse.** WeasyPrint on a long report is slow enough to notice. `source_digest`
  captures the state the report was built from, so an unchanged scan serves the
  same file instead of rendering it again — and a scan that *has* changed (the AI
  pass finished, somebody triaged a finding) rebuilds automatically.
* **Provenance.** Who generated it and when, which is part of the audit trail the
  rest of this system keeps.

Files live under `REPORT_ROOT`, which is outside anything served: a report is
streamed by a view that checks access, never fetched by URL.
"""
from __future__ import annotations

import hashlib

from django.conf import settings
from django.db import models

from apkaudit.scans.models import Scan


class ReportFormat(models.TextChoices):
    HTML = "html", "HTML"
    PDF = "pdf", "PDF"
    SARIF = "sarif", "SARIF 2.1.0"
    JSON = "json", "JSON"


CONTENT_TYPES = {
    ReportFormat.HTML: "text/html; charset=utf-8",
    ReportFormat.PDF: "application/pdf",
    # SARIF's registered type; viewers key off it.
    ReportFormat.SARIF: "application/sarif+json",
    ReportFormat.JSON: "application/json",
}


class Report(models.Model):
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="reports")
    fmt = models.CharField(max_length=8, choices=ReportFormat.choices)
    relpath = models.CharField(max_length=255)          # relative to REPORT_ROOT
    sha256 = models.CharField(max_length=64)
    size_bytes = models.PositiveIntegerField(default=0)
    #: Digest of the scan state this file was built from; a mismatch means stale.
    source_digest = models.CharField(max_length=64)
    generated_at = models.DateTimeField(auto_now=True)
    generated_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                     on_delete=models.SET_NULL)

    class Meta:
        unique_together = [("scan", "fmt")]
        ordering = ["-generated_at"]

    def __str__(self) -> str:
        return f"{self.get_fmt_display()} report for scan #{self.scan_id}"

    @property
    def path(self):
        return settings.REPORT_ROOT / self.relpath

    @property
    def content_type(self) -> str:
        return CONTENT_TYPES.get(self.fmt, "application/octet-stream")

    @property
    def download_name(self) -> str:
        package = (self.scan.artifact.package_name or "apk").replace("/", "_")
        return f"amas-{package}-scan{self.scan_id}.{self.fmt}"

    def verify(self) -> bool:
        """
        Re-hash the file on disk and compare.

        Used before serving: a report whose bytes no longer match its recorded
        checksum is rebuilt rather than handed over, because a stored audit
        document that silently changed is worse than a slow one.
        """
        try:
            return hashlib.sha256(self.path.read_bytes()).hexdigest() == self.sha256
        except OSError:
            return False
