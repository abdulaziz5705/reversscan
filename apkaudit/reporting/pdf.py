"""
PDF rendering, via WeasyPrint over the same context the HTML report uses.

One template, one stylesheet, two outputs. The alternative — a separate PDF
layout — means two documents to keep in step and a defence where the printed
report says something the screen does not.

WeasyPrint needs Pango and HarfBuzz, which the container has and a Windows
development machine does not. So the import is lazy and the failure is explicit:
`PdfUnavailable` carries a message a user can act on, and the HTML report (with
its browser print path) stays available either way.
"""
from __future__ import annotations

import logging
from pathlib import Path

from django.conf import settings
from django.template.loader import render_to_string

from .html import report_context

log = logging.getLogger(__name__)

STATIC_DIR = Path(settings.BASE_DIR) / "static"


class PdfUnavailable(RuntimeError):
    """WeasyPrint and its native libraries are not installed here."""


def pdf_available() -> tuple[bool, str]:
    try:
        import weasyprint  # noqa: F401
    except Exception as exc:  # noqa: BLE001 — a missing native library raises OSError, not ImportError
        return False, f"{exc.__class__.__name__}: {exc}"
    return True, ""


def render_html(scan) -> str:
    """
    The standalone document the PDF is made from.

    Deliberately not the page template: that one extends `base.html`, which
    carries a navigation bar, a theme toggle and a web font loaded over the
    network. A print document has none of those, and the analysis container has
    no route to fetch a font anyway.
    """
    context = report_context(scan)
    context["print_css"] = (STATIC_DIR / "css" / "report-print.css").read_text(encoding="utf-8")
    return render_to_string("report/pdf.html", context)


def render_pdf(scan) -> bytes:
    """The report as PDF bytes. Raises PdfUnavailable when it cannot be built."""
    ok, why = pdf_available()
    if not ok:
        raise PdfUnavailable(
            "PDF generation needs WeasyPrint and its Pango/HarfBuzz libraries, which are "
            f"present in the Docker image and not in this environment ({why}). The HTML "
            "report is complete and prints to PDF from the browser."
        )
    from weasyprint import HTML

    html = render_html(scan)
    # base_url resolves the few relative references in the document (the logo is
    # inline SVG, so in practice nothing is fetched). No network is used: every
    # style is embedded by render_html above.
    document = HTML(string=html, base_url=str(STATIC_DIR))
    pdf = document.write_pdf()
    log.info("scan %s: rendered a %d-byte PDF report", scan.pk, len(pdf))
    return pdf
