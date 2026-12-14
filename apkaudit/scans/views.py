import logging

from django.conf import settings
from django.core.exceptions import ObjectDoesNotExist
from django.db.models import Count, Q
from django.http import FileResponse, Http404, HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404, render

from apkaudit.access import access_required, acting_user
from apkaudit.ai.schemas import VERDICTS
from apkaudit.findings.models import Finding
from apkaudit.findings.presentation import severity_distribution
from apkaudit.reporting.html import report_context
from apkaudit.reporting.models import ReportFormat
from apkaudit.reporting.pdf import PdfUnavailable
from apkaudit.reporting.store import get_or_build

from .models import Scan, ScanStatus

log = logging.getLogger(__name__)
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@access_required
def scan_list(request):
    scans = Scan.objects.for_user(request.user).select_related("artifact")[:100]
    return render(request, "scans/list.html", {"scans": scans})


@access_required
def scan_detail(request, pk: int):
    scan = get_object_or_404(Scan.objects.for_user(request.user).select_related("artifact"), pk=pk)
    findings = Finding.objects.filter(scan=scan).with_ai()
    sev = (request.GET.get("severity") or "").upper()
    if sev in SEVERITIES:
        findings = findings.filter(severity=sev)
    else:
        sev = ""
    verdict = (request.GET.get("verdict") or "").upper()
    if verdict in VERDICTS:
        findings = findings.filter(ai_verdict=verdict)
    else:
        verdict = ""
    category = (request.GET.get("category") or "").upper()
    if category:
        findings = findings.filter(data_category=category)
    show_fp = request.GET.get("fp") == "1"
    if not show_fp:
        findings = findings.visible()
    return render(request, "scans/detail.html", {
        "scan": scan,
        "engine_runs": scan.engine_runs.all(),
        "findings": findings,
        "severity_filter": sev,
        "severities": SEVERITIES,
        "verdict_filter": verdict,
        "category_filter": category,
        "verdict_facets": _verdict_facets(scan),
        "category_facets": _category_facets(scan),
        "ai_run": _ai_run(scan),
        "ai_audit": _ai_audit(scan),
        "ai_pending": _ai_pending(scan),
        "comparable": _comparable_scan(scan, request.user),
        "show_fp": show_fp,
        "distribution": severity_distribution(scan.summary.get("by_severity", {})),
    })


def _ai_run(scan):
    """The triage run, or None when the layer never ran for this scan."""
    try:
        return scan.ai_run
    except ObjectDoesNotExist:
        return None


def _ai_audit(scan):
    """The AI audit run object, or None when it was never requested for this scan."""
    try:
        return scan.ai_audit_run
    except ObjectDoesNotExist:
        return None


def _comparable_scan(scan, user):
    """
    The most recent earlier completed scan of the same package, or None.

    This is what makes the diff discoverable without a project-management UI: on
    a second submission of an app, the detail page offers to compare against the
    previous one. Matched on package name — the same app, a different build.
    """
    if scan.status != ScanStatus.COMPLETED or not scan.artifact.package_name:
        return None
    # "Earlier" is ordered by (created_at, pk), not created_at alone: two scans
    # created in the same request — or the same fast test — share an auto_now_add
    # timestamp to the microsecond, and a strict created_at < would then exclude
    # the one that is genuinely the previous scan. The pk tie-break makes it
    # deterministic regardless of timestamp resolution.
    return (Scan.objects.for_user(user)
            .filter(artifact__package_name=scan.artifact.package_name, status=ScanStatus.COMPLETED)
            .filter(Q(created_at__lt=scan.created_at)
                    | Q(created_at=scan.created_at, pk__lt=scan.pk))
            .select_related("artifact")
            .order_by("-created_at", "-pk")
            .first())


def _ai_pending(scan) -> bool:
    """
    True while triage is configured, the scan is finished, and no run has
    reported yet — the window in which the page should keep polling instead of
    settling on a view that is about to gain a column.
    """
    if scan.status != ScanStatus.COMPLETED:
        return False
    ai_on = (getattr(settings, "AI_PROVIDER", "null") or "null").strip().lower() not in {
        "null", "none", "off", "disabled", ""}
    if not ai_on:
        return False
    triage_pending = _ai_run(scan) is None
    audit_pending = scan.ai_audit and _ai_audit(scan) is None
    return triage_pending or audit_pending


def _verdict_facets(scan) -> list[dict]:
    """Counts per AI verdict, in verdict order, omitting the empty ones."""
    counts = dict(
        Finding.objects.filter(scan=scan).exclude(ai_verdict="")
        .values_list("ai_verdict").annotate(n=Count("id"))
    )
    return [{"value": v, "count": counts[v]} for v in VERDICTS if counts.get(v)]


def _category_facets(scan) -> list[dict]:
    counts = dict(
        Finding.objects.filter(scan=scan).exclude(data_category="")
        .values_list("data_category").annotate(n=Count("id"))
    )
    return [{"value": c, "count": n} for c, n in sorted(counts.items(), key=lambda kv: -kv[1])]


@access_required
def scan_status(request, pk: int):
    """Lightweight JSON for the progress poller."""
    scan = get_object_or_404(Scan.objects.for_user(request.user), pk=pk)
    run = _ai_run(scan)
    return JsonResponse({
        "status": scan.status,
        "terminal": scan.is_terminal,
        "risk_score": scan.risk_score,
        "risk_grade": scan.risk_grade,
        "engines": [
            {"id": r.engine_id, "name": r.name, "status": r.status,
             "findings": r.finding_count, "duration": r.duration_s}
            for r in scan.engine_runs.all()
        ],
        # The AI pass runs after the scan is already COMPLETED, on its own queue,
        # so the page keeps polling for it rather than reloading into a half-filled
        # view. `pending` is true while triage is configured but has not reported.
        "ai": {
            "status": run.status if run else "PENDING",
            "assessed": run.assessed_count if run else 0,
            "suppressed": run.suppressed_count if run else 0,
            "pending": run is None,
        },
        "error": scan.error,
    })


@access_required
def scan_report(request, pk: int):
    scan = get_object_or_404(Scan.objects.for_user(request.user).select_related("artifact"), pk=pk)
    return render(request, "report/report.html", report_context(scan))


@access_required
def scan_compare(request, base_pk: int, head_pk: int):
    """
    Compare two completed scans by finding fingerprint: fixed, introduced, still
    open. Both must be visible to the requester, so a comparison cannot leak a
    finding from a scan the user could not otherwise see.
    """
    from .services.diff import diff_scans

    base = get_object_or_404(Scan.objects.for_user(request.user).select_related("artifact"), pk=base_pk)
    head = get_object_or_404(Scan.objects.for_user(request.user).select_related("artifact"), pk=head_pk)
    diff = diff_scans(base, head)
    return render(request, "scans/compare.html", {
        "base": base, "head": head, "diff": diff, "summary": diff.summary(),
    })


@access_required
def scan_report_file(request, pk: int, fmt: str):
    """
    Download the report as a file: PDF, standalone HTML, SARIF or JSON.

    Served by this view rather than from a static path because report files live
    under VAR_DIR, outside anything the web server exposes — the same rule that
    keeps uploaded APKs unreachable. Access is checked here, the bytes are
    streamed, and the checksum is published in a header so a recipient can verify
    the document they were sent.
    """
    scan = get_object_or_404(Scan.objects.for_user(request.user).select_related("artifact"), pk=pk)
    if fmt not in ReportFormat.values:
        raise Http404("unknown report format")
    if not scan.is_terminal:
        return HttpResponseBadRequest("Tahlil tugamagan — hisobot hali tayyor emas.")

    try:
        report = get_or_build(scan, fmt, actor=acting_user(request))
    except PdfUnavailable as exc:
        log.warning("PDF unavailable for scan %s: %s", pk, exc)
        # 503, not 500: the request was fine and the same request will work in a
        # correctly provisioned environment.
        return render(request, "report/unavailable.html",
                      {"scan": scan, "reason": str(exc)}, status=503)

    response = FileResponse(report.path.open("rb"), content_type=report.content_type,
                            as_attachment=True, filename=report.download_name)
    response["X-Report-SHA256"] = report.sha256
    response["Content-Length"] = str(report.size_bytes)
    return response
