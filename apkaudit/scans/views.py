from django.conf import settings
from django.core.exceptions import ObjectDoesNotExist
from django.db.models import Count
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, render

from apkaudit.access import access_required
from apkaudit.ai.schemas import VERDICTS
from apkaudit.findings.models import Finding
from apkaudit.findings.presentation import severity_distribution
from apkaudit.reporting.html import report_context

from .models import Scan, ScanStatus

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
        "ai_pending": _ai_pending(scan),
        "show_fp": show_fp,
        "distribution": severity_distribution(scan.summary.get("by_severity", {})),
    })


def _ai_run(scan):
    """The triage run, or None when the layer never ran for this scan."""
    try:
        return scan.ai_run
    except ObjectDoesNotExist:
        return None


def _ai_pending(scan) -> bool:
    """
    True while triage is configured, the scan is finished, and no run has
    reported yet — the window in which the page should keep polling instead of
    settling on a view that is about to gain a column.
    """
    if scan.status != ScanStatus.COMPLETED or _ai_run(scan) is not None:
        return False
    return (getattr(settings, "AI_PROVIDER", "null") or "null").strip().lower() not in {
        "null", "none", "off", "disabled", ""}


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
