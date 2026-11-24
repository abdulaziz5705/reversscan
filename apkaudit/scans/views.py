from django.http import JsonResponse
from django.shortcuts import get_object_or_404, render

from apkaudit.access import access_required
from apkaudit.findings.models import Finding
from apkaudit.findings.presentation import severity_distribution
from apkaudit.reporting.html import report_context

from .models import Scan

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@access_required
def scan_list(request):
    scans = Scan.objects.for_user(request.user).select_related("artifact")[:100]
    return render(request, "scans/list.html", {"scans": scans})


@access_required
def scan_detail(request, pk: int):
    scan = get_object_or_404(Scan.objects.for_user(request.user).select_related("artifact"), pk=pk)
    findings = Finding.objects.filter(scan=scan)
    sev = (request.GET.get("severity") or "").upper()
    if sev in SEVERITIES:
        findings = findings.filter(severity=sev)
    else:
        sev = ""
    show_fp = request.GET.get("fp") == "1"
    if not show_fp:
        findings = findings.visible()
    return render(request, "scans/detail.html", {
        "scan": scan,
        "engine_runs": scan.engine_runs.all(),
        "findings": findings,
        "severity_filter": sev,
        "severities": SEVERITIES,
        "show_fp": show_fp,
        "distribution": severity_distribution(scan.summary.get("by_severity", {})),
    })


@access_required
def scan_status(request, pk: int):
    """Lightweight JSON for the progress poller."""
    scan = get_object_or_404(Scan.objects.for_user(request.user), pk=pk)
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
        "error": scan.error,
    })


@access_required
def scan_report(request, pk: int):
    scan = get_object_or_404(Scan.objects.for_user(request.user).select_related("artifact"), pk=pk)
    return render(request, "report/report.html", report_context(scan))
