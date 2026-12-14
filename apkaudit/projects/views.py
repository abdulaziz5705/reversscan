import logging

from django.conf import settings
from django.contrib import messages
from django.shortcuts import redirect, render

from apkaudit import i18n
from apkaudit.access import access_required, acting_user
from apkaudit.engines.registry import ENGINE_ORDER, ENGINES
from apkaudit.scans.models import Scan
from apkaudit.scans.services.orchestrator import start_scan

from .forms import UploadForm
from .services.intake import IntakeError, ingest_upload

log = logging.getLogger(__name__)



@access_required
def home(request):
    """The upload form, with the most recent analyses underneath it."""
    user = acting_user(request)
    if request.method == "POST":
        form = UploadForm(request.POST, request.FILES, user=user)
        if form.is_valid():
            cd = form.cleaned_data
            try:
                result = ingest_upload(
                    user=user,
                    uploaded_file=cd["apk"],
                    authorisation_basis=cd.get("authorisation_basis") or "RESEARCH",
                    authorisation_note=cd.get("authorisation_note") or "",
                    project=cd.get("project"),
                )
            except IntakeError as exc:
                log.info("upload rejected (%s): %s", exc.code, exc)
                form.add_error("apk", _intake_message(exc))
            else:
                ai_audit = cd.get("ai_audit", False)
                # The AI audit reads decompiled source, so it implies decompile.
                decompile = cd["decompile"] or ai_audit
                scan = start_scan(result.artifact, user, decompile=decompile,
                                  ai_audit=ai_audit, archive_report=result.archive_report)
                messages.success(request, f"{result.artifact.label} tahlil qilinmoqda.")
                return redirect("scans:detail", pk=scan.pk)
    else:
        form = UploadForm(user=user)

    recent = Scan.objects.for_user(request.user).select_related("artifact")[:8]
    engines = [{"id": eid, "name": i18n.engine_name(eid, ENGINES[eid].name),
                "rules": len(ENGINES[eid].rules),
                "summary": i18n.engine_summary(eid)} for eid in ENGINE_ORDER]
    return render(request, "home.html", {
        "form": form,
        "recent": recent,
        "engines": engines,
        "rule_total": sum(e["rules"] for e in engines),
        "max_upload_mb": settings.MAX_UPLOAD_MB,
    })


def _intake_message(exc: IntakeError) -> str:
    """Say what was wrong with the file and what to do, not just the error code."""
    friendly = {
        "NOT_APK": "Faqat Android APK fayllarini (.apk) yuklash mumkin. Word, PDF yoki "
                   "boshqa turdagi fayllar qabul qilinmaydi.",
        "TOO_LARGE": f"Fayl juda katta. Yuklash chegarasi — {settings.MAX_UPLOAD_MB} MB.",
        "NOT_ZIP": "Bu APK emas. Android paketlari ZIP arxiv boʻladi, bu fayl esa arxiv emas.",
        "NO_MANIFEST": "Arxivda AndroidManifest.xml yoʻq, demak bu Android paketi emas.",
        "UNPARSEABLE": "Paketni oʻqib boʻlmadi. U buzilgan yoki ataylab notoʻgʻri tuzilgan boʻlishi mumkin.",
        "NO_AUTHORISATION": "Ilovani nima asosda tahlil qilayotganingizni tanlang.",
    }
    if exc.code.startswith("UNSAFE_ARCHIVE_"):
        return ("Arxiv rad etildi: ochilganda u ajratilgan papkadan chiqib ketishi yoki diskni "
                f"toʻldirib yuborishi mumkin ({exc.code.removeprefix('UNSAFE_ARCHIVE_').lower()}). "
                "Android vositalari bilan yigʻilgan paketlar bunday boʻlmaydi.")
    return friendly.get(exc.code, str(exc))
