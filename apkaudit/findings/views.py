import logging

from django.contrib import messages
from django.core.exceptions import ObjectDoesNotExist
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from apkaudit.access import access_required, acting_user, can_reveal_secrets
from apkaudit.scans.models import AuditEvent

from .models import Finding, TriageState
from .presentation import evidence_trail
from .services.reveal import RevealError, reveal_secret

log = logging.getLogger(__name__)


@access_required
def finding_detail(request, pk: int):
    finding = get_object_or_404(
        Finding.objects.for_user(request.user).select_related("scan", "scan__artifact", "ai_triage"), pk=pk)
    revealable = _is_revealable(finding)
    return render(request, "findings/detail.html", {
        "finding": finding,
        "states": TriageState.choices,
        "trail": evidence_trail(finding),
        "revealable": revealable,
        "reveal_allowed": revealable and can_reveal_secrets(request),
        "revealed": request.session.pop(f"revealed_{pk}", None),
        "assessment": _assessment(finding),
    })


def _assessment(finding):
    try:
        return finding.ai_triage
    except ObjectDoesNotExist:
        return None


@access_required
@require_POST
def finding_ai_feedback(request, pk: int):
    """
    Record a human verdict on the machine verdict.

    This is the measurement the evaluation chapter depends on. Agreement rates
    are easy to collect and flattering; the number that matters is how often the
    AI called a real finding false, and it can only be computed if a reader's
    disagreement is written down at the moment they notice it.
    """
    from apkaudit.ai.models import AIFeedback

    finding = get_object_or_404(
        Finding.objects.for_user(request.user).select_related("ai_triage"), pk=pk)
    assessment = _assessment(finding)
    if assessment is None:
        messages.error(request, "Bu topilma uchun AI bahosi yoʻq.")
        return redirect("findings:detail", pk=pk)

    agreement = request.POST.get("agreement")
    if agreement not in AIFeedback.Agreement.values:
        messages.error(request, "Roʻyxatdagi javoblardan birini tanlang.")
        return redirect("findings:detail", pk=pk)

    actor = acting_user(request)
    AIFeedback.objects.create(
        triage=assessment, agreement=agreement,
        human_verdict=(request.POST.get("human_verdict") or "")[:16],
        note=(request.POST.get("note") or "")[:2000], actor=actor,
    )
    AuditEvent.objects.create(
        actor=actor, action="AI_FEEDBACK", target_type="finding", target_id=str(pk),
        detail={"agreement": agreement, "ai_verdict": assessment.verdict,
                "rule_id": finding.rule_id},
    )
    messages.success(request, "Fikringiz saqlandi. Rahmat — bu baholash aniqligini oʻlchashga kerak.")
    return redirect("findings:detail", pk=pk)


def _is_revealable(finding) -> bool:
    return any(
        {"file", "offset", "length", "secret_sha256"} <= (ev.get("detail") or {}).keys()
        for ev in finding.evidence or []
    )


@access_required
@require_POST
def finding_reveal(request, pk: int):
    """
    Return the plaintext secret for one finding, and record who asked.

    The value is not stored in the database; it is read back from the artifact
    each time. Every reveal is an AuditEvent — including refusals and failures,
    because an attempt is as worth recording as a success.
    """
    finding = get_object_or_404(
        Finding.objects.for_user(request.user).select_related("scan", "scan__artifact"), pk=pk)
    actor = acting_user(request)

    if not can_reveal_secrets(request):
        AuditEvent.objects.create(
            actor=actor, action="SECRET_REVEAL_REFUSED", target_type="finding",
            target_id=str(pk), detail={"rule_id": finding.rule_id, "reason": "public instance"},
        )
        messages.error(request, "Bu ochiq saytda maxfiy qiymatlarni koʻrsatish oʻchirilgan.")
        return redirect("findings:detail", pk=pk)

    try:
        secret = reveal_secret(finding)
    except RevealError as exc:
        AuditEvent.objects.create(
            actor=actor, action="SECRET_REVEAL_FAILED", target_type="finding",
            target_id=str(pk), detail={"code": exc.code, "rule_id": finding.rule_id},
        )
        messages.error(request, f"Qiymatni koʻrsatib boʻlmadi: {exc}")
        return redirect("findings:detail", pk=pk)

    AuditEvent.objects.create(
        actor=actor, action="SECRET_REVEALED", target_type="finding", target_id=str(pk),
        detail={
            "rule_id": finding.rule_id,
            "file": secret.file,
            "offset": secret.offset,
            "secret_sha256": secret.digest,   # the digest, never the value
            "scan_id": finding.scan_id,
        },
    )
    log.info("secret revealed: finding=%s actor=%s digest=%s", pk, actor, secret.digest[:16])
    # Carried in the session for one render so the value never appears in a URL,
    # a cached template context, or the server log.
    request.session[f"revealed_{pk}"] = secret.value
    messages.warning(request, "Qiymat koʻrsatildi. Bu audit jurnaliga yozib qoʻyildi.")
    return redirect("findings:detail", pk=pk)


@access_required
@require_POST
def finding_triage(request, pk: int):
    finding = get_object_or_404(Finding.objects.for_user(request.user), pk=pk)
    state = request.POST.get("triage_state")
    if state not in TriageState.values:
        messages.error(request, "Roʻyxatdagi holatlardan birini tanlang.")
        return redirect("findings:detail", pk=pk)
    before = finding.triage_state
    actor = acting_user(request)
    finding.triage_state = state
    finding.triage_note = request.POST.get("triage_note", "")[:2000]
    finding.triaged_by = actor
    finding.triaged_at = timezone.now()
    finding.save(update_fields=["triage_state", "triage_note", "triaged_by", "triaged_at"])
    AuditEvent.objects.create(actor=actor, action="FINDING_TRIAGE", target_type="finding",
                              target_id=str(pk), detail={"from": before, "to": state})
    messages.success(request, f"Holat saqlandi: {finding.get_triage_state_display().lower()}.")
    return redirect("findings:detail", pk=pk)
