"""
The triage pass: select, ask, validate, store.

Nothing in here can change a finding's severity, its evidence or its standards
mapping. The only writes to `Finding` are two denormalised columns that exist so
the list page can filter without a join — `ai_verdict` for display and
`ai_suppressed` for the default view — and both are derived from the assessment
row, never from the model's say-so about how bad something is.

Failure is a first-class path. No key, no network, a malformed answer, a budget
exhausted mid-run: each one is recorded on the run and leaves every finding with
its deterministic rule text intact.
"""
from __future__ import annotations

import logging

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apkaudit.findings.models import Finding

from . import cache
from . import payload as payload_mod
from .budget import TriageBudget, estimate_tokens, select_findings
from .guardrails import ResponseRejected, parse_response
from .models import AIFeedback, AITriage, AITriageRun, RunStatus  # noqa: F401 — AIFeedback for admin import
from .providers import Provider, ProviderError, provider_chain
from .schemas import PROMPT_VERSION, Verdict

log = logging.getLogger(__name__)

#: A verdict is only acted on above this confidence. Below it, the assessment is
#: shown and nothing is hidden.
SUPPRESSION_CONFIDENCE = 0.8


def should_suppress(finding, response) -> bool:
    """
    Whether a verdict hides a finding from the default view.

    Three conditions, all required: the verdict is an unambiguous FALSE_POSITIVE,
    the model is confident, and the finding is not CRITICAL. The CRITICAL floor is
    the important one — the failure mode that matters in an audit tool is a real
    critical issue talked away by a confident wrong answer, and no amount of model
    confidence is worth that. Suppressed findings are listed in the report's
    appendix with their reasoning, so nothing disappears quietly.
    """
    return (
        response.verdict == Verdict.FALSE_POSITIVE
        and response.verdict_confidence >= SUPPRESSION_CONFIDENCE
        and getattr(finding, "severity", "") != "CRITICAL"
        and response.evidence_sufficient
    )


def _settings_budget() -> TriageBudget:
    return TriageBudget.from_mapping(getattr(settings, "AI_TRIAGE", None))


def pick_provider(provider_name: str, **kwargs) -> tuple[Provider, str]:
    """
    The first usable provider in the chain, and why the earlier ones were skipped.

    The reason string is kept even on success: a report that says "ran on the
    local model because ANTHROPIC_API_KEY is not set" is useful, and a silent
    downgrade is how a benchmark ends up comparing the wrong things.
    """
    reasons: list[str] = []
    for provider in provider_chain(provider_name, **kwargs):
        ok, why = provider.available()
        if ok:
            return provider, "; ".join(reasons)
        reasons.append(f"{provider.provider_id}: {why}")
    # provider_chain always ends in NullProvider, so this is unreachable in
    # practice; returning it keeps the signature honest rather than raising.
    from .providers import NullProvider

    return NullProvider(), "; ".join(reasons)


@transaction.atomic
def _save_assessment(run: AITriageRun, finding: Finding, response, *, provider: str, model: str,
                     key: str, cached: bool, input_tokens: int, output_tokens: int,
                     injection_flags: list[str]) -> AITriage:
    suppressed = should_suppress(finding, response)
    triage, _ = AITriage.objects.update_or_create(
        finding=finding,
        defaults={
            **response.to_row(),
            "run": run,
            "provider": provider[:24],
            "model_id": model[:80],
            "prompt_version": PROMPT_VERSION,
            "cache_key": key,
            "served_from_cache": cached,
            "input_tokens": max(0, input_tokens),
            "output_tokens": max(0, output_tokens),
            "suppressed": suppressed,
            "injection_suspected": bool(injection_flags),
            "injection_flags": injection_flags,
        },
    )
    Finding.objects.filter(pk=finding.pk).update(
        ai_verdict=response.verdict.value, ai_suppressed=suppressed)
    finding.ai_verdict = response.verdict.value
    finding.ai_suppressed = suppressed
    return triage


def triage_scan(scan, *, provider_name: str | None = None, budget: TriageBudget | None = None,
                provider: Provider | None = None) -> AITriageRun:
    """
    Assess the findings of one scan. Always returns a run row; never raises.

    `provider` is injectable so the tests can drive the whole path — selection,
    cache, validation, suppression — with a stub instead of a network call.
    """
    budget = budget or _settings_budget()
    requested = provider_name or getattr(settings, "AI_PROVIDER", "null") or "null"

    run, _ = AITriageRun.objects.update_or_create(
        scan=scan,
        defaults={"status": RunStatus.DISABLED, "provider_requested": requested[:24],
                  "prompt_version": PROMPT_VERSION, "budget": budget.to_dict(),
                  "started_at": timezone.now(), "finished_at": None, "error": "",
                  "degradation_reason": "", "input_tokens": 0, "output_tokens": 0,
                  "assessed_count": 0, "cached_count": 0, "rejected_count": 0,
                  "failed_count": 0, "suppressed_count": 0, "injection_count": 0},
    )

    degradation = ""
    if provider is None:
        provider, degradation = pick_provider(requested)
    run.provider_used = provider.provider_id[:24]
    run.model_id = (provider.model or "")[:80]
    run.degradation_reason = degradation[:2000]

    all_findings = list(Finding.objects.filter(scan=scan))
    selected = select_findings(all_findings, budget)
    run.eligible_count = len(all_findings)
    run.selected_count = len(selected)

    if provider.is_null:
        run.status = RunStatus.DISABLED
        run.selected_count = 0
        run.finished_at = timezone.now()
        run.save()
        log.info("scan %s: AI triage disabled (%s)", scan.pk, degradation or "no provider")
        return run

    system = cache.prompt_text("system.v1.md")
    task = cache.prompt_text("triage.v1.md")
    spent = 0
    stopped_on_budget = False

    for finding in selected:
        structured = payload_mod.build_payload(finding, scan=scan)
        key = cache.cache_key(structured, provider=provider.provider_id, model=provider.model)
        flags = structured.get("injection_flags") or []
        if flags:
            run.injection_count += 1

        hit = cache.lookup(key)
        if hit is not None:
            response, meta = hit
            _save_assessment(run, finding, response, provider=provider.provider_id,
                             model=meta.get("model") or provider.model, key=key, cached=True,
                             input_tokens=0, output_tokens=0, injection_flags=flags)
            run.cached_count += 1
            run.assessed_count += 1
            if should_suppress(finding, response):
                run.suppressed_count += 1
            continue

        user = payload_mod.render_user_message(structured, task=task)
        projected = spent + estimate_tokens(system) + estimate_tokens(user) + budget.max_output_tokens
        if projected > budget.max_tokens:
            stopped_on_budget = True
            log.info("scan %s: AI triage stopped at the token budget after %d findings",
                     scan.pk, run.assessed_count)
            break

        try:
            reply = provider.assess(system, user, max_tokens=budget.max_output_tokens)
        except ProviderError as exc:
            run.failed_count += 1
            if not run.error:
                run.error = str(exc)[:2000]
            log.warning("scan %s finding %s: provider failed: %s", scan.pk, finding.pk, exc)
            continue

        spent += (reply.input_tokens + reply.output_tokens) or (
            estimate_tokens(system) + estimate_tokens(user) + estimate_tokens(reply.text))
        run.input_tokens += reply.input_tokens
        run.output_tokens += reply.output_tokens

        try:
            response = parse_response(reply.text)
        except ResponseRejected as exc:
            run.rejected_count += 1
            if not run.error:
                run.error = f"schema: {exc}"[:2000]
            log.warning("scan %s finding %s: response rejected: %s", scan.pk, finding.pk, exc)
            continue

        cache.store(key, response, rule_id=finding.rule_id, provider=provider.provider_id,
                    model=reply.model or provider.model,
                    input_tokens=reply.input_tokens, output_tokens=reply.output_tokens)
        _save_assessment(run, finding, response, provider=provider.provider_id,
                         model=reply.model or provider.model, key=key, cached=False,
                         input_tokens=reply.input_tokens, output_tokens=reply.output_tokens,
                         injection_flags=flags)
        run.assessed_count += 1
        if should_suppress(finding, response):
            run.suppressed_count += 1

    if run.assessed_count == 0 and (run.failed_count or run.rejected_count):
        run.status = RunStatus.FAILED
    elif stopped_on_budget or run.failed_count or run.rejected_count:
        run.status = RunStatus.PARTIAL
    elif provider.provider_id != requested.strip().lower():
        run.status = RunStatus.DEGRADED
    else:
        run.status = RunStatus.SUCCEEDED

    run.finished_at = timezone.now()
    run.save()
    _record_audit(scan, run)
    log.info("scan %s: AI triage %s — %d assessed (%d cached), %d suppressed, %d tokens",
             scan.pk, run.status, run.assessed_count, run.cached_count,
             run.suppressed_count, run.total_tokens)
    return run


def _record_audit(scan, run: AITriageRun) -> None:
    """One audit row per run. Suppression is an action on a report; it is logged."""
    from apkaudit.scans.models import AuditEvent

    AuditEvent.objects.create(
        actor=scan.owner, action="AI_TRIAGE", target_type="scan", target_id=str(scan.pk),
        detail={"status": run.status, "provider": run.provider_used, "model": run.model_id,
                "prompt_version": run.prompt_version, "assessed": run.assessed_count,
                "cached": run.cached_count, "suppressed": run.suppressed_count,
                "rejected": run.rejected_count, "failed": run.failed_count,
                "injection_suspected": run.injection_count, "tokens": run.total_tokens},
    )
