"""
Celery tasks.

One task per scan. AnalysisContext holds live androguard objects that cannot cross
a task boundary, so engines run sequentially in-process; failure isolation and
timing are per engine (Engine.run). Parallelism is across scans (worker concurrency).
"""
from __future__ import annotations

import logging
import shutil

import androguard
from celery import shared_task
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apkaudit.engines.config import EngineConfig
from apkaudit.engines.context import build_context
from apkaudit.engines.enums import EngineStatus
from apkaudit.engines.registry import ENGINE_ORDER, ENGINES
from apkaudit.engines.unpack.apk_loader import LoaderError
from apkaudit.engines.unpack.jadx_runner import jadx_available
from apkaudit.engines.unpack.safe_zip import UnsafeArchiveError
from apkaudit.findings.models import Finding

from .models import EngineRun, Scan, ScanStatus
from .services.correlate import build_finding_rows
from .services.scoring import risk_score, summarise

log = logging.getLogger(__name__)
RULE_PACK_VERSION = "2026.11.1"


@shared_task(bind=True, name="apkaudit.scans.tasks.run_scan", acks_late=True,
             soft_time_limit=3600, time_limit=3900, max_retries=0)
def run_scan(self, scan_id: int) -> dict:
    scan = Scan.objects.select_related("artifact").get(pk=scan_id)
    if scan.status not in {ScanStatus.QUEUED, ScanStatus.FAILED}:
        log.warning("scan %s in state %s — not re-running (idempotency)", scan_id, scan.status)
        return {"scan_id": scan_id, "skipped": True}

    cfg = EngineConfig.from_mapping(settings.ANALYSIS)
    scan.status = ScanStatus.RUNNING
    scan.started_at = timezone.now()
    scan.celery_task_id = self.request.id or scan.celery_task_id
    from apkaudit.rules.loader import pack_digest

    scan.tool_versions = {
        "androguard": getattr(androguard, "__version__", "?"),
        "jadx": "available" if jadx_available(cfg) else "unavailable",
        "rule_pack": RULE_PACK_VERSION,
        # The declarative E2 packs have their own content digest, so a report
        # states exactly which pattern rules produced its findings.
        "pattern_pack": pack_digest(),
    }
    scan.save(update_fields=["status", "started_at", "celery_task_id", "tool_versions"])

    workspace = scan.workspace
    try:
        ctx = build_context(scan.artifact.path, workspace, cfg, decompile=scan.decompile)
    except UnsafeArchiveError as exc:
        return _finish(scan, ScanStatus.REJECTED, f"[{exc.code}] {exc} (entry={exc.entry})")
    except LoaderError as exc:
        return _finish(scan, ScanStatus.FAILED, f"[LOADER] {exc}")
    except Exception as exc:  # noqa: BLE001
        log.exception("context build failed for scan %s", scan_id)
        return _finish(scan, ScanStatus.FAILED, f"[CONTEXT] {exc.__class__.__name__}: {exc}")

    scan.metadata = ctx.metadata.to_dict()
    scan.archive_report = {**scan.archive_report, "entry_count": ctx.archive.entry_count,
                           "native_libs": ctx.native_libs[:200], "dex_files": ctx.dex_names}
    if ctx.jadx:
        scan.tool_versions["jadx_run"] = {"status": ctx.jadx.status, "java_files": ctx.jadx.java_files,
                                          "duration_s": round(ctx.jadx.duration_s, 1)}
    scan.save(update_fields=["metadata", "archive_report", "tool_versions"])

    results = []
    flags = set(ctx.flags)
    for eid in ENGINE_ORDER:
        run = EngineRun.objects.get(scan=scan, engine_id=eid)
        run.status = EngineStatus.RUNNING.value
        run.started_at = timezone.now()
        run.save(update_fields=["status", "started_at"])

        res = ENGINES[eid]().run(ctx, cfg)
        results.append(res)
        flags |= res.flags

        run.status = res.status.value
        run.finished_at = timezone.now()
        run.duration_s = res.duration_s
        run.finding_count = len(res.findings)
        run.stats = res.stats
        run.flags = sorted(f.value for f in res.flags)
        run.error = res.error or ""
        run.save()

    rows = build_finding_rows(scan, results)
    with transaction.atomic():
        Finding.objects.filter(scan=scan).delete()      # idempotent re-run
        Finding.objects.bulk_create(rows, batch_size=500)
        saved = list(Finding.objects.filter(scan=scan))
        scan.summary = summarise(saved)
        scan.risk_score, scan.risk_grade = risk_score(saved)
        scan.envelope_flags = sorted(f.value for f in flags)
        scan.status = ScanStatus.COMPLETED
        scan.finished_at = timezone.now()
        scan.save()

    _cleanup_workspace(workspace, keep=scan.decompile)
    log.info("scan %s completed: %d findings, risk %s/%s", scan_id, len(saved), scan.risk_score, scan.risk_grade)

    # Triage runs as its own task on the `ai` queue: it is IO-bound and talks to
    # a provider, while this worker is CPU-bound and has no route off the box.
    # Queued after COMPLETED is written, so the scan is readable and the report
    # is correct whether or not the AI step ever runs.
    _queue_triage(scan_id)
    if scan.ai_audit:
        _queue_audit(scan_id)
    return {"scan_id": scan_id, "findings": len(saved), "risk": scan.risk_score}


def _ai_disabled() -> bool:
    return (getattr(settings, "AI_PROVIDER", "null") or "null").strip().lower() in {"null", "none", "off", ""}


def _queue_triage(scan_id: int) -> None:
    if _ai_disabled():
        return
    try:
        if getattr(settings, "CELERY_TASK_ALWAYS_EAGER", False):
            triage_findings.apply(args=[scan_id])
        else:
            triage_findings.apply_async(args=[scan_id], queue="ai")
    except Exception:  # noqa: BLE001 — a broker problem must not fail a finished scan
        log.exception("could not queue AI triage for scan %s", scan_id)


def _queue_audit(scan_id: int) -> None:
    if _ai_disabled():
        return
    try:
        if getattr(settings, "CELERY_TASK_ALWAYS_EAGER", False):
            ai_audit_scan.apply(args=[scan_id])
        else:
            ai_audit_scan.apply_async(args=[scan_id], queue="ai")
    except Exception:  # noqa: BLE001 — a broker problem must not fail a finished scan
        log.exception("could not queue AI audit for scan %s", scan_id)


@shared_task(bind=True, name="apkaudit.scans.tasks.triage_findings", acks_late=True,
             soft_time_limit=1800, time_limit=1920, max_retries=0)
def triage_findings(self, scan_id: int) -> dict:
    """
    Annotate a completed scan's findings with AI assessments.

    Deliberately not part of `run_scan`: the analysis worker has no network
    route, and a provider outage must not mark a finished analysis as failed.
    The scan is already COMPLETED when this runs, and stays COMPLETED whatever
    happens here.
    """
    from apkaudit.ai.triage import triage_scan

    scan = Scan.objects.filter(pk=scan_id).select_related("artifact").first()
    if scan is None:
        return {"scan_id": scan_id, "skipped": "no such scan"}
    if scan.status != ScanStatus.COMPLETED:
        return {"scan_id": scan_id, "skipped": f"scan is {scan.status}"}

    run = triage_scan(scan)
    # Suppression changes which findings count, so the score is recomputed from
    # what the report will actually show.
    if run.suppressed_count:
        visible = list(Finding.objects.filter(scan=scan).visible())
        scan.summary = summarise(visible)
        scan.risk_score, scan.risk_grade = risk_score(visible)
        scan.save(update_fields=["summary", "risk_score", "risk_grade"])
    return {"scan_id": scan_id, "status": run.status, "assessed": run.assessed_count,
            "suppressed": run.suppressed_count, "tokens": run.total_tokens}


@shared_task(bind=True, name="apkaudit.scans.tasks.ai_audit_scan", acks_late=True,
             soft_time_limit=1800, time_limit=1920, max_retries=0)
def ai_audit_scan(self, scan_id: int) -> dict:
    """
    The AI audit pass: the model reads the decompiled code against the 60-rule
    catalogue and proposes its own findings. Advisory and separate — it never
    changes the deterministic findings or the risk score. Like triage, it runs on
    the `ai` queue after the scan is COMPLETED and never fails a finished scan.
    """
    from apkaudit.ai.audit import run_audit

    scan = Scan.objects.filter(pk=scan_id).select_related("artifact").first()
    if scan is None:
        return {"scan_id": scan_id, "skipped": "no such scan"}
    if scan.status != ScanStatus.COMPLETED:
        return {"scan_id": scan_id, "skipped": f"scan is {scan.status}"}

    audit = run_audit(scan)
    return {"scan_id": scan_id, "status": audit.status, "findings": len(audit.findings),
            "tokens": audit.total_tokens}


def _finish(scan: Scan, status: str, error: str) -> dict:
    scan.status = status
    scan.error = error[:4000]
    scan.finished_at = timezone.now()
    scan.save(update_fields=["status", "error", "finished_at"])
    EngineRun.objects.filter(scan=scan, status="PENDING").update(status="SKIPPED")
    _cleanup_workspace(scan.workspace, keep=False)
    return {"scan_id": scan.pk, "status": status, "error": error}


def _cleanup_workspace(workspace, *, keep: bool) -> None:
    """
    Remove the workspace unless its JADX output is still needed for evidence.

    Retained workspaces are not kept forever: `manage.py prune_workspaces` applies
    the retention policy. Without that, every decompiled scan leaks a few hundred
    megabytes onto the volume permanently.
    """
    if not workspace.exists():
        return
    if keep:
        # Everything except the decompiled sources is scratch.
        for entry in workspace.iterdir():
            if entry.name == "jadx":
                continue
            if entry.is_dir():
                shutil.rmtree(entry, ignore_errors=True)
            else:
                entry.unlink(missing_ok=True)
        return
    shutil.rmtree(workspace, ignore_errors=True)
