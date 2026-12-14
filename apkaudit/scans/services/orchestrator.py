"""Create a Scan, snapshot its configuration, and dispatch the analysis task."""
from __future__ import annotations

from django.conf import settings
from django.db import transaction

from apkaudit.engines.registry import ENGINE_ORDER, ENGINES

from ..models import EngineRun, Scan, ScanStatus


def start_scan(artifact, user, *, decompile: bool = True, ai_audit: bool = False,
               archive_report: dict | None = None) -> Scan:
    with transaction.atomic():
        scan = Scan.objects.create(
            artifact=artifact,
            owner=user,
            decompile=decompile,
            ai_audit=ai_audit,
            status=ScanStatus.QUEUED,
            config_snapshot={
                "analysis": _jsonable(settings.ANALYSIS),
                "engines": ENGINE_ORDER,
                "decompile": decompile,
                "ai_audit": ai_audit,
            },
            archive_report=archive_report or {},
        )
        EngineRun.objects.bulk_create([
            EngineRun(scan=scan, engine_id=eid, name=ENGINES[eid].name, order=i)
            for i, eid in enumerate(ENGINE_ORDER)
        ])
        if getattr(settings, "CELERY_TASK_ALWAYS_EAGER", False):
            _dispatch(scan.pk)            # tests: on_commit never fires inside a test transaction
        else:
            transaction.on_commit(lambda: _dispatch(scan.pk))
    return scan


def _dispatch(scan_id: int) -> None:
    from ..tasks import run_scan

    result = run_scan.apply_async(args=[scan_id], queue="analysis")
    Scan.objects.filter(pk=scan_id).update(celery_task_id=result.id or "")


def _jsonable(obj):
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)
