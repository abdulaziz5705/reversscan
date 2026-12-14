from __future__ import annotations

from django.conf import settings
from django.db import models

from apkaudit.projects.models import Artifact, OwnedQuerySet


class ScanStatus(models.TextChoices):
    QUEUED = "QUEUED", "Navbatda"
    RUNNING = "RUNNING", "Tahlil qilinmoqda"
    COMPLETED = "COMPLETED", "Tugallangan"
    FAILED = "FAILED", "Xato bilan tugadi"
    REJECTED = "REJECTED", "Rad etildi (xavfli fayl)"


class Scan(models.Model):
    """One analysis run of one artifact. Stores a full configuration snapshot so
    any report is reproducible later."""
    artifact = models.ForeignKey(Artifact, on_delete=models.CASCADE, related_name="scans")
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="scans")
    status = models.CharField(max_length=12, choices=ScanStatus.choices, default=ScanStatus.QUEUED, db_index=True)

    decompile = models.BooleanField(default=True)
    # Opt-in AI audit: the model reads the decompiled code against the 60-rule
    # catalogue. Forces decompile on, since it has nothing to read otherwise.
    ai_audit = models.BooleanField(default=False)
    config_snapshot = models.JSONField(default=dict)       # EngineConfig + engine list + versions
    tool_versions = models.JSONField(default=dict)         # androguard, jadx, rule pack
    envelope_flags = models.JSONField(default=list)        # EnvelopeFlag values
    archive_report = models.JSONField(default=dict)
    metadata = models.JSONField(default=dict)              # ApkMetadata
    summary = models.JSONField(default=dict)               # counts by severity/engine/masvs
    risk_score = models.PositiveSmallIntegerField(default=0)
    risk_grade = models.CharField(max_length=1, blank=True)

    celery_task_id = models.CharField(max_length=64, blank=True)
    error = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    objects = OwnedQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["owner", "-created_at"])]

    def __str__(self) -> str:
        return f"Scan #{self.pk} {self.artifact.package_name} [{self.status}]"

    @property
    def workspace(self):
        return settings.WORKSPACE_ROOT / str(self.pk)

    @property
    def duration_s(self) -> float | None:
        if self.started_at and self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None

    @property
    def is_terminal(self) -> bool:
        return self.status in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.REJECTED}


class EngineRun(models.Model):
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="engine_runs")
    engine_id = models.CharField(max_length=32)
    name = models.CharField(max_length=80, blank=True)
    status = models.CharField(max_length=12, default="PENDING")
    order = models.PositiveSmallIntegerField(default=0)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_s = models.FloatField(null=True, blank=True)
    finding_count = models.PositiveIntegerField(default=0)
    stats = models.JSONField(default=dict)
    flags = models.JSONField(default=list)
    error = models.TextField(blank=True)

    class Meta:
        unique_together = [("scan", "engine_id")]
        ordering = ["order"]

    def __str__(self) -> str:
        return f"{self.engine_id} [{self.status}]"


class AuditEvent(models.Model):
    """Who did what to sensitive data: secret reveals, triage changes, deletions."""
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    action = models.CharField(max_length=40, db_index=True)
    target_type = models.CharField(max_length=40)
    target_id = models.CharField(max_length=40)
    detail = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
