from __future__ import annotations

from django.conf import settings
from django.db import models

from apkaudit.scans.models import Scan


class TriageState(models.TextChoices):
    OPEN = "OPEN", "Koʻrib chiqilmagan"
    CONFIRMED = "CONFIRMED", "Tasdiqlangan"
    FALSE_POSITIVE = "FALSE_POSITIVE", "Soxta topilma"
    ACCEPTED_RISK = "ACCEPTED_RISK", "Xavf qabul qilingan"
    FIXED = "FIXED", "Tuzatilgan"


class FindingQuerySet(models.QuerySet):
    def for_user(self, user):
        from apkaudit.access import open_access
        if open_access() or (user is not None and user.is_superuser):
            return self
        if user is None or not user.is_authenticated:
            return self.none()
        return self.filter(scan__owner=user)

    def visible(self):
        """
        What the default view shows.

        Two ways a finding leaves it, both reversible and neither a deletion: a
        human marked it a false positive, or the AI layer suppressed it (only on
        a confident FALSE_POSITIVE verdict, never on a CRITICAL — see
        apkaudit.ai.triage.should_suppress). Both are listed in the report's
        appendix with their reasons.
        """
        return self.exclude(triage_state=TriageState.FALSE_POSITIVE).exclude(ai_suppressed=True)

    def with_ai(self):
        return self.select_related("ai_triage")


SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


class Finding(models.Model):
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="findings")
    engine_id = models.CharField(max_length=32, db_index=True)
    rule_id = models.CharField(max_length=48, db_index=True)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=8, db_index=True)
    severity_rank = models.PositiveSmallIntegerField(default=0)      # denormalised for ordering
    confidence = models.CharField(max_length=6)
    attribution = models.CharField(max_length=16, default="APP_CODE")
    sdk_name = models.CharField(max_length=80, blank=True)
    description = models.TextField(blank=True)
    remediation = models.TextField(blank=True)
    evidence = models.JSONField(default=list)
    extra = models.JSONField(default=dict)
    fingerprint = models.CharField(max_length=24, db_index=True)

    masvs = models.JSONField(default=list)
    maswe = models.JSONField(default=list)
    cwe = models.JSONField(default=list)
    mastg = models.JSONField(default=list)

    #: Which class of user information the finding concerns (LOCATION, CONTACTS,
    #: SMS, …), when the engine identified one. Denormalised out of the evidence
    #: so the list page can facet on it without reading JSON.
    data_category = models.CharField(max_length=24, blank=True, db_index=True)

    #: Mirrors of the AI assessment (apkaudit.ai.models.AITriage), kept here so
    #: the findings list can filter and the default view can exclude without a
    #: join. The assessment itself — reasoning, impact, remediation, provenance —
    #: lives in its own table and never overwrites anything above.
    ai_verdict = models.CharField(max_length=16, blank=True, db_index=True)
    ai_suppressed = models.BooleanField(default=False, db_index=True)

    triage_state = models.CharField(max_length=16, choices=TriageState.choices, default=TriageState.OPEN, db_index=True)
    triage_note = models.TextField(blank=True)
    triaged_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    triaged_at = models.DateTimeField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    objects = FindingQuerySet.as_manager()

    class Meta:
        ordering = ["-severity_rank", "rule_id", "id"]
        indexes = [
            models.Index(fields=["scan", "-severity_rank"]),
            models.Index(fields=["scan", "rule_id"]),
        ]

    def __str__(self) -> str:
        return f"[{self.severity}] {self.rule_id}: {self.title}"

    def save(self, *args, **kwargs):
        self.severity_rank = SEVERITY_ORDER.get(self.severity, 0)
        super().save(*args, **kwargs)

    @property
    def masvs_groups(self) -> list[str]:
        return sorted({c.rsplit("-", 1)[0] for c in self.masvs})
