"""
Where triage output is stored: alongside the finding, never inside it.

`AITriage` is a separate row with its own provider, model and prompt version, so
a report can be read with the AI column covered up and still be a complete audit.
Deleting every row in this table changes no severity and loses no evidence.

`AITriageCache` is keyed on the content of the request, not on the finding, so
the same evidence in a re-scan, in another version of the same app, or in a
different app entirely, is paid for once. That is what makes a benchmark run over
a corpus affordable.
"""
from __future__ import annotations

from django.conf import settings
from django.db import models

from apkaudit.findings.models import Finding
from apkaudit.scans.models import Scan


class RunStatus(models.TextChoices):
    DISABLED = "DISABLED", "AI tahlili oʻchirilgan"
    SUCCEEDED = "SUCCEEDED", "Bajarildi"
    DEGRADED = "DEGRADED", "Zaxira provayder bilan bajarildi"
    PARTIAL = "PARTIAL", "Qisman bajarildi"
    FAILED = "FAILED", "Bajarilmadi"


class AITriageRun(models.Model):
    """One triage pass over one scan. The provenance a report prints."""

    scan = models.OneToOneField(Scan, on_delete=models.CASCADE, related_name="ai_run")
    status = models.CharField(max_length=12, choices=RunStatus.choices, default=RunStatus.DISABLED)

    provider_requested = models.CharField(max_length=24, blank=True)
    provider_used = models.CharField(max_length=24, blank=True)
    model_id = models.CharField(max_length=80, blank=True)
    prompt_version = models.CharField(max_length=24, blank=True)
    degradation_reason = models.TextField(blank=True)

    budget = models.JSONField(default=dict)
    eligible_count = models.PositiveIntegerField(default=0)
    selected_count = models.PositiveIntegerField(default=0)
    assessed_count = models.PositiveIntegerField(default=0)
    cached_count = models.PositiveIntegerField(default=0)
    rejected_count = models.PositiveIntegerField(default=0)     # schema violations
    failed_count = models.PositiveIntegerField(default=0)       # provider errors
    suppressed_count = models.PositiveIntegerField(default=0)   # hidden from the default view
    injection_count = models.PositiveIntegerField(default=0)    # APKs that talked back

    input_tokens = models.PositiveIntegerField(default=0)
    output_tokens = models.PositiveIntegerField(default=0)

    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error = models.TextField(blank=True)

    class Meta:
        verbose_name = "AI triage run"

    def __str__(self) -> str:
        return f"AI triage of scan #{self.scan_id} [{self.status}]"

    @property
    def ran(self) -> bool:
        return self.status in {RunStatus.SUCCEEDED, RunStatus.DEGRADED, RunStatus.PARTIAL}

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class AITriage(models.Model):
    """The assessment of one finding."""

    finding = models.OneToOneField(Finding, on_delete=models.CASCADE, related_name="ai_triage")
    run = models.ForeignKey(AITriageRun, on_delete=models.CASCADE, related_name="assessments", null=True, blank=True)

    verdict = models.CharField(max_length=16, db_index=True)
    verdict_confidence = models.FloatField(default=0.0)
    reasoning = models.TextField(blank=True)
    exploitability = models.TextField(blank=True)
    impact = models.TextField(blank=True)
    remediation = models.TextField(blank=True)
    remediation_code = models.TextField(blank=True)
    evidence_sufficient = models.BooleanField(default=True)
    missing_evidence = models.JSONField(default=list)

    provider = models.CharField(max_length=24, blank=True)
    model_id = models.CharField(max_length=80, blank=True)
    prompt_version = models.CharField(max_length=24, blank=True)
    cache_key = models.CharField(max_length=64, blank=True, db_index=True)
    served_from_cache = models.BooleanField(default=False)
    input_tokens = models.PositiveIntegerField(default=0)
    output_tokens = models.PositiveIntegerField(default=0)

    #: True when the finding is hidden from the default view on this verdict.
    #: Never a deletion, never applied to CRITICAL — see services.suppression.
    suppressed = models.BooleanField(default=False)
    #: The package's own strings tried to instruct the model.
    injection_suspected = models.BooleanField(default=False)
    injection_flags = models.JSONField(default=list)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "AI assessment"
        indexes = [models.Index(fields=["verdict", "-verdict_confidence"])]

    def __str__(self) -> str:
        return f"{self.verdict} ({self.verdict_confidence:.2f}) on finding #{self.finding_id}"

    @property
    def confidence_pct(self) -> int:
        return int(round(self.verdict_confidence * 100))


class AITriageCache(models.Model):
    """
    A validated response, keyed on the request content.

    Stores the response as JSON rather than an `AITriage` row because the cache
    outlives the scans that filled it: findings are deleted on a re-scan, and the
    answers they paid for should survive that.
    """

    cache_key = models.CharField(max_length=64, unique=True)
    rule_id = models.CharField(max_length=48, db_index=True)
    prompt_version = models.CharField(max_length=24)
    provider = models.CharField(max_length=24, blank=True)
    model_id = models.CharField(max_length=80, blank=True)
    response = models.JSONField(default=dict)
    input_tokens = models.PositiveIntegerField(default=0)
    output_tokens = models.PositiveIntegerField(default=0)
    hits = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "AI response cache entry"
        verbose_name_plural = "AI response cache"
        ordering = ["-last_used_at"]

    def __str__(self) -> str:
        return f"{self.rule_id} {self.cache_key[:12]} ({self.hits} hits)"


class AIAudit(models.Model):
    """
    One AI audit pass over one scan: the model's own read of the decompiled code
    against the 60-rule catalogue. Stored separately from the deterministic
    findings and never folded into the risk score — the report shows it in its
    own clearly labelled section so a reader always knows which findings a rule
    produced and which the model proposed.

    `findings` is a list of dicts (rule_id, severity, confidence, location,
    evidence, reasoning, title, standards); kept as JSON rather than rows because
    these are advisory and tied to the life of the scan.
    """

    scan = models.OneToOneField(Scan, on_delete=models.CASCADE, related_name="ai_audit_run")
    status = models.CharField(max_length=12, choices=RunStatus.choices, default=RunStatus.DISABLED)

    provider = models.CharField(max_length=24, blank=True)
    model_id = models.CharField(max_length=80, blank=True)
    prompt_version = models.CharField(max_length=24, blank=True)

    findings = models.JSONField(default=list)
    summary = models.TextField(blank=True)
    source_files = models.PositiveIntegerField(default=0)

    input_tokens = models.PositiveIntegerField(default=0)
    output_tokens = models.PositiveIntegerField(default=0)

    injection_suspected = models.BooleanField(default=False)
    injection_flags = models.JSONField(default=list)

    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error = models.TextField(blank=True)

    class Meta:
        verbose_name = "AI audit run"

    def __str__(self) -> str:
        return f"AI audit of scan #{self.scan_id} [{self.status}]"

    @property
    def ran(self) -> bool:
        return self.status in {RunStatus.SUCCEEDED, RunStatus.DEGRADED, RunStatus.PARTIAL}

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class AIFeedback(models.Model):
    """
    A human verdict on a machine verdict — the measurement the evaluation needs.

    Comparing `AITriage.verdict` against this is what produces the honest metric:
    not only how many false positives the AI removed, but how many true positives
    it wrongly suppressed. Without a place to record the human label, that number
    cannot be computed, so the table exists from the start.
    """

    class Agreement(models.TextChoices):
        AGREE = "AGREE", "Qoʻshilaman"
        DISAGREE = "DISAGREE", "Qoʻshilmayman"
        UNSURE = "UNSURE", "Aniq emas"

    triage = models.ForeignKey(AITriage, on_delete=models.CASCADE, related_name="feedback")
    agreement = models.CharField(max_length=8, choices=Agreement.choices)
    human_verdict = models.CharField(max_length=16, blank=True)
    note = models.TextField(blank=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "AI assessment feedback"
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.agreement} on assessment #{self.triage_id}"
