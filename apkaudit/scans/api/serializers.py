from rest_framework import serializers

from apkaudit.ai.models import AITriage, AITriageRun
from apkaudit.findings.models import Finding, TriageState
from apkaudit.projects.models import Artifact, AuthorisationBasis

from ..models import EngineRun, Scan


class ArtifactSerializer(serializers.ModelSerializer):
    class Meta:
        model = Artifact
        fields = ("id", "sha256", "size_bytes", "original_filename", "package_name", "version_code",
                  "version_name", "app_name", "min_sdk", "target_sdk", "authorisation_basis", "uploaded_at")
        read_only_fields = fields


class EngineRunSerializer(serializers.ModelSerializer):
    class Meta:
        model = EngineRun
        fields = ("engine_id", "name", "status", "duration_s", "finding_count", "flags", "error")


class AITriageSerializer(serializers.ModelSerializer):
    """
    The assessment, nested read-only under its finding.

    Separate from the finding's own fields on purpose: an API consumer can tell
    which values a rule produced and which a model wrote, and can ignore this
    object entirely without losing anything the analyser proved.
    """

    class Meta:
        model = AITriage
        fields = ("verdict", "verdict_confidence", "reasoning", "exploitability", "impact",
                  "remediation", "remediation_code", "evidence_sufficient", "missing_evidence",
                  "provider", "model_id", "prompt_version", "served_from_cache", "suppressed",
                  "injection_suspected", "injection_flags", "created_at")
        read_only_fields = fields


class AITriageRunSerializer(serializers.ModelSerializer):
    class Meta:
        model = AITriageRun
        fields = ("status", "provider_requested", "provider_used", "model_id", "prompt_version",
                  "degradation_reason", "eligible_count", "selected_count", "assessed_count",
                  "cached_count", "rejected_count", "failed_count", "suppressed_count",
                  "injection_count", "input_tokens", "output_tokens", "started_at", "finished_at")
        read_only_fields = fields


class ScanSerializer(serializers.ModelSerializer):
    artifact = ArtifactSerializer(read_only=True)
    engine_runs = EngineRunSerializer(many=True, read_only=True)
    ai_run = AITriageRunSerializer(read_only=True)

    class Meta:
        model = Scan
        fields = ("id", "status", "artifact", "decompile", "risk_score", "risk_grade", "summary",
                  "envelope_flags", "metadata", "tool_versions", "error", "created_at", "started_at",
                  "finished_at", "engine_runs", "ai_run")
        read_only_fields = fields


class ScanCreateSerializer(serializers.Serializer):
    apk = serializers.FileField()
    authorisation_basis = serializers.ChoiceField(choices=AuthorisationBasis.choices)
    authorisation_note = serializers.CharField(required=False, allow_blank=True, max_length=500)
    attest = serializers.BooleanField()
    decompile = serializers.BooleanField(required=False, default=True)

    def validate_attest(self, value):
        if value is not True:
            raise serializers.ValidationError("Authorisation attestation is required.")
        return value

    def validate_apk(self, value):
        # Same extension gate as the web form and intake, so the API rejects a
        # non-APK with a clear 400 rather than deferring to a generic archive
        # error. Size and content are still validated by intake.
        name = (getattr(value, "name", "") or "").lower()
        if not name.endswith((".apk", ".apks", ".xapk")):
            raise serializers.ValidationError("Only Android packages (.apk) can be uploaded.")
        return value


class FindingSerializer(serializers.ModelSerializer):
    ai_triage = AITriageSerializer(read_only=True)

    class Meta:
        model = Finding
        fields = ("id", "scan", "engine_id", "rule_id", "title", "severity", "confidence", "attribution",
                  "sdk_name", "description", "remediation", "evidence", "extra", "fingerprint",
                  "masvs", "maswe", "cwe", "mastg", "data_category", "triage_state", "triage_note",
                  "triaged_at", "created_at", "ai_verdict", "ai_suppressed", "ai_triage")
        read_only_fields = tuple(f for f in fields if f not in ("triage_state", "triage_note"))


class FindingTriageSerializer(serializers.ModelSerializer):
    triage_state = serializers.ChoiceField(choices=TriageState.choices)

    class Meta:
        model = Finding
        fields = ("triage_state", "triage_note")
