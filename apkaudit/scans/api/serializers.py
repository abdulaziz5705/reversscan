from rest_framework import serializers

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


class ScanSerializer(serializers.ModelSerializer):
    artifact = ArtifactSerializer(read_only=True)
    engine_runs = EngineRunSerializer(many=True, read_only=True)

    class Meta:
        model = Scan
        fields = ("id", "status", "artifact", "decompile", "risk_score", "risk_grade", "summary",
                  "envelope_flags", "metadata", "tool_versions", "error", "created_at", "started_at",
                  "finished_at", "engine_runs")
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


class FindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Finding
        fields = ("id", "scan", "engine_id", "rule_id", "title", "severity", "confidence", "attribution",
                  "sdk_name", "description", "remediation", "evidence", "extra", "fingerprint",
                  "masvs", "maswe", "cwe", "mastg", "triage_state", "triage_note", "triaged_at", "created_at")
        read_only_fields = tuple(f for f in fields if f not in ("triage_state", "triage_note"))


class FindingTriageSerializer(serializers.ModelSerializer):
    triage_state = serializers.ChoiceField(choices=TriageState.choices)

    class Meta:
        model = Finding
        fields = ("triage_state", "triage_note")
