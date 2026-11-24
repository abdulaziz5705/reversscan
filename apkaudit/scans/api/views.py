from django.utils import timezone
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.throttling import UserRateThrottle

from apkaudit.access import acting_user
from apkaudit.findings.models import Finding
from apkaudit.projects.services.intake import IntakeError, ingest_upload
from apkaudit.scans.models import AuditEvent, Scan
from apkaudit.scans.services.orchestrator import start_scan

from .serializers import FindingSerializer, FindingTriageSerializer, ScanCreateSerializer, ScanSerializer


class UploadThrottle(UserRateThrottle):
    scope = "upload"


class ScanViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin, viewsets.GenericViewSet):
    """Owner-scoped: a user can only ever see their own scans (404 otherwise, never 403)."""
    serializer_class = ScanSerializer
    parser_classes = [MultiPartParser, FormParser]

    def get_queryset(self):
        # During schema generation there is no authenticated request, so
        # `for_user` would fail and drf-spectacular would fall back to typing the
        # path parameter as a string. Returning an empty queryset of the right
        # model keeps the generated OpenAPI accurate for clients.
        if getattr(self, "swagger_fake_view", False):
            return Scan.objects.none()
        return (Scan.objects.for_user(self.request.user)
                .select_related("artifact", "ai_run").prefetch_related("engine_runs"))

    def get_throttles(self):
        if self.action == "create":
            return [UploadThrottle()]
        return super().get_throttles()

    def create(self, request, *args, **kwargs):
        ser = ScanCreateSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        cd = ser.validated_data
        try:
            result = ingest_upload(
                user=acting_user(request), uploaded_file=cd["apk"],
                authorisation_basis=cd["authorisation_basis"],
                authorisation_note=cd.get("authorisation_note", ""),
            )
        except IntakeError as exc:
            return Response({"apk": [f"[{exc.code}] {exc}"]}, status=status.HTTP_400_BAD_REQUEST)
        scan = start_scan(result.artifact, acting_user(request), decompile=cd["decompile"],
                          archive_report=result.archive_report)
        return Response(ScanSerializer(scan).data, status=status.HTTP_202_ACCEPTED)

    @action(detail=True, methods=["get"])
    def findings(self, request, pk=None):
        scan = self.get_object()
        qs = Finding.objects.filter(scan=scan).select_related("ai_triage")
        sev = request.query_params.get("severity")
        if sev:
            qs = qs.filter(severity=sev.upper())
        verdict = request.query_params.get("ai_verdict")
        if verdict:
            qs = qs.filter(ai_verdict=verdict.upper())
        category = request.query_params.get("data_category")
        if category:
            qs = qs.filter(data_category=category.upper())
        page = self.paginate_queryset(qs)
        ser = FindingSerializer(page or qs, many=True)
        return self.get_paginated_response(ser.data) if page is not None else Response(ser.data)


class FindingViewSet(mixins.RetrieveModelMixin, mixins.UpdateModelMixin, viewsets.GenericViewSet):
    http_method_names = ["get", "patch", "head", "options"]

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return Finding.objects.none()
        return Finding.objects.for_user(self.request.user).select_related("scan", "ai_triage")

    def get_serializer_class(self):
        return FindingTriageSerializer if self.action in ("update", "partial_update") else FindingSerializer

    def perform_update(self, serializer):
        before = serializer.instance.triage_state
        actor = acting_user(self.request)
        obj = serializer.save(triaged_by=actor, triaged_at=timezone.now())
        AuditEvent.objects.create(actor=actor, action="FINDING_TRIAGE", target_type="finding",
                                  target_id=str(obj.pk), detail={"from": before, "to": obj.triage_state})
