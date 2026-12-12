"""
The four tests every endpoint gets, plus the vertical-slice end-to-end:
upload → (eager Celery) scan → findings → report.
"""
import pytest
from django.urls import reverse

from apkaudit.findings.models import Finding
from apkaudit.scans.models import Scan

pytestmark = pytest.mark.django_db


def _create(api, upload, **extra):
    data = {"apk": upload, "authorisation_basis": "OWNER", "attest": "true", "decompile": "false", **extra}
    return api.post("/api/v1/scans/", data, format="multipart")


def test_unauthenticated_is_401(anon_api):
    assert anon_api.get("/api/v1/scans/").status_code == 401


def test_invalid_payload_is_400_with_field_keys(api, vulnerable_upload):
    r = api.post("/api/v1/scans/", {"apk": vulnerable_upload}, format="multipart")
    assert r.status_code == 400
    assert "authorisation_basis" in r.json() and "attest" in r.json()


def test_attestation_false_is_rejected(api, vulnerable_upload):
    r = _create(api, vulnerable_upload, attest="false")
    assert r.status_code == 400 and "attest" in r.json()


def test_upload_runs_scan_end_to_end(api, vulnerable_upload):
    r = _create(api, vulnerable_upload)
    assert r.status_code == 202, r.content
    scan_id = r.json()["id"]
    scan = Scan.objects.get(pk=scan_id)                    # CELERY_TASK_ALWAYS_EAGER → already ran
    assert scan.status == "COMPLETED", scan.error
    assert scan.artifact.package_name == "com.example.vulnerable"
    assert scan.risk_score > 0 and scan.risk_grade in "CDF"
    rules = set(Finding.objects.filter(scan=scan).values_list("rule_id", flat=True))
    assert {"M01_DEBUGGABLE", "S01_UNSIGNED", "M03_CLEARTEXT_TRAFFIC"} <= rules
    assert "NO_DEX" in scan.envelope_flags
    # Asserted against the registry so adding an engine does not silently skip
    # this check. This fixture carries no DEX, so engines that need bytecode are
    # expected to report SKIPPED rather than succeed on nothing.
    from apkaudit.engines.registry import ENGINE_ORDER, ENGINES
    runs = {er.engine_id: er.status for er in scan.engine_runs.all()}
    expected = {
        eid: ("SKIPPED" if ENGINES[eid].requires_dex else "SUCCEEDED")
        for eid in ENGINE_ORDER
    }
    assert runs == expected

    detail = api.get(f"/api/v1/scans/{scan_id}/")
    assert detail.status_code == 200 and detail.json()["summary"]["by_severity"]["CRITICAL"] >= 1
    findings = api.get(f"/api/v1/scans/{scan_id}/findings/?severity=high")
    assert findings.status_code == 200 and all(f["severity"] == "HIGH" for f in findings.json()["results"])


def test_other_users_scan_is_404_not_403(api, other_user, vulnerable_upload, django_user_model):
    from rest_framework.test import APIClient
    bob = APIClient()
    bob.force_authenticate(other_user)
    r = _create(bob, vulnerable_upload)
    scan_id = r.json()["id"]
    assert api.get(f"/api/v1/scans/{scan_id}/").status_code == 404
    fid = Finding.objects.filter(scan_id=scan_id).first().pk
    assert api.get(f"/api/v1/findings/{fid}/").status_code == 404
    assert api.patch(f"/api/v1/findings/{fid}/", {"triage_state": "FALSE_POSITIVE"}).status_code == 404


def test_triage_patch_writes_audit_event(api, vulnerable_upload):
    from apkaudit.scans.models import AuditEvent
    scan_id = _create(api, vulnerable_upload).json()["id"]
    f = Finding.objects.filter(scan_id=scan_id, rule_id="M02_ALLOW_BACKUP").first()
    r = api.patch(f"/api/v1/findings/{f.pk}/", {"triage_state": "FALSE_POSITIVE", "triage_note": "backup rules exist"})
    assert r.status_code == 200
    f.refresh_from_db()
    assert f.triage_state == "FALSE_POSITIVE" and f.triaged_by is not None
    assert AuditEvent.objects.filter(action="FINDING_TRIAGE", target_id=str(f.pk)).exists()


def test_list_query_count_is_bounded(api, vulnerable_upload, hardened_upload, django_assert_max_num_queries):
    _create(api, vulnerable_upload)
    _create(api, hardened_upload)
    with django_assert_max_num_queries(8):
        r = api.get("/api/v1/scans/")
    assert r.status_code == 200 and r.json()["count"] == 2


def test_page_size_parameter_is_honoured_and_capped(api, vulnerable_upload):
    """DRF ignores ?page_size unless configured, which silently truncates results."""
    scan_id = _create(api, vulnerable_upload).json()["id"]
    total = Finding.objects.filter(scan_id=scan_id).count()
    assert total > 3

    small = api.get(f"/api/v1/scans/{scan_id}/findings/?page_size=3")
    assert len(small.json()["results"]) == 3
    assert small.json()["count"] == total

    over_cap = api.get(f"/api/v1/scans/{scan_id}/findings/?page_size=99999")
    assert len(over_cap.json()["results"]) == total          # capped, not rejected


def test_same_apk_twice_reuses_artifact(api, vulnerable_upload):
    from django.core.files.uploadedfile import SimpleUploadedFile

    from tests.fixtures.apk_builder import build_apk, vulnerable_manifest
    a = _create(api, vulnerable_upload).json()
    b = _create(api, SimpleUploadedFile("again.apk", build_apk(vulnerable_manifest()))).json()
    assert a["artifact"]["id"] == b["artifact"]["id"] and a["id"] != b["id"]


def test_zip_bomb_is_rejected_at_upload(api):
    """A genuine host-resource threat is still refused before anything parses it."""
    import io
    import zipfile

    from django.core.files.uploadedfile import SimpleUploadedFile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"x")
        zf.writestr("assets/zeros", b"\x00" * (300 * 1024 * 1024))  # huge, highly compressible
    r = _create(api, SimpleUploadedFile("bomb.apk", buf.getvalue()))
    assert r.status_code == 400
    assert "UNSAFE_ARCHIVE_" in r.json()["apk"][0]
    assert Scan.objects.count() == 0


def test_tampered_archive_entry_is_analysed_not_rejected(api, vulnerable_upload):
    """
    A valid APK that merely *contains* a traversal/absolute-path entry is exactly
    what a security auditor must analyse — so it is accepted, the scan runs, and
    the odd entry is recorded rather than aborting the upload.
    """
    import io
    import zipfile

    from django.core.files.uploadedfile import SimpleUploadedFile
    from tests.fixtures.apk_builder import build_apk, vulnerable_manifest

    base = build_apk(vulnerable_manifest())           # a real, parseable APK
    buf = io.BytesIO(base)
    # append a hostile entry to the otherwise-valid package
    with zipfile.ZipFile(buf, "a") as zf:
        zf.writestr("/AndroidManifest.xml/classes.dex.png", b"evil")
    r = _create(api, SimpleUploadedFile("tampered.apk", buf.getvalue()))
    assert r.status_code == 202, r.content
    scan = Scan.objects.get(pk=r.json()["id"])
    assert scan.status == "COMPLETED", scan.error
    codes = {s["code"] for s in scan.archive_report.get("suspicious", [])}
    assert "ABSOLUTE_PATH" in codes


def test_web_pages_render(client, user, api, vulnerable_upload):
    scan_id = _create(api, vulnerable_upload).json()["id"]
    client.force_login(user)
    assert client.get(reverse("scans:list")).status_code == 200
    assert client.get(reverse("scans:detail", args=[scan_id])).status_code == 200
    r = client.get(reverse("scans:report", args=[scan_id]))
    assert r.status_code == 200 and b"M01_DEBUGGABLE" in r.content
    assert client.get(reverse("scans:status", args=[scan_id])).json()["terminal"] is True
    assert client.get(reverse("projects:upload")).status_code == 200
