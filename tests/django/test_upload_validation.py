"""
Upload validation: only APK files, within the size limit.

Two user-facing guarantees: picking a Word or PDF file gives a clear "only APK"
message rather than a generic archive error, and a file over the limit is
rejected before it is processed. Both are enforced on the web form and the API,
and on the server (never only in the browser), because the browser's `accept`
attribute is a convenience a crafted request ignores.
"""
from __future__ import annotations

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings
from django.urls import reverse

from apkaudit.projects.services.intake import IntakeError, ingest_upload
from apkaudit.scans.models import Scan

pytestmark = pytest.mark.django_db
OPEN = override_settings(OPEN_ACCESS=True)


def _pdf() -> SimpleUploadedFile:
    # A real PDF header, so it is rejected for being the wrong kind of file, not
    # for being unreadable.
    return SimpleUploadedFile("document.pdf", b"%PDF-1.7\n%...", content_type="application/pdf")


def _docx() -> SimpleUploadedFile:
    # A .docx is a ZIP — so it would pass a naive "is it a zip" check. The
    # extension gate and the manifest check are what reject it.
    return SimpleUploadedFile("report.docx", b"PK\x03\x04docx-body", content_type=(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"))


# -- intake (the server-side gate both paths go through) ---------------------
def test_a_pdf_is_rejected_as_not_an_apk(user):
    with pytest.raises(IntakeError) as exc:
        ingest_upload(user=user, uploaded_file=_pdf(), authorisation_basis="OWNER")
    assert exc.value.code == "NOT_APK"


def test_a_word_file_is_rejected_even_though_it_is_a_zip(user):
    """A .docx is a ZIP; the extension gate stops it before the content check."""
    with pytest.raises(IntakeError) as exc:
        ingest_upload(user=user, uploaded_file=_docx(), authorisation_basis="OWNER")
    assert exc.value.code == "NOT_APK"


def test_a_pdf_renamed_to_apk_is_still_rejected_by_content(user):
    """The extension gate is not the security boundary — the content check is."""
    renamed = SimpleUploadedFile("malware.apk", b"%PDF-1.7\nnot really an apk")
    with pytest.raises(IntakeError) as exc:
        ingest_upload(user=user, uploaded_file=renamed, authorisation_basis="OWNER")
    assert exc.value.code in {"NOT_ZIP", "NO_MANIFEST", "UNPARSEABLE"}


@override_settings(MAX_UPLOAD_MB=20)
def test_a_file_over_the_limit_is_rejected(user):
    big = SimpleUploadedFile("big.apk", b"\x00" * (21 * 1024 * 1024))
    with pytest.raises(IntakeError) as exc:
        ingest_upload(user=user, uploaded_file=big, authorisation_basis="OWNER")
    assert exc.value.code == "TOO_LARGE"


# -- the web form ------------------------------------------------------------
@OPEN
def test_the_form_tells_the_user_to_upload_an_apk(client):
    r = client.post(reverse("home"), {
        "apk": _pdf(), "authorisation_basis": "RESEARCH", "attest": "on"})
    assert r.status_code == 200          # re-rendered with the error, no redirect
    body = r.content.decode()
    assert "Faqat .apk" in body or "faqat APK" in body.lower() or "Faqat Android APK" in body
    assert not Scan.objects.exists()


@OPEN
def test_the_file_input_filters_to_apk(client):
    body = client.get(reverse("home")).content.decode()
    assert 'accept=".apk' in body


@OPEN
def test_the_upload_limit_is_shown_on_the_page(client, settings):
    settings.MAX_UPLOAD_MB = 20
    body = client.get(reverse("home")).content.decode()
    assert "20 MB" in body


# -- the API -----------------------------------------------------------------
def test_the_api_rejects_a_non_apk_with_a_clear_message(api):
    r = api.post("/api/v1/scans/", {
        "apk": _pdf(), "authorisation_basis": "OWNER", "attest": "true"}, format="multipart")
    assert r.status_code == 400
    assert "apk" in r.json()
    assert "Android" in str(r.json()["apk"]) or ".apk" in str(r.json()["apk"])


def test_the_api_accepts_a_real_apk(api, vulnerable_upload):
    r = api.post("/api/v1/scans/", {
        "apk": vulnerable_upload, "authorisation_basis": "OWNER", "attest": "true",
        "decompile": "false"}, format="multipart")
    assert r.status_code == 202
