"""
Content-Security-Policy — the second layer against APK-string XSS in reports.

The nonce is what makes the script policy real: the app's own inline scripts
carry it and run; anything injected cannot know it and is blocked. These tests
pin that the header is present and strict, that the nonce in the header matches
the one in the markup (a mismatch would break the app's own scripts), and that it
changes per response (a fixed nonce is no nonce).
"""
from __future__ import annotations

import re

import pytest
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from apkaudit.findings.models import Finding
from apkaudit.projects.models import Artifact, AuthorisationBasis
from apkaudit.scans.models import Scan, ScanStatus

pytestmark = pytest.mark.django_db
OPEN = override_settings(OPEN_ACCESS=True)

_NONCE_HEADER = re.compile(r"script-src [^;]*'nonce-([^']+)'")


def _header(response) -> str:
    return response.headers["Content-Security-Policy"]


@OPEN
def test_every_page_carries_a_csp_header(client):
    response = client.get(reverse("home"))
    assert "Content-Security-Policy" in response.headers
    policy = _header(response)
    assert "default-src 'self'" in policy
    assert "object-src 'none'" in policy
    assert "base-uri 'none'" in policy
    assert "frame-ancestors 'none'" in policy


@OPEN
def test_script_src_is_nonce_based_not_unsafe_inline(client):
    policy = _header(client.get(reverse("home")))
    script = next(d for d in policy.split(";") if d.strip().startswith("script-src"))
    assert "'nonce-" in script
    assert "'unsafe-inline'" not in script, "a nonce policy must not also allow unsafe-inline scripts"


@OPEN
def test_the_header_nonce_matches_the_script_tag_nonce(client):
    response = client.get(reverse("home"))
    header_nonce = _NONCE_HEADER.search(_header(response)).group(1)
    body = response.content.decode()
    assert f'nonce="{header_nonce}"' in body, "the script tag must carry the header's nonce or it is blocked"
    # Every app <script> tag carries the nonce (none is left bare).
    bare = re.findall(r"<script(?![^>]*\bnonce=)[^>]*>", body)
    # `<script src=...>` for a CDN would be allowed by 'self'/host, but the app
    # ships none; assert no bare inline <script> slipped through.
    assert not any(">" == tag[-1] and "src=" not in tag for tag in bare), f"bare inline script: {bare}"


@OPEN
def test_the_nonce_changes_per_response(client):
    a = _NONCE_HEADER.search(_header(client.get(reverse("home")))).group(1)
    b = _NONCE_HEADER.search(_header(client.get(reverse("home")))).group(1)
    assert a != b, "the nonce must be fresh per response"


@OPEN
def test_style_and_font_sources_allow_the_fonts_the_app_uses(client):
    policy = _header(client.get(reverse("home")))
    assert "fonts.googleapis.com" in policy      # the stylesheet
    assert "fonts.gstatic.com" in policy         # the font files


@OPEN
def test_the_report_page_is_covered(client):
    """The report is the surface the CSP exists for — it renders APK strings."""
    user = _public_scan()
    response = client.get(reverse("scans:report", args=[user.pk]))
    assert "Content-Security-Policy" in response.headers
    assert "'nonce-" in _header(response)


def _public_scan() -> Scan:
    from apkaudit.access import get_public_user
    user = get_public_user()
    art = Artifact.objects.create(
        owner=user, sha256="c" * 64, size_bytes=10, original_filename="x.apk",
        stored_relpath="cc/x.apk", package_name="com.example.app",
        authorisation_basis=AuthorisationBasis.OWNER, authorisation_attested_at=timezone.now())
    scan = Scan.objects.create(artifact=art, owner=user, status=ScanStatus.COMPLETED,
                               finished_at=timezone.now(), summary={"total": 0, "by_severity": {}})
    Finding.objects.create(
        scan=scan, engine_id="E1_MANIFEST", rule_id="M01_DEBUGGABLE", title="Debuggable",
        severity="HIGH", severity_rank=4, confidence="HIGH", fingerprint="fp", evidence=[])
    return scan


def test_middleware_is_inert_without_a_request_nonce():
    """The context processor must not raise when the middleware is absent."""
    from types import SimpleNamespace

    from apkaudit.context_processors import csp
    assert csp(SimpleNamespace())["csp_nonce"] == ""
