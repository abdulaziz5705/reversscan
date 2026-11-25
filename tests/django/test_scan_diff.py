"""
Version-over-version comparison.

The property under test is the one the fingerprint was designed for: the same
issue in two builds of the same app is recognised as the same issue, even though
nothing else about the two scans is equal. So the diff must be driven entirely by
fingerprints, and a finding that moved — different pk, different line — must land
in "persisting", not in both "fixed" and "introduced".
"""
from __future__ import annotations

import pytest
from django.urls import reverse
from django.utils import timezone

from apkaudit.findings.models import Finding, TriageState
from apkaudit.projects.models import Artifact, AuthorisationBasis
from apkaudit.scans.models import Scan, ScanStatus
from apkaudit.scans.services.diff import diff_scans

pytestmark = pytest.mark.django_db


def _scan(user, *, version, pkg="com.example.app", when_offset=0):
    from datetime import timedelta
    artifact = Artifact.objects.create(
        owner=user, sha256=f"{version:0>64}", size_bytes=1024,
        original_filename=f"app-{version}.apk", stored_relpath=f"{version}/app.apk",
        package_name=pkg, version_name=version,
        authorisation_basis=AuthorisationBasis.OWNER, authorisation_attested_at=timezone.now())
    scan = Scan.objects.create(artifact=artifact, owner=user, status=ScanStatus.COMPLETED,
                               finished_at=timezone.now() + timedelta(minutes=when_offset))
    return scan


def _finding(scan, *, rule="M01_DEBUGGABLE", fp, severity="HIGH", rank=4, **kw):
    return Finding.objects.create(
        scan=scan, engine_id="E1_MANIFEST", rule_id=rule, title=rule.replace("_", " ").title(),
        severity=severity, severity_rank=rank, confidence="HIGH", fingerprint=fp, evidence=[], **kw)


def test_fixed_introduced_and_persisting_are_partitioned_by_fingerprint(user):
    base = _scan(user, version="1.0", when_offset=0)
    head = _scan(user, version="2.0", when_offset=10)

    _finding(base, rule="M01_DEBUGGABLE", fp="shared-fp")      # persists
    _finding(base, rule="M02_ALLOW_BACKUP", fp="gone-fp", severity="MEDIUM", rank=3)  # fixed
    # The persisting finding, re-detected in head: different pk, same fingerprint.
    _finding(head, rule="M01_DEBUGGABLE", fp="shared-fp")
    _finding(head, rule="C04_HARDCODED_KEY", fp="new-fp", severity="CRITICAL", rank=5)  # introduced

    diff = diff_scans(base, head)
    assert [e.fingerprint for e in diff.fixed] == ["gone-fp"]
    assert [e.fingerprint for e in diff.introduced] == ["new-fp"]
    assert [e.fingerprint for e in diff.persisting] == ["shared-fp"]


def test_a_persisting_finding_links_to_both_scans(user):
    base = _scan(user, version="1.0")
    head = _scan(user, version="2.0", when_offset=10)
    b = _finding(base, fp="fp")
    h = _finding(head, fp="fp")

    entry = diff_scans(base, head).persisting[0]
    assert entry.base_pk == b.pk
    assert entry.head_pk == h.pk


def test_fixing_a_critical_and_adding_a_low_is_an_improvement(user):
    base = _scan(user, version="1.0")
    head = _scan(user, version="2.0", when_offset=10)
    _finding(base, rule="C04_HARDCODED_KEY", fp="crit", severity="CRITICAL", rank=5)
    _finding(head, rule="M02_ALLOW_BACKUP", fp="low", severity="LOW", rank=2)

    diff = diff_scans(base, head)
    assert diff.is_improvement is True
    assert diff.summary()["net_weighted_change"] == 2 - 5


def test_adding_a_critical_is_not_an_improvement(user):
    base = _scan(user, version="1.0")
    head = _scan(user, version="2.0", when_offset=10)
    _finding(base, rule="M02_ALLOW_BACKUP", fp="low", severity="LOW", rank=2)
    _finding(head, rule="M02_ALLOW_BACKUP", fp="low", severity="LOW", rank=2)
    _finding(head, rule="C04_HARDCODED_KEY", fp="crit", severity="CRITICAL", rank=5)

    diff = diff_scans(base, head)
    assert diff.is_improvement is False
    assert diff.summary()["net_weighted_change"] == 5


def test_a_suppressed_finding_is_excluded_from_the_diff(user):
    base = _scan(user, version="1.0")
    head = _scan(user, version="2.0", when_offset=10)
    # Marked a false positive in both scans: it is not a change the reader cares about.
    _finding(base, fp="fp", triage_state=TriageState.FALSE_POSITIVE)
    _finding(head, fp="fp", triage_state=TriageState.FALSE_POSITIVE)

    diff = diff_scans(base, head)
    assert not diff.fixed and not diff.introduced and not diff.persisting


def test_an_ai_suppressed_finding_is_excluded(user):
    base = _scan(user, version="1.0")
    head = _scan(user, version="2.0", when_offset=10)
    _finding(base, fp="fp", ai_suppressed=True)
    _finding(head, fp="fp", ai_suppressed=True)
    assert not diff_scans(base, head).persisting


def test_identical_scans_show_only_persisting(user):
    base = _scan(user, version="1.0")
    head = _scan(user, version="1.0-rebuild", when_offset=10)
    for fp in ("a", "b", "c"):
        _finding(base, fp=fp)
        _finding(head, fp=fp)
    diff = diff_scans(base, head)
    assert len(diff.persisting) == 3
    assert diff.summary()["net_weighted_change"] == 0


# -- the view and its discovery ----------------------------------------------
def test_the_detail_page_offers_to_compare_with_the_previous_scan(client, user, settings):
    settings.OPEN_ACCESS = True
    base = _scan(user, version="1.0", when_offset=0)
    head = _scan(user, version="2.0", when_offset=10)
    _finding(base, fp="x")
    _finding(head, fp="x")

    body = client.get(reverse("scans:detail", args=[head.pk])).content.decode()
    assert reverse("scans:compare", args=[base.pk, head.pk]) in body
    assert "Oldingi versiya bilan solishtirish" in body


def test_the_first_scan_of_a_package_offers_no_comparison(client, user, settings):
    settings.OPEN_ACCESS = True
    only = _scan(user, version="1.0")
    body = client.get(reverse("scans:detail", args=[only.pk])).content.decode()
    assert "solishtirish" not in body.lower()


def test_the_compare_page_renders_the_three_buckets(client, user, settings):
    settings.OPEN_ACCESS = True
    base = _scan(user, version="1.0", when_offset=0)
    head = _scan(user, version="2.0", when_offset=10)
    _finding(base, rule="M02_ALLOW_BACKUP", fp="fixed", severity="MEDIUM", rank=3)
    _finding(base, rule="M01_DEBUGGABLE", fp="kept")
    _finding(head, rule="M01_DEBUGGABLE", fp="kept")
    _finding(head, rule="C04_HARDCODED_KEY", fp="new", severity="CRITICAL", rank=5)

    body = client.get(reverse("scans:compare", args=[base.pk, head.pk])).content.decode()
    assert "Tuzatilgan" in body
    assert "Yangi paydo boʻlgan" in body
    assert "Hali ochiq" in body


def test_comparison_is_scoped_to_scans_the_user_can_see(client, django_user_model, user, settings):
    settings.OPEN_ACCESS = False
    base = _scan(user, version="1.0")
    head = _scan(user, version="2.0", when_offset=10)
    intruder = django_user_model.objects.create_user(username="bob", password="pw-bob-123456")
    client.force_login(intruder)
    assert client.get(reverse("scans:compare", args=[base.pk, head.pk])).status_code == 404
