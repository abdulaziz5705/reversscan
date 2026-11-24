"""
E4 through the full Django + Celery pipeline on an APK that carries real DEX.

The engine's own tests cover detection; these cover persistence: that findings
survive the correlate/scoring/serialise path with their slicing evidence intact.
"""
import pytest

from apkaudit.findings.models import Finding
from apkaudit.scans.models import Scan

pytestmark = pytest.mark.django_db


def _scan(api, upload):
    r = api.post("/api/v1/scans/", {
        "apk": upload, "authorisation_basis": "RESEARCH", "attest": "true", "decompile": "false",
    }, format="multipart")
    assert r.status_code == 202, r.content
    return Scan.objects.get(pk=r.json()["id"])


@pytest.fixture
def crypto_scan(api, crypto_upload):
    scan = _scan(api, crypto_upload)
    assert scan.status == "COMPLETED", scan.error
    return scan


def test_every_engine_runs_when_dex_is_present(crypto_scan):
    from apkaudit.engines.registry import ENGINE_ORDER
    runs = {er.engine_id: er.status for er in crypto_scan.engine_runs.all()}
    assert runs == dict.fromkeys(ENGINE_ORDER, "SUCCEEDED")
    assert "NO_DEX" not in crypto_scan.envelope_flags


def test_crypto_findings_are_persisted(crypto_scan):
    rules = set(Finding.objects.filter(scan=crypto_scan).values_list("rule_id", flat=True))
    expected = {
        "C01_WEAK_HASH", "C02_ECB_MODE", "C02_ECB_DEFAULT", "C03_STATIC_IV",
        "C04_HARDCODED_KEY", "C06_SEEDED_SECURE_RANDOM", "C07_WEAK_PBE",
        "C08_TRUST_ALL_MANAGER", "C09_PERMISSIVE_HOSTNAME_VERIFIER",
        "C10_BROKEN_CIPHER", "C13_OBSOLETE_TLS",
    }
    missing = expected - rules
    assert not missing, f"crypto rules lost between engine and database: {sorted(missing)}"


def test_slicing_evidence_survives_persistence(crypto_scan):
    f = Finding.objects.get(scan=crypto_scan, rule_id="C04_HARDCODED_KEY")
    detail = f.evidence[0]["detail"]
    assert detail["slice_value"] == "MySuperSecretAesKey2026!"
    assert detail["slice_kind"] == "BYTES_FROM_LITERAL"
    assert any("const-string" in line for line in detail["provenance"])
    assert f.severity == "CRITICAL"
    assert ">>" in f.evidence[0]["snippet"]


def test_standards_mapping_is_persisted(crypto_scan):
    # Both checkServerTrusted and checkClientTrusted are empty, so C08 fires twice
    # — each no-op validation method is its own finding.
    findings = list(Finding.objects.filter(scan=crypto_scan, rule_id="C08_TRUST_ALL_MANAGER"))
    assert len(findings) == 2
    methods = {f.evidence[0]["detail"]["method"] for f in findings}
    assert methods == {"checkServerTrusted", "checkClientTrusted"}
    f = findings[0]
    assert "MASVS-NETWORK-1" in f.masvs
    assert 295 in f.cwe
    assert f.masvs_groups == ["MASVS-NETWORK"]


def test_library_attribution_is_persisted(crypto_scan):
    sdk = Finding.objects.filter(scan=crypto_scan, attribution="THIRD_PARTY_SDK", sdk_name="AppsFlyer")
    assert sdk.exists(), "the bundled-SDK crypto finding lost its attribution"
    assert Finding.objects.filter(scan=crypto_scan, attribution="APP_CODE").exists()


def test_report_renders_crypto_findings(client, user, crypto_scan):
    from django.urls import reverse
    client.force_login(user)
    r = client.get(reverse("scans:report", args=[crypto_scan.pk]))
    assert r.status_code == 200
    body = r.content.decode()
    assert "C04_HARDCODED_KEY" in body
    assert "MASVS-CRYPTO" in body
    # The rule title is shown translated, from the catalogue keyed by rule id
    assert "Kodga yozib qoʻyilgan kriptografik kalit" in body
    # The attribution split is what makes the report readable
    assert "Ulangan kutubxonalarda" in body


def test_risk_grade_reflects_critical_findings(crypto_scan):
    assert crypto_scan.risk_grade == "F"
    assert crypto_scan.summary["by_severity"]["CRITICAL"] >= 3
    assert crypto_scan.summary["by_engine"]["E4_CRYPTO"] > 5
