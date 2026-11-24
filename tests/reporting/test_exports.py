"""
The report artefacts: standalone HTML, PDF, SARIF 2.1.0 and raw JSON.

Two properties matter beyond "it renders". An export must agree with the report
— a finding the AI suppressed is marked suppressed in the SARIF, not quietly
dropped — and a stored file must be rebuilt when the scan changes under it,
because an audit document that contradicts the page it came from is worse than a
slow one.
"""
from __future__ import annotations

import json

import pytest
from django.urls import reverse
from django.utils import timezone

from apkaudit.ai.models import AITriage, AITriageRun, RunStatus
from apkaudit.findings.models import Finding, TriageState
from apkaudit.projects.models import Artifact, AuthorisationBasis
from apkaudit.reporting import store
from apkaudit.reporting.json_export import json_report
from apkaudit.reporting.models import Report, ReportFormat
from apkaudit.reporting.sarif import sarif_log
from apkaudit.scans.models import EngineRun, Scan, ScanStatus

pytestmark = pytest.mark.django_db


@pytest.fixture
def scan(user):
    artifact = Artifact.objects.create(
        owner=user, sha256="d" * 64, size_bytes=4096, original_filename="app-release.apk",
        stored_relpath="dd/app.apk", package_name="com.example.app", version_name="2.1",
        version_code="21", min_sdk=21, target_sdk=34,
        authorisation_basis=AuthorisationBasis.OWNER, authorisation_attested_at=timezone.now(),
    )
    scan = Scan.objects.create(
        artifact=artifact, owner=user, status=ScanStatus.COMPLETED, risk_score=42, risk_grade="D",
        started_at=timezone.now(), finished_at=timezone.now(),
        summary={"total": 3, "by_severity": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1}},
        envelope_flags=["OBFUSCATED", "NATIVE_CODE_PRESENT"],
        tool_versions={"rule_pack": "2026.11.1", "androguard": "4.1.4", "jadx": "available"},
        config_snapshot={"engines": ["E1_MANIFEST"], "decompile": True},
        metadata={"permissions": ["android.permission.READ_SMS"]},
    )
    EngineRun.objects.create(scan=scan, engine_id="E1_MANIFEST", name="Manifest", status="SUCCEEDED",
                             duration_s=0.4, finding_count=1, order=0)
    EngineRun.objects.create(scan=scan, engine_id="E3_PRIVACY_FLOW", name="Privacy", status="TIMED_OUT",
                             duration_s=600.0, finding_count=1, order=1, error="Exceeded its budget")

    critical = Finding.objects.create(
        scan=scan, engine_id="E4_CRYPTO", rule_id="C04_HARDCODED_KEY", title="Hardcoded key",
        severity="CRITICAL", severity_rank=5, confidence="HIGH", description="A constant key is used.",
        remediation="Use the Android Keystore.", masvs=["MASVS-CRYPTO-1"], cwe=[798],
        fingerprint="fp-crit", evidence=[{
            "kind": "CODE_SITE", "locator": "Lcom/example/Crypto;->enc()V @0x12",
            "summary": "SecretKeySpec(byte[], String)",
            "detail": {"class": "Lcom/example/Crypto;", "method": "enc"}}],
    )
    Finding.objects.create(
        scan=scan, engine_id="E3_PRIVACY_FLOW", rule_id="P03_SOURCE_TO_SINK",
        title="Location reaches the network", severity="HIGH", severity_rank=4, confidence="MEDIUM",
        description="A location read reaches an HTTP call.", remediation="Remove it.",
        masvs=["MASVS-PRIVACY-1"], cwe=[359], data_category="LOCATION", fingerprint="fp-high",
        evidence=[{"kind": "MANIFEST_NODE", "locator": "AndroidManifest.xml:42",
                   "summary": "uses-permission ACCESS_FINE_LOCATION", "detail": {}}],
    )
    hidden = Finding.objects.create(
        scan=scan, engine_id="E1_MANIFEST", rule_id="M09_MIN_SDK_LOW", title="Low minimum SDK",
        severity="MEDIUM", severity_rank=3, confidence="MEDIUM", description="minSdk is low.",
        remediation="Raise it.", fingerprint="fp-med", ai_verdict="FALSE_POSITIVE",
        ai_suppressed=True, evidence=[{"kind": "MANIFEST_NODE", "locator": "AndroidManifest.xml",
                                      "summary": "minSdk 19", "detail": {"file": "AndroidManifest.xml"}}],
    )
    run = AITriageRun.objects.create(
        scan=scan, status=RunStatus.SUCCEEDED, provider_used="anthropic",
        model_id="claude-opus-5-5", prompt_version="triage.v1", assessed_count=2,
        suppressed_count=1, eligible_count=3, selected_count=2,
        input_tokens=1200, output_tokens=200, finished_at=timezone.now(),
    )
    AITriage.objects.create(
        finding=critical, run=run, verdict="TRUE_POSITIVE", verdict_confidence=0.95,
        reasoning="The slice ends in a 32-byte literal.", impact="All ciphertext is readable.",
        provider="anthropic", model_id="claude-opus-5-5", prompt_version="triage.v1")
    AITriage.objects.create(
        finding=hidden, run=run, verdict="FALSE_POSITIVE", verdict_confidence=0.92,
        reasoning="The build overrides minSdk to 24.", provider="anthropic",
        model_id="claude-opus-5-5", prompt_version="triage.v1", suppressed=True)
    return scan


# -- SARIF --------------------------------------------------------------------
def test_sarif_has_the_shape_a_consumer_expects(scan):
    log = sarif_log(scan)
    assert log["version"] == "2.1.0"
    assert log["$schema"].endswith("sarif-schema-2.1.0.json")
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "AMAS"
    assert run["tool"]["driver"]["version"] == "2026.11.1"
    assert len(run["results"]) == 3
    # Every result's ruleIndex must resolve into the driver's rule list, or a
    # viewer shows the wrong rule next to a finding.
    rules = run["tool"]["driver"]["rules"]
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_sarif_levels_follow_severity(scan):
    results = {r["ruleId"]: r for r in sarif_log(scan)["runs"][0]["results"]}
    assert results["C04_HARDCODED_KEY"]["level"] == "error"
    assert results["P03_SOURCE_TO_SINK"]["level"] == "error"
    assert results["M09_MIN_SDK_LOW"]["level"] == "warning"
    assert results["C04_HARDCODED_KEY"]["properties"]["security-severity"] == "9.5"
    # Confidence has no SARIF level, so it travels in properties rather than
    # being silently folded into severity.
    assert results["P03_SOURCE_TO_SINK"]["properties"]["confidence"] == "MEDIUM"


def test_a_suppressed_finding_is_exported_as_suppressed_not_dropped(scan):
    results = {r["ruleId"]: r for r in sarif_log(scan)["runs"][0]["results"]}
    suppressions = results["M09_MIN_SDK_LOW"]["suppressions"]
    assert suppressions[0]["kind"] == "external"
    assert "AI triage" in suppressions[0]["justification"]
    assert "overrides minSdk" in suppressions[0]["justification"]
    assert "suppressions" not in results["C04_HARDCODED_KEY"]


def test_human_triage_is_also_a_suppression(scan):
    finding = Finding.objects.get(rule_id="P03_SOURCE_TO_SINK")
    finding.triage_state = TriageState.FALSE_POSITIVE
    finding.triage_note = "The sink is a local debug log."
    finding.save(update_fields=["triage_state", "triage_note"])

    results = {r["ruleId"]: r for r in sarif_log(scan)["runs"][0]["results"]}
    assert "local debug log" in results["P03_SOURCE_TO_SINK"]["suppressions"][0]["justification"]


def test_sarif_locations_use_files_where_known_and_methods_otherwise(scan):
    results = {r["ruleId"]: r for r in sarif_log(scan)["runs"][0]["results"]}
    bytecode = results["C04_HARDCODED_KEY"]["locations"][0]
    assert bytecode["logicalLocations"][0]["fullyQualifiedName"] == "com.example.Crypto.enc"

    manifest = results["P03_SOURCE_TO_SINK"]["locations"][0]["physicalLocation"]
    assert manifest["artifactLocation"]["uri"] == "AndroidManifest.xml"
    assert manifest["region"]["startLine"] == 42


def test_sarif_fingerprints_are_the_engines_own(scan):
    results = {r["ruleId"]: r for r in sarif_log(scan)["runs"][0]["results"]}
    assert results["C04_HARDCODED_KEY"]["partialFingerprints"]["amasRuleFingerprint/v1"] == "fp-crit"


def test_sarif_carries_the_confidence_envelope(scan):
    """A CI job that treats a clean SARIF as proof of safety needs to see this."""
    props = sarif_log(scan)["runs"][0]["properties"]
    assert props["analysisConfidenceEnvelope"] == ["OBFUSCATED", "NATIVE_CODE_PRESENT"]
    assert props["riskGrade"] == "D"


def test_sarif_reports_a_timed_out_engine_as_a_notification(scan):
    notes = sarif_log(scan)["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    timed_out = next(n for n in notes if n["descriptor"]["id"] == "E3_PRIVACY_FLOW")
    assert timed_out["level"] == "warning"
    assert "TIMED_OUT" in timed_out["message"]["text"]


def test_sarif_records_the_artifact_hash(scan):
    artifact = sarif_log(scan)["runs"][0]["artifacts"][0]
    assert artifact["hashes"]["sha-256"] == "d" * 64
    assert artifact["location"]["uri"] == "app-release.apk"


def test_sarif_is_json_serialisable(scan):
    json.dumps(sarif_log(scan))          # must not raise


# -- JSON ---------------------------------------------------------------------
def test_json_export_carries_everything_needed_to_reproduce_the_scan(scan):
    data = json_report(scan)
    assert data["schema"] == "amas-report/1"
    assert data["scan"]["config_snapshot"]["decompile"] is True
    assert data["scan"]["tool_versions"]["rule_pack"] == "2026.11.1"
    assert data["scan"]["analysis_confidence_envelope"] == ["OBFUSCATED", "NATIVE_CODE_PRESENT"]
    assert data["artifact"]["authorisation_basis"] == "OWNER"
    assert len(data["engine_runs"]) == 2
    assert len(data["findings"]) == 3


def test_json_export_keeps_full_evidence_and_the_assessment(scan):
    data = json_report(scan)
    crit = next(f for f in data["findings"] if f["rule_id"] == "C04_HARDCODED_KEY")
    assert crit["evidence"][0]["detail"]["method"] == "enc"
    assert crit["ai"]["verdict"] == "TRUE_POSITIVE"
    assert crit["ai"]["model_id"] == "claude-opus-5-5"
    high = next(f for f in data["findings"] if f["rule_id"] == "P03_SOURCE_TO_SINK")
    assert high["ai"] is None, "a finding with no assessment must export null, not an empty object"


def test_json_export_includes_suppressed_findings(scan):
    data = json_report(scan)
    hidden = next(f for f in data["findings"] if f["rule_id"] == "M09_MIN_SDK_LOW")
    assert hidden["ai_suppressed"] is True
    assert hidden["ai"]["reasoning"]


# -- storage ------------------------------------------------------------------
def test_a_stored_report_records_its_checksum(scan):
    report = store.build(scan, ReportFormat.JSON)
    assert report.path.exists()
    assert report.size_bytes == len(report.path.read_bytes())
    assert report.verify() is True


def test_an_unchanged_scan_serves_the_stored_file(scan):
    first = store.get_or_build(scan, ReportFormat.SARIF)
    generated = first.generated_at
    second = store.get_or_build(scan, ReportFormat.SARIF)
    assert second.pk == first.pk
    assert second.generated_at == generated, "an unchanged scan should not re-render"


def test_triaging_a_finding_makes_the_stored_report_stale(scan):
    """
    The case a time-based cache gets wrong: the scan is long finished, but what
    the report should say just changed.
    """
    before = store.get_or_build(scan, ReportFormat.JSON)
    finding = Finding.objects.get(rule_id="P03_SOURCE_TO_SINK")
    finding.triage_state = TriageState.FALSE_POSITIVE
    finding.save(update_fields=["triage_state"])

    after = store.get_or_build(scan, ReportFormat.JSON)
    assert after.source_digest != before.source_digest
    data = json.loads(after.path.read_text(encoding="utf-8"))
    assert next(f for f in data["findings"]
                if f["rule_id"] == "P03_SOURCE_TO_SINK")["triage_state"] == "FALSE_POSITIVE"


def test_a_tampered_file_is_rebuilt_rather_than_served(scan):
    report = store.get_or_build(scan, ReportFormat.JSON)
    report.path.write_bytes(b'{"findings": []}')
    assert report.verify() is False

    rebuilt = store.get_or_build(scan, ReportFormat.JSON)
    assert rebuilt.verify() is True
    assert len(json.loads(rebuilt.path.read_text(encoding="utf-8"))["findings"]) == 3


def test_a_deleted_file_is_rebuilt(scan):
    report = store.get_or_build(scan, ReportFormat.JSON)
    report.path.unlink()
    assert store.get_or_build(scan, ReportFormat.JSON).path.exists()


def test_one_row_per_scan_and_format(scan):
    for _ in range(3):
        store.build(scan, ReportFormat.JSON)
        store.build(scan, ReportFormat.SARIF)
    assert Report.objects.filter(scan=scan).count() == 2


# -- the standalone HTML document --------------------------------------------
def test_the_standalone_html_report_depends_on_nothing_external(scan):
    """
    An archived report must still render years later on a machine that cannot
    reach this server — so no stylesheet link, no web font, no navigation.
    """
    html = store.render(scan, ReportFormat.HTML).decode()
    assert "<!doctype html>" in html.lower()
    assert "fonts.googleapis.com" not in html
    assert "<link" not in html
    assert "/static/" not in html
    assert "@page" in html, "the print stylesheet should be inlined"
    assert "Xavfsizlik auditi hisoboti" in html


def test_the_standalone_document_contains_the_findings_and_the_ai_block(scan):
    html = store.render(scan, ReportFormat.HTML).decode()
    assert "Hardcoded key" in html or "C04_HARDCODED_KEY" in html
    assert "AI bahosi" in html
    assert "claude-opus-5-5" in html
    assert "Sunʼiy intellekt tomonidan yozilgan" in html


@pytest.mark.parametrize("fmt", ["html"])
def test_no_template_comment_leaks_into_the_document(scan, fmt):
    """
    Django's `{# … #}` is a *single-line* comment; a multi-line one is not a
    comment at all and is emitted as text. Two of them shipped that way and
    printed their own explanation into the middle of the PDF, which is how this
    test came to exist.
    """
    html = store.render(scan, fmt).decode()
    for marker in ("{#", "#}", "{% comment", "endcomment", "{{", "{%"):
        assert marker not in html, f"{marker!r} survived into the rendered document"


def test_no_template_comment_leaks_into_the_report_page(client, scan, settings):
    settings.OPEN_ACCESS = True
    body = client.get(reverse("scans:report", args=[scan.pk])).content.decode()
    assert "{#" not in body and "{% comment" not in body


def test_the_standalone_document_has_no_links_to_this_server(scan):
    """In a PDF a link to /findings/3/ points at a server the reader may not have."""
    html = store.render(scan, ReportFormat.HTML).decode()
    assert 'href="/findings/' not in html
    assert "Low minimum SDK" in html          # still listed, just not as a link


# -- the views ----------------------------------------------------------------
def test_downloading_each_format_works(client, django_user_model, scan, settings):
    settings.OPEN_ACCESS = True
    for fmt in ("json", "sarif", "html"):
        r = client.get(reverse("scans:report_file", args=[scan.pk, fmt]))
        assert r.status_code == 200, fmt
        assert r["X-Report-SHA256"]
        assert "attachment" in r["Content-Disposition"]
        assert f"scan{scan.pk}.{fmt}" in r["Content-Disposition"]
    r = client.get(reverse("scans:report_file", args=[scan.pk, "sarif"]))
    assert r["Content-Type"] == "application/sarif+json"


def test_an_unknown_format_is_404(client, scan, settings):
    settings.OPEN_ACCESS = True
    assert client.get(reverse("scans:report_file", args=[scan.pk, "docx"])).status_code == 404


def test_a_report_of_another_users_scan_is_404(client, django_user_model, scan, settings):
    settings.OPEN_ACCESS = False
    intruder = django_user_model.objects.create_user(username="bob", password="pw-bob-123456")
    client.force_login(intruder)
    assert client.get(reverse("scans:report_file", args=[scan.pk, "json"])).status_code == 404


def test_a_running_scan_has_no_report_yet(client, scan, settings):
    settings.OPEN_ACCESS = True
    scan.status = ScanStatus.RUNNING
    scan.save(update_fields=["status"])
    assert client.get(reverse("scans:report_file", args=[scan.pk, "json"])).status_code == 400


def test_the_report_page_links_every_format(client, scan, settings):
    settings.OPEN_ACCESS = True
    body = client.get(reverse("scans:report", args=[scan.pk])).content.decode()
    for fmt in ("pdf", "html", "sarif", "json"):
        assert reverse("scans:report_file", args=[scan.pk, fmt]) in body


# -- PDF ----------------------------------------------------------------------
def test_pdf_either_renders_or_explains_itself(client, scan, settings):
    """
    WeasyPrint needs native libraries the container has and a dev box may not.
    Both outcomes are acceptable; a traceback is not.
    """
    settings.OPEN_ACCESS = True
    from apkaudit.reporting.pdf import pdf_available

    r = client.get(reverse("scans:report_file", args=[scan.pk, "pdf"]))
    if pdf_available()[0]:
        assert r.status_code == 200
        assert r["Content-Type"] == "application/pdf"
        assert b"".join(r.streaming_content)[:5] == b"%PDF-"
    else:
        assert r.status_code == 503
        body = r.content.decode()
        assert "WeasyPrint" in body
        assert "Chop etish" in body          # tells the reader what to do instead


def test_the_pdf_source_document_is_built_from_the_same_body(scan):
    """The PDF and the web report share one template, so they cannot diverge."""
    from apkaudit.reporting.pdf import render_html

    html = render_html(scan)
    assert "Xavfsizlik auditi hisoboti" in html
    assert "Hardcoded key" in html or "C04_HARDCODED_KEY" in html
    assert "@page" in html
