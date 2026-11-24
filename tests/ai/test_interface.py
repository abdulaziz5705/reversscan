"""
How an assessment reads on the pages and in the report.

The thing being protected here is the reader's ability to tell proof from
opinion. Every place an AI assessment appears it must be labelled, it must carry
its model and prompt version, and it must not be able to look like the
analyser's own verdict.
"""
from __future__ import annotations

import pytest
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from apkaudit.ai.models import AIFeedback, AITriage, AITriageRun, RunStatus
from apkaudit.findings.models import Finding
from apkaudit.projects.models import Artifact, AuthorisationBasis
from apkaudit.scans.models import AuditEvent, Scan, ScanStatus

pytestmark = pytest.mark.django_db
OPEN = override_settings(OPEN_ACCESS=True)


@pytest.fixture
def assessed(user):
    """A completed scan with one HIGH finding, assessed, and one suppressed MEDIUM."""
    artifact = Artifact.objects.create(
        owner=user, sha256="b" * 64, size_bytes=2048, original_filename="app.apk",
        stored_relpath="bb/app.apk", package_name="com.example.app", min_sdk=21, target_sdk=34,
        authorisation_basis=AuthorisationBasis.OWNER, authorisation_attested_at=timezone.now(),
    )
    scan = Scan.objects.create(artifact=artifact, owner=user, status=ScanStatus.COMPLETED,
                               risk_score=14, risk_grade="B",
                               summary={"total": 2, "by_severity": {"HIGH": 1, "MEDIUM": 1}})
    run = AITriageRun.objects.create(
        scan=scan, status=RunStatus.SUCCEEDED, provider_requested="anthropic",
        provider_used="anthropic", model_id="claude-opus-5-5", prompt_version="triage.v1",
        eligible_count=2, selected_count=2, assessed_count=2, suppressed_count=1,
        input_tokens=1800, output_tokens=240, injection_count=1,
        started_at=timezone.now(), finished_at=timezone.now(),
    )
    shown = Finding.objects.create(
        scan=scan, engine_id="E3_PRIVACY_FLOW", rule_id="P03_SOURCE_TO_SINK",
        title="Location reaches the network", severity="HIGH", severity_rank=4, confidence="HIGH",
        description="A location read reaches an HTTP call.", remediation="Remove the call.",
        masvs=["MASVS-PRIVACY-1"], cwe=[359], data_category="LOCATION", fingerprint="fp-shown",
        # The denormalised mirror apkaudit.ai.triage writes alongside the
        # assessment; set here because this fixture builds the rows directly.
        ai_verdict="TRUE_POSITIVE",
        evidence=[{"kind": "CODE_SITE", "locator": "Lcom/x/A;->send()V", "summary": "source",
                   "detail": {"category": "LOCATION"}}],
    )
    AITriage.objects.create(
        finding=shown, run=run, verdict="TRUE_POSITIVE", verdict_confidence=0.93,
        reasoning="The register trace shows the coordinates reaching the request body.",
        exploitability="Runs on every app start; no user action needed.",
        impact="The user's precise position is sent to a third party.",
        remediation="Stop sending coordinates, or ask for consent first.",
        provider="anthropic", model_id="claude-opus-5-5", prompt_version="triage.v1",
        injection_suspected=True, injection_flags=["instruction_override"],
    )
    hidden = Finding.objects.create(
        scan=scan, engine_id="E1_MANIFEST", rule_id="M09_MIN_SDK_LOW",
        title="Low minimum SDK", severity="MEDIUM", severity_rank=3, confidence="MEDIUM",
        description="minSdkVersion is below the hardening threshold.", remediation="Raise it.",
        fingerprint="fp-hidden", ai_verdict="FALSE_POSITIVE", ai_suppressed=True,
        evidence=[{"kind": "MANIFEST_NODE", "locator": "AndroidManifest.xml", "summary": "minSdk 19",
                   "detail": {}}],
    )
    AITriage.objects.create(
        finding=hidden, run=run, verdict="FALSE_POSITIVE", verdict_confidence=0.91,
        reasoning="The manifest sets minSdk 19 but the build also sets 24; the lower value is dead.",
        provider="anthropic", model_id="claude-opus-5-5", prompt_version="triage.v1",
        suppressed=True,
    )
    return {"scan": scan, "run": run, "shown": shown, "hidden": hidden}


# -- the finding page ---------------------------------------------------------
@OPEN
def test_the_finding_page_labels_the_assessment_as_ai_written(client, assessed):
    body = client.get(reverse("findings:detail", args=[assessed["shown"].pk])).content.decode()
    assert "AI bahosi" in body
    assert "Sunʼiy intellekt tomonidan yozilgan" in body
    assert "Haqiqiy topilma" in body                      # the verdict, translated
    assert "ishonch 93%" in body
    assert "claude-opus-5-5" in body                      # provenance is on the page
    assert "triage.v1" in body


@OPEN
def test_the_rule_text_and_the_ai_text_are_both_present_and_distinct(client, assessed):
    body = client.get(reverse("findings:detail", args=[assessed["shown"].pk])).content.decode()
    assert "A location read reaches an HTTP call." in body or "Bu nimani anglatadi" in body
    assert "coordinates reaching the request body" in body
    # The AI's remediation is inside the assessment panel, after its label.
    assert body.index("AI bahosi") < body.index("Stop sending coordinates")


@OPEN
def test_an_injection_attempt_is_reported_to_the_reader(client, assessed):
    body = client.get(reverse("findings:detail", args=[assessed["shown"].pk])).content.decode()
    assert "buyruqqa oʻxshash matn" in body
    assert "instruction_override" in body


@OPEN
def test_a_finding_without_an_assessment_renders_fine(client, assessed):
    """Most findings are never sent to a model; their pages must not break."""
    plain = Finding.objects.create(
        scan=assessed["scan"], engine_id="E1_MANIFEST", rule_id="M02_ALLOW_BACKUP",
        title="Backup allowed", severity="LOW", severity_rank=2, confidence="HIGH",
        fingerprint="fp-plain", evidence=[],
    )
    body = client.get(reverse("findings:detail", args=[plain.pk])).content.decode()
    assert "Backup allowed" in body or "M02_ALLOW_BACKUP" in body
    assert "AI bahosi" not in body


# -- the scan page ------------------------------------------------------------
@OPEN
def test_the_scan_page_shows_the_run_and_hides_what_the_ai_suppressed(client, assessed):
    body = client.get(reverse("scans:detail", args=[assessed["scan"].pk])).content.decode()
    assert "AI bahosi" in body
    assert "Location reaches the network" in body
    assert "Low minimum SDK" not in body, "a suppressed finding must not be in the default list"
    assert "topilma yaratmaydi" in body          # the contract, stated on the page


@OPEN
def test_the_suppressed_finding_is_one_click_away(client, assessed):
    url = reverse("scans:detail", args=[assessed["scan"].pk]) + "?fp=1"
    body = client.get(url).content.decode()
    assert "Low minimum SDK" in body
    assert "AI yashirgan" in body


@OPEN
def test_findings_can_be_filtered_by_verdict_and_by_data_category(client, assessed):
    base = reverse("scans:detail", args=[assessed["scan"].pk])
    body = client.get(base + "?verdict=TRUE_POSITIVE").content.decode()
    assert "Location reaches the network" in body

    body = client.get(base + "?category=LOCATION").content.decode()
    assert "Location reaches the network" in body

    body = client.get(base + "?category=SMS").content.decode()
    assert "Location reaches the network" not in body


@OPEN
def test_the_status_endpoint_reports_the_ai_pass(client, assessed):
    data = client.get(reverse("scans:status", args=[assessed["scan"].pk])).json()
    assert data["ai"]["status"] == "SUCCEEDED"
    assert data["ai"]["assessed"] == 2
    assert data["ai"]["pending"] is False


# -- the report ---------------------------------------------------------------
@OPEN
def test_the_report_states_the_ai_provenance(client, assessed):
    body = client.get(reverse("scans:report", args=[assessed["scan"].pk])).content.decode()
    assert "AI qatlami haqida" in body
    assert "claude-opus-5-5" in body
    assert "Promt versiyasi" in body
    assert "jiddiylik darajasini oʻzgartirmaydi" in body


@OPEN
def test_the_report_lists_suppressed_findings_with_their_reasons(client, assessed):
    body = client.get(reverse("scans:report", args=[assessed["scan"].pk])).content.decode()
    assert "AI soxta deb hisoblagan topilmalar" in body
    assert "Low minimum SDK" in body
    assert "the lower value is dead" in body
    assert "Kritik darajadagi topilmalar hech qachon" in body


@OPEN
def test_the_report_groups_findings_by_data_category(client, assessed):
    body = client.get(reverse("scans:report", args=[assessed["scan"].pk])).content.decode()
    assert "Qaysi turdagi maʼlumotga tegishli" in body
    assert "Joylashuv" in body
    # And says plainly what that does not prove.
    assert "yuborilgani isbotlangani degani emas" in body


@OPEN
def test_a_report_without_ai_says_so_rather_than_leaving_a_gap(client, assessed):
    AITriage.objects.all().delete()
    AITriageRun.objects.all().delete()
    body = client.get(reverse("scans:report", args=[assessed["scan"].pk])).content.decode()
    assert "AI qatlami haqida" in body
    assert "ishlatilmagan" in body
    assert "Location reaches the network" in body      # the audit is still complete


# -- feedback -----------------------------------------------------------------
@OPEN
def test_disagreeing_with_the_ai_is_recorded(client, assessed):
    r = client.post(reverse("findings:ai_feedback", args=[assessed["shown"].pk]),
                    {"agreement": "DISAGREE", "note": "the sink is a local log, not the network"})
    assert r.status_code == 302
    feedback = AIFeedback.objects.get()
    assert feedback.agreement == "DISAGREE"
    assert "local log" in feedback.note
    assert AuditEvent.objects.filter(action="AI_FEEDBACK").exists()


@OPEN
def test_feedback_does_not_change_the_finding(client, assessed):
    finding = assessed["shown"]
    client.post(reverse("findings:ai_feedback", args=[finding.pk]), {"agreement": "DISAGREE"})
    finding.refresh_from_db()
    assert finding.severity == "HIGH"
    assert finding.triage_state == "OPEN"
    assert finding.ai_suppressed is False


@OPEN
def test_an_invalid_agreement_value_is_refused(client, assessed):
    client.post(reverse("findings:ai_feedback", args=[assessed["shown"].pk]),
                {"agreement": "WHATEVER"})
    assert not AIFeedback.objects.exists()


# -- the API ------------------------------------------------------------------
def test_the_api_nests_the_assessment_under_its_finding(api, assessed):
    data = api.get(f"/api/v1/findings/{assessed['shown'].pk}/").json()
    assert data["ai_verdict"] == "TRUE_POSITIVE"
    assert data["data_category"] == "LOCATION"
    assert data["ai_triage"]["model_id"] == "claude-opus-5-5"
    assert data["ai_triage"]["injection_suspected"] is True
    # The rule's own fields are untouched and separate.
    assert data["severity"] == "HIGH"
    assert data["remediation"] == "Remove the call."


def test_the_api_exposes_the_run_on_the_scan(api, assessed):
    data = api.get(f"/api/v1/scans/{assessed['scan'].pk}/").json()
    assert data["ai_run"]["status"] == "SUCCEEDED"
    assert data["ai_run"]["suppressed_count"] == 1
    assert data["ai_run"]["input_tokens"] == 1800


def test_the_api_can_filter_findings_by_verdict(api, assessed):
    url = f"/api/v1/scans/{assessed['scan'].pk}/findings/?ai_verdict=FALSE_POSITIVE"
    rows = api.get(url).json()["results"]
    assert [r["rule_id"] for r in rows] == ["M09_MIN_SDK_LOW"]


def test_a_scan_without_ai_serialises_with_a_null_run(api, user):
    artifact = Artifact.objects.create(
        owner=user, sha256="c" * 64, size_bytes=10, original_filename="x.apk",
        stored_relpath="cc/x.apk", authorisation_basis=AuthorisationBasis.OWNER,
        authorisation_attested_at=timezone.now())
    scan = Scan.objects.create(artifact=artifact, owner=user, status=ScanStatus.COMPLETED)
    assert api.get(f"/api/v1/scans/{scan.pk}/").json()["ai_run"] is None
