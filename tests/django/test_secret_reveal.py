"""
The audited reveal path.

The guarantee under test: plaintext secrets are not in the database, the real
value is recoverable from the artifact on demand, and every access leaves an
audit record naming the actor.
"""
import pytest
from django.urls import reverse

from apkaudit.findings.models import Finding
from apkaudit.scans.models import AuditEvent, Scan
from tests.fixtures.apk_builder import SECRET_FIXTURES

pytestmark = pytest.mark.django_db


def _scan(api, upload):
    r = api.post("/api/v1/scans/", {
        "apk": upload, "authorisation_basis": "OWNER", "attest": "true", "decompile": "false",
    }, format="multipart")
    assert r.status_code == 202, r.content
    return Scan.objects.get(pk=r.json()["id"])


@pytest.fixture
def secret_finding(api, secrets_upload):
    scan = _scan(api, secrets_upload)
    assert scan.status == "COMPLETED", scan.error
    f = Finding.objects.filter(scan=scan, rule_id="K01_HARDCODED_CREDENTIAL").first()
    assert f is not None, "no secrets findings were persisted"
    return f


def test_secrets_engine_runs_in_the_pipeline(api, secrets_upload):
    scan = _scan(api, secrets_upload)
    runs = {er.engine_id: er.status for er in scan.engine_runs.all()}
    assert runs["E5_SECRETS"] == "SUCCEEDED"
    rules = set(Finding.objects.filter(scan=scan).values_list("rule_id", flat=True))
    assert {"K01_HARDCODED_CREDENTIAL", "K03_PRIVATE_KEY_MATERIAL", "K05_BACKEND_CREDENTIAL"} <= rules


def test_database_holds_no_plaintext_secret(api, secrets_upload):
    """
    Serialise every persisted finding and assert no fixture secret appears. This
    is the storage guarantee at the database layer rather than the engine layer.
    """
    import json
    scan = _scan(api, secrets_upload)
    rows = list(Finding.objects.filter(scan=scan).values("evidence", "extra", "description", "title"))
    blob = json.dumps(rows, default=str)
    leaked = [name for name, value in SECRET_FIXTURES.items() if len(value) >= 12 and value in blob]
    assert not leaked, f"plaintext secrets persisted to the database: {leaked}"


def test_reveal_returns_the_value_and_writes_an_audit_event(client, user, secret_finding):
    client.force_login(user)
    r = client.post(reverse("findings:reveal", args=[secret_finding.pk]), follow=True)
    assert r.status_code == 200

    event = AuditEvent.objects.filter(action="SECRET_REVEALED", target_id=str(secret_finding.pk)).first()
    assert event is not None, "reveal did not write an audit event"
    assert event.actor == user
    assert len(event.detail["secret_sha256"]) == 64
    # The audit record itself must not contain the secret
    assert not any(v in str(event.detail) for v in SECRET_FIXTURES.values() if len(v) >= 12)

    # The revealed value is rendered once, and it is a real fixture secret
    body = r.content.decode()
    assert any(v in body for v in SECRET_FIXTURES.values() if len(v) >= 12), \
        "reveal did not render any plaintext value"


def test_revealed_value_is_not_rendered_on_a_later_visit(client, user, secret_finding):
    client.force_login(user)
    client.post(reverse("findings:reveal", args=[secret_finding.pk]), follow=True)
    again = client.get(reverse("findings:detail", args=[secret_finding.pk]))
    body = again.content.decode()
    assert not any(v in body for v in SECRET_FIXTURES.values() if len(v) >= 12), \
        "the revealed value persisted beyond the single render"


def test_finding_detail_shows_only_redacted_preview_before_reveal(client, user, secret_finding):
    client.force_login(user)
    r = client.get(reverse("findings:detail", args=[secret_finding.pk]))
    body = r.content.decode()
    assert "Qiymatni koʻrsatish" in body
    assert not any(v in body for v in SECRET_FIXTURES.values() if len(v) >= 12)
    assert "*" in body


def test_reveal_requires_authentication(client, secret_finding):
    r = client.post(reverse("findings:reveal", args=[secret_finding.pk]))
    assert r.status_code == 302 and "/login/" in r["Location"]


def test_reveal_of_another_users_finding_is_404(client, other_user, secret_finding):
    client.force_login(other_user)
    r = client.post(reverse("findings:reveal", args=[secret_finding.pk]))
    assert r.status_code == 404
    assert not AuditEvent.objects.filter(action="SECRET_REVEALED").exists()


def test_reveal_is_post_only(client, user, secret_finding):
    client.force_login(user)
    assert client.get(reverse("findings:reveal", args=[secret_finding.pk])).status_code == 405


def test_reveal_failure_is_also_audited(client, user, secret_finding):
    """A missing artifact must produce an audited failure, not an exception."""
    secret_finding.scan.artifact.path.unlink()
    client.force_login(user)
    r = client.post(reverse("findings:reveal", args=[secret_finding.pk]), follow=True)
    assert r.status_code == 200
    event = AuditEvent.objects.filter(action="SECRET_REVEAL_FAILED").first()
    assert event is not None and event.detail["code"] == "ARTIFACT_GONE"


def test_reveal_rejects_a_stale_locator(client, user, secret_finding):
    """If the recorded digest no longer matches, no value is returned."""
    ev = secret_finding.evidence
    for e in ev:
        if "offset" in (e.get("detail") or {}):
            e["detail"]["offset"] = int(e["detail"]["offset"]) + 3
    secret_finding.evidence = ev
    secret_finding.save(update_fields=["evidence"])

    client.force_login(user)
    r = client.post(reverse("findings:reveal", args=[secret_finding.pk]), follow=True)
    body = r.content.decode()
    assert "DIGEST_MISMATCH" in body
    assert AuditEvent.objects.filter(action="SECRET_REVEAL_FAILED").exists()
