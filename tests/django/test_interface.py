"""
The public interface: open access, the Uzbek presentation layer, and the
rendering helpers.

Several of these pin bugs found by looking at the redesigned pages rather than by
an earlier test — each says which.
"""
import re

import pytest
from django.test import override_settings
from django.urls import reverse

from apkaudit import i18n
from apkaudit.access import PUBLIC_USERNAME
from apkaudit.engines.registry import ENGINES, all_rules
from apkaudit.findings.models import Finding
from apkaudit.findings.presentation import severity_distribution
from apkaudit.reporting.templatetags.amas import bytecode, sev_mark
from apkaudit.scans.models import AuditEvent, Scan

pytestmark = pytest.mark.django_db

OPEN = override_settings(OPEN_ACCESS=True, ALLOW_PUBLIC_SECRET_REVEAL=False)


def _upload(client, upload, **extra):
    data = {"apk": upload, "authorisation_basis": "RESEARCH", "attest": "on", **extra}
    return client.post(reverse("home"), data)


# -- open access ---------------------------------------------------------------

@OPEN
def test_open_site_needs_no_account(client):
    r = client.get(reverse("home"))
    assert r.status_code == 200
    body = r.content.decode()
    assert "Kirish" not in body and "Chiqish" not in body       # no sign-in controls at all
    assert client.get(reverse("scans:list")).status_code == 200


@OPEN
def test_anonymous_visitor_can_analyse_an_app(client, crypto_upload):
    r = _upload(client, crypto_upload)
    assert r.status_code == 302, r.content.decode()[:500]
    scan = Scan.objects.get()
    assert scan.status == "COMPLETED", scan.error
    # Attributed to the shared public account, so ownership columns stay non-null
    assert scan.owner.username == PUBLIC_USERNAME
    assert not scan.owner.has_usable_password()
    assert client.get(r["Location"]).status_code == 200


@OPEN
def test_anonymous_visitor_sees_every_page(client, crypto_upload):
    _upload(client, crypto_upload)
    scan = Scan.objects.get()
    finding = Finding.objects.filter(scan=scan).first()
    for url in (reverse("scans:detail", args=[scan.pk]), reverse("scans:report", args=[scan.pk]),
                reverse("findings:detail", args=[finding.pk]), reverse("scans:status", args=[scan.pk])):
        assert client.get(url).status_code == 200, url


@OPEN
def test_open_api_accepts_anonymous_upload(anon_api, crypto_upload):
    r = anon_api.post("/api/v1/scans/", {"apk": crypto_upload, "authorisation_basis": "RESEARCH",
                                         "attest": "true", "decompile": "false"}, format="multipart")
    assert r.status_code == 202, r.content
    assert anon_api.get(f"/api/v1/scans/{r.json()['id']}/").status_code == 200


@OPEN
def test_public_secret_reveal_is_refused_and_audited(client, secrets_upload):
    _upload(client, secrets_upload)
    f = Finding.objects.filter(rule_id="K01_HARDCODED_CREDENTIAL").first()
    page = client.get(reverse("findings:detail", args=[f.pk])).content.decode()
    assert "Qiymatni koʻrsatish" not in page                     # no button offered
    assert "oʻchirilgan" in page                                  # and the page says why

    r = client.post(reverse("findings:reveal", args=[f.pk]), follow=True)
    assert r.status_code == 200
    assert AuditEvent.objects.filter(action="SECRET_REVEAL_REFUSED", target_id=str(f.pk)).exists()
    assert not AuditEvent.objects.filter(action="SECRET_REVEALED").exists()


@override_settings(OPEN_ACCESS=True, ALLOW_PUBLIC_SECRET_REVEAL=True)
def test_public_reveal_can_be_switched_on(client, secrets_upload):
    _upload(client, secrets_upload)
    f = Finding.objects.filter(rule_id="K01_HARDCODED_CREDENTIAL").first()
    client.post(reverse("findings:reveal", args=[f.pk]), follow=True)
    event = AuditEvent.objects.get(action="SECRET_REVEALED", target_id=str(f.pk))
    assert event.actor.username == PUBLIC_USERNAME


def test_closed_site_still_requires_sign_in(client):
    """The test settings run closed; the open mode must not have weakened it."""
    r = client.get(reverse("home"))
    assert r.status_code == 302 and "/login/" in r["Location"]
    assert client.get(reverse("scans:list")).status_code == 302


# -- rendering safety ----------------------------------------------------------

def test_bytecode_filter_escapes_apk_controlled_strings():
    """
    A const-string operand is chosen by whoever built the APK. The highlighter
    must escape it, or uploading an APK becomes stored XSS against every visitor.
    """
    hostile = '0x0000  const-string v0, "<script>alert(document.cookie)</script>"'
    out = str(bytecode(hostile))
    assert "<script>" not in out
    assert "&lt;script&gt;" in out
    # still highlighted, i.e. escaped rather than dropped
    assert 'class="bc-str"' in out and 'class="bc-op"' in out


def test_bytecode_filter_escapes_hostile_class_and_method_names():
    out = str(bytecode('0x0004  invoke-static v0, La/"onmouseover=alert(1)";-><img src=x>()V'))
    assert "<img" not in out
    assert 'onmouseover="' not in out


def test_bytecode_filter_keeps_the_arrow_with_the_method():
    """Pinned: lines used to wrap between '-' and '>' of '->'."""
    out = str(bytecode("0x0002  invoke-virtual v0, Landroid/telephony/TelephonyManager;->getDeviceId()V"))
    assert '<span class="bc-meth">-&gt;getDeviceId</span>' in out


def test_sev_mark_rejects_unknown_severity():
    out = str(sev_mark('"><script>x</script>'))
    assert "<script>" not in out
    assert "sev-info" in out


# -- localisation regressions --------------------------------------------------

def test_bar_widths_are_not_localised():
    """
    Pinned: with LANGUAGE_CODE = "uz" a float width rendered as "50,0" — a comma
    decimal, invalid in CSS — so every severity bar drew at full width.
    """
    rows = severity_distribution({"CRITICAL": 2, "HIGH": 4})
    widths = {r["severity"]: r["width"] for r in rows}
    assert widths["CRITICAL"] == "50.0"
    assert widths["HIGH"] == "100.0"
    assert all(isinstance(w, str) and "," not in w for w in widths.values())


def test_rendered_scan_page_has_valid_bar_widths(client, user, crypto_upload, api):
    r = api.post("/api/v1/scans/", {"apk": crypto_upload, "authorisation_basis": "OWNER",
                                    "attest": "true", "decompile": "false"}, format="multipart")
    client.force_login(user)
    body = client.get(reverse("scans:detail", args=[r.json()["id"]])).content.decode()
    widths = re.findall(r'style="width: ([^"%]*)%"', body)
    assert widths, "no bars rendered"
    assert all(re.fullmatch(r"\d+(\.\d+)?", w) for w in widths), widths


def test_findings_are_ordered_by_severity(api, crypto_upload):
    """
    Pinned: findings are written with bulk_create, which skips Model.save(), and
    save() was the only place severity_rank was set — so every rank was 0 and
    lists fell back to alphabetical rule-id order, putting INFO above CRITICAL.
    """
    r = api.post("/api/v1/scans/", {"apk": crypto_upload, "authorisation_basis": "OWNER",
                                    "attest": "true", "decompile": "false"}, format="multipart")
    rows = list(Finding.objects.filter(scan_id=r.json()["id"]))
    assert all(f.severity_rank > 0 for f in rows), "severity_rank left at 0"
    ranks = [f.severity_rank for f in rows]
    assert ranks == sorted(ranks, reverse=True)
    assert rows[0].severity == "CRITICAL"


# -- the Uzbek catalogue -------------------------------------------------------

def test_every_rule_has_an_uzbek_translation():
    missing = [rid for rid in all_rules() if not i18n.rule_title(rid)]
    assert not missing, f"rules without Uzbek text: {missing}"
    for rid in all_rules():
        assert i18n.rule_description(rid) and i18n.rule_remediation(rid), rid


def test_every_engine_has_an_uzbek_name():
    for eid in ENGINES:
        assert i18n.engine_name(eid) and i18n.engine_summary(eid), eid


def test_every_privacy_catalogue_id_has_a_label():
    from apkaudit.engines.privacyflow.catalogue import catalogue
    cat = catalogue()
    assert not [s.id for s in cat.sources if not i18n.source_label(s.id)]
    assert not [k.id for k in cat.sinks if not i18n.sink_label(k.id)]
    assert not [c for c in {k.channel for k in cat.sinks} if not i18n.channel_label(c)]


def test_every_secret_pattern_has_a_name_and_rotation_text():
    from apkaudit.engines.secrets.engine import load_patterns
    for p in load_patterns():
        assert i18n.pattern_name(p.id) and i18n.pattern_rotate(p.id), p.id


def test_uzbek_text_uses_the_modifier_letter_not_an_ascii_apostrophe():
    """
    Oʻ and gʻ are spelled with U+02BB. An ASCII apostrophe in their place is a
    typo that also breaks search and sorting, so the catalogue is checked.
    """
    from apkaudit.i18n import uz
    texts = [t for entry in uz.RULES.values() for t in entry]
    texts += [t for entry in uz.ENGINES.values() for t in entry]
    texts += list(uz.SOURCES.values()) + list(uz.SINKS.values()) + list(uz.CHANNELS.values())
    texts += [t for entry in uz.PATTERNS.values() for t in entry]
    offenders = [t[:60] for t in texts if re.search(r"[OoGg]'", t)]
    assert not offenders, f"ASCII apostrophe used for oʻ/gʻ: {offenders}"


def test_untranslated_identifier_falls_back_to_english():
    assert i18n.rule_title("NOT_A_RULE", "English fallback") == "English fallback"
    assert i18n.source_label("NOT_A_SOURCE", "fallback") == "fallback"


def test_pages_render_in_uzbek(client, user, api, crypto_upload):
    r = api.post("/api/v1/scans/", {"apk": crypto_upload, "authorisation_basis": "OWNER",
                                    "attest": "true", "decompile": "false"}, format="multipart")
    scan_id = r.json()["id"]
    client.force_login(user)
    detail = client.get(reverse("scans:detail", args=[scan_id])).content.decode()
    assert 'lang="uz"' in detail
    assert "Topilmalar" in detail and "Tekshiruvlar" in detail
    assert "Kritik" in detail
    report = client.get(reverse("scans:report", args=[scan_id])).content.decode()
    assert "Xavfsizlik auditi hisoboti" in report
    assert "Metodologiya" in report
    # Standards identifiers stay in their canonical English form
    assert "MASVS-CRYPTO" in report and "CWE-" in report
