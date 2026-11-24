"""
E5 tests. Ground truth lives in tests/fixtures/apk_builder.py (SECRETS_GROUND_TRUTH)
so expectations are declared once, next to the data.
"""
import pytest

from apkaudit.engines.context import build_context
from apkaudit.engines.enums import EngineStatus, EnvelopeFlag
from apkaudit.engines.secrets import SecretsEngine, redact, secret_digest
from apkaudit.engines.secrets.context_filter import Verdict, assess_entropy_candidate, assess_pattern_match
from apkaudit.engines.secrets.engine import load_patterns
from apkaudit.engines.secrets.entropy import classify_charset, find_candidates, shannon_entropy
from tests.fixtures.apk_builder import SECRET_FIXTURES, SECRETS_GROUND_TRUTH


@pytest.fixture
def result(secrets_apk, engine_cfg, tmp_path):
    ctx = build_context(secrets_apk, tmp_path / "ws", engine_cfg, decompile=False)
    res = SecretsEngine().run(ctx, engine_cfg)
    assert res.status == EngineStatus.SUCCEEDED, res.error
    return res


def _patterns_found(res) -> dict[str, object]:
    return {f.extra["pattern_id"]: f for f in res.findings if f.extra.get("pattern_id")}


# -- catalogue sanity ----------------------------------------------------------

def test_every_pattern_compiles_and_is_described():
    pats = load_patterns()
    assert len(pats) >= 20
    for p in pats:
        assert p.rotate, f"{p.id} has no rotation guidance"
        assert p.regex.groups >= p.group, f"{p.id} declares group {p.group} it does not have"


def test_pattern_ids_are_unique():
    ids = [p.id for p in load_patterns()]
    assert len(ids) == len(set(ids))


def test_every_rule_has_standards_mapping():
    for rid, meta in SecretsEngine.rules.items():
        assert meta.masvs, f"{rid} has no MASVS mapping"
        assert meta.cwe, f"{rid} has no CWE mapping"
        assert meta.remediation and meta.description, rid


# -- detection against ground truth -------------------------------------------

def test_all_expected_secrets_are_detected(result):
    found = _patterns_found(result)
    missing = set(SECRETS_GROUND_TRUTH) - set(found)
    assert not missing, f"patterns that should have fired but did not: {missing}"


@pytest.mark.parametrize("pattern_id,expected", SECRETS_GROUND_TRUTH.items())
def test_each_secret_maps_to_the_right_rule_and_severity(result, pattern_id, expected):
    rule_id, severity = expected
    f = _patterns_found(result)[pattern_id]
    assert f.rule_id == rule_id
    assert f.severity.value == severity


def test_secrets_are_found_across_every_surface(result):
    surfaces = {ev.detail["surface"] for f in result.findings for ev in f.evidence}
    # json asset, res/raw properties file, PEM asset, native .so, manifest meta-data
    assert {"asset", "resource", "native", "manifest"} <= surfaces, surfaces


def test_binary_image_is_not_scanned(result):
    files = {ev.detail["file"] for f in result.findings for ev in f.evidence}
    assert not any(f.endswith(".png") for f in files)


# -- the context layer ---------------------------------------------------------

def test_placeholder_value_is_dropped_entirely(result):
    digests = {ev.detail["secret_sha256"] for f in result.findings for ev in f.evidence}
    assert secret_digest(SECRET_FIXTURES["PLACEHOLDER_KEY"]) not in digests


def test_test_mode_credential_is_demoted_not_reported_as_critical(result):
    target = secret_digest(SECRET_FIXTURES["STRIPE_TEST_KEY"])
    hits = [f for f in result.findings
            if any(ev.detail.get("secret_sha256") == target for ev in f.evidence)]
    if hits:                      # reported at all → must be demoted, never CRITICAL
        for f in hits:
            assert f.severity.value in {"LOW", "INFO", "MEDIUM"}, f.severity
            assert f.confidence.value == "LOW"


def test_unlabelled_high_entropy_value_is_dropped(result):
    """A build digest with no credential wording nearby must not be reported."""
    target = secret_digest(SECRET_FIXTURES["RESOURCE_HASH"])
    assert not any(ev.detail.get("secret_sha256") == target
                   for f in result.findings for ev in f.evidence)
    assert result.stats["candidates_dropped_by_context"] > 0


def test_entropy_layer_finds_unknown_format_near_credential_wording(result):
    """`encryption_key=<40 random chars>` matches no provider pattern; entropy must catch it."""
    target = secret_digest(SECRET_FIXTURES["ENTROPY_SECRET"])
    hits = [f for f in result.findings
            if any(ev.detail.get("secret_sha256") == target for ev in f.evidence)]
    assert hits, "entropy layer missed a credential-context high-entropy value"
    assert hits[0].rule_id in {"K01_HARDCODED_CREDENTIAL", "K02_HIGH_ENTROPY_SECRET"}


def test_path_in_test_directory_is_demoted():
    v, reason = assess_pattern_match(value="sk_live_abcdefghij1234567890",
                                     path="assets/test/sample_config.json", surrounding="secret")
    assert v == Verdict.DEMOTE and "non-production" in reason


def test_entropy_candidate_without_context_is_dropped():
    v, _ = assess_entropy_candidate(value="Zk9pQr3LmXv7TbNc2WyHd8Fj4SgAeUoI1RzPt6Kq",
                                    path="assets/x.json", surrounding="build digest for cache busting")
    assert v == Verdict.DROP


def test_entropy_candidate_with_context_is_reported():
    v, _ = assess_entropy_candidate(value="Zk9pQr3LmXv7TbNc2WyHd8Fj4SgAeUoI1RzPt6Kq",
                                    path="assets/x.json", surrounding="encryption_key = ...")
    assert v == Verdict.REPORT


# -- the no-plaintext-storage guarantee ---------------------------------------

def test_no_secret_fragment_survives_a_cut_context_window(result):
    """
    Regression: a context window that cut a connection string in half left the
    password fragment visible in a neighbouring finding's snippet, because
    re-matching inside the snippet could not recognise the partial value.
    Spans are now masked by position over the whole surface.
    """
    password = "Tr0ub4dor-horse-battery"
    snippets = [ev.snippet or "" for f in result.findings for ev in f.evidence]
    offenders = [s for s in snippets if password in s]
    assert not offenders, f"password fragment leaked into a snippet: {offenders}"
    # And no fragment of it either, down to a short distinctive substring
    for frag in (password[:12], password[-12:]):
        assert not any(frag in s for s in snippets), f"fragment {frag!r} leaked"


def test_plaintext_secret_is_never_in_persisted_evidence(result):
    """
    The central storage guarantee: no finding's serialised form may contain a
    plaintext secret. If this test fails, the findings database becomes a
    credential dump.
    """
    import json
    blob = json.dumps([f.to_dict() for f in result.findings])
    leaked = [name for name, value in SECRET_FIXTURES.items()
              if len(value) >= 12 and value in blob]
    assert not leaked, f"plaintext secrets leaked into evidence: {leaked}"


def test_evidence_carries_digest_and_locator_for_retrieval(result):
    for f in result.findings:
        for ev in f.evidence:
            d = ev.detail
            assert {"file", "offset", "length", "secret_sha256"} <= d.keys()
            assert "redacted" in d
            assert len(d["secret_sha256"]) == 64


def test_redact_never_returns_the_value():
    for value in SECRET_FIXTURES.values():
        r = redact(value)
        assert value not in r
        if len(value) > 12:
            assert "*" in r and str(len(value)) in r


# -- determinism and dedup -----------------------------------------------------

def test_fingerprints_are_stable_across_runs(secrets_apk, engine_cfg, tmp_path):
    a = SecretsEngine().run(build_context(secrets_apk, tmp_path / "a", engine_cfg, decompile=False), engine_cfg)
    b = SecretsEngine().run(build_context(secrets_apk, tmp_path / "b", engine_cfg, decompile=False), engine_cfg)
    assert sorted(f.fingerprint for f in a.findings) == sorted(f.fingerprint for f in b.findings)


def test_same_secret_is_not_reported_twice_for_one_file(result):
    keys = [(f.rule_id, ev.detail["secret_sha256"], ev.detail["file"])
            for f in result.findings for ev in f.evidence]
    assert len(keys) == len(set(keys))


def test_obfuscated_apk_switches_to_entropy_only_mode(secrets_apk, engine_cfg, tmp_path):
    ctx = build_context(secrets_apk, tmp_path / "ws", engine_cfg, decompile=False)
    ctx.flags.add(EnvelopeFlag.OBFUSCATED)
    res = SecretsEngine().run(ctx, engine_cfg)
    assert res.stats["mode"] == "entropy_only"
    assert not _patterns_found(res), "pattern layer must be disabled when the app is obfuscated"


def test_engine_does_not_crash_without_resources_arsc(result):
    """Our fixtures carry no resources.arsc; the ARSC surface must degrade quietly."""
    assert result.status == EngineStatus.SUCCEEDED
    assert result.stats["surfaces_scanned"] >= 4


# -- entropy maths -------------------------------------------------------------

def test_shannon_entropy_bounds():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("ab" * 8) == pytest.approx(1.0)
    assert shannon_entropy("abcdefghijklmnop") == pytest.approx(4.0)


@pytest.mark.parametrize("value,charset", [
    ("deadbeef0123456789abcdef", "hex"),
    ("AbCd+/EfGh==", "base64"),
    ("AbCd-_EfGh", "base64url"),
])
def test_charset_classification(value, charset):
    assert classify_charset(value) == charset


def test_repeating_and_low_variety_tokens_are_rejected():
    assert not find_candidates("abcabcabcabcabcabcabcabcabcabcabc")
    assert not find_candidates("aaaaaaaaaaaaaaaaaaaaaaaabbbbbbbb")


def test_candidates_are_ordered_by_strength():
    text = "key=" + SECRET_FIXTURES["ENTROPY_SECRET"] + " token=" + SECRET_FIXTURES["RESOURCE_HASH"]
    cands = find_candidates(text)
    assert cands and cands == sorted(cands, key=lambda c: c.bits, reverse=True)
