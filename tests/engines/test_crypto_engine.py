"""
E4 tests.

The fixture is a benign/vulnerable pair, so these assert two things of equal
weight: that every documented misuse is detected, and that the hardened class —
which calls exactly the same APIs correctly — produces nothing. A detector that
only passes the first half is an API-name matcher, not a misuse detector.
"""
import pytest

from apkaudit.engines.context import build_context
from apkaudit.engines.crypto import CryptoEngine
from apkaudit.engines.crypto.rules import Transformation
from apkaudit.engines.crypto.slicing import MethodBody, SliceKind, resolve_register
from apkaudit.engines.enums import Attribution, EngineStatus, EnvelopeFlag
from tests.fixtures.apk_builder import activity, build_apk, manifest
from tests.fixtures.dex_fixtures import (
    CRYPTO_GROUND_TRUTH,
    HARDENED_CLASS,
    SDK_CLASS,
    VULNERABLE_CLASS,
    crypto_dex,
)


@pytest.fixture(scope="module")
def crypto_apk(tmp_path_factory):
    p = tmp_path_factory.mktemp("apks") / "crypto.apk"
    mf = manifest("com.example.vuln", components=[activity("com.example.vuln.MainActivity", main=True)])
    p.write_bytes(build_apk(mf, {"classes.dex": crypto_dex()}))
    return p


@pytest.fixture(scope="module")
def result(crypto_apk, tmp_path_factory):
    from apkaudit.engines.config import EngineConfig
    cfg = EngineConfig(jadx_bin="jadx-not-installed")
    ctx = build_context(crypto_apk, tmp_path_factory.mktemp("ws"), cfg, decompile=False)
    res = CryptoEngine().run(ctx, cfg)
    assert res.status == EngineStatus.SUCCEEDED, res.error
    return res


def _by_rule(res) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in res.findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


def _methods_for(res, rule_id: str) -> set[str]:
    return {
        f.evidence[0].detail.get("method") or f.evidence[0].detail.get("class", "")
        for f in res.findings if f.rule_id == rule_id
    }


# -- rule catalogue sanity -----------------------------------------------------

def test_every_rule_has_standards_mapping():
    for rid, meta in CryptoEngine.rules.items():
        assert meta.masvs, f"{rid} has no MASVS mapping"
        assert meta.cwe, f"{rid} has no CWE mapping"
        assert meta.description and meta.remediation, rid


def test_rule_count_matches_the_documented_set():
    """
    14 documented rules, 15 rule IDs: ECB is reported under two IDs because an
    explicit "/ECB/" and a bare algorithm name are the same weakness reached by
    different mistakes, and a developer needs a different fix message for each.
    """
    assert len(CryptoEngine.rules) == 15
    assert {"C02_ECB_MODE", "C02_ECB_DEFAULT"} <= set(CryptoEngine.rules)


# -- detection against ground truth -------------------------------------------

def test_all_expected_rules_fire(result):
    found = set(_by_rule(result))
    missing = set(CRYPTO_GROUND_TRUTH) - found
    assert not missing, f"rules that should have fired but did not: {sorted(missing)}"


@pytest.mark.parametrize("rule_id,expected", CRYPTO_GROUND_TRUTH.items())
def test_each_rule_has_the_expected_severity_and_location(result, rule_id, expected):
    where, severity = expected
    findings = _by_rule(result).get(rule_id, [])
    assert findings, f"{rule_id} did not fire"
    assert any(f.severity.value == severity for f in findings), \
        f"{rule_id}: expected {severity}, got {[f.severity.value for f in findings]}"
    locations = _methods_for(result, rule_id)
    if where.startswith("L"):                     # a class-shape rule
        assert any(where in str(f.evidence[0].detail.get("class", "")) for f in findings), locations
    else:
        assert where in locations, f"{rule_id} expected in {where}, found in {locations}"


def test_weak_hash_fires_for_both_md5_and_sha1(result):
    methods = _methods_for(result, "C01_WEAK_HASH")
    assert {"weakHashMd5", "weakHashSha1"} <= methods


def test_ecb_rules_distinguish_explicit_from_default(result):
    assert _methods_for(result, "C02_ECB_MODE") == {"ecbExplicit"}
    assert _methods_for(result, "C02_ECB_DEFAULT") == {"ecbByDefault"}


def test_broken_cipher_does_not_also_report_ecb(result):
    """DES/CBC is a broken algorithm but its mode is CBC, so C02 must stay quiet."""
    assert "brokenCipherDes" in _methods_for(result, "C10_BROKEN_CIPHER")
    assert "brokenCipherDes" not in _methods_for(result, "C02_ECB_MODE")
    assert "brokenCipherDes" not in _methods_for(result, "C02_ECB_DEFAULT")


# -- the slicer is what makes this more than name matching ---------------------

def test_hardcoded_key_records_the_literal_it_traced(result):
    f = _by_rule(result)["C04_HARDCODED_KEY"][0]
    d = f.evidence[0].detail
    assert d["slice_kind"] == SliceKind.BYTES_FROM_LITERAL.value
    assert d["slice_value"] == "MySuperSecretAesKey2026!"
    # The provenance chain is the evidence an auditor checks
    chain = " | ".join(d["provenance"])
    assert "const-string" in chain and "getBytes" in chain


def test_static_iv_identifies_a_zero_filled_array(result):
    f = _by_rule(result)["C03_STATIC_IV"][0]
    d = f.evidence[0].detail
    assert d["slice_kind"] == SliceKind.CONST_ARRAY.value
    assert "constant" in (d["slice_detail"] or "").lower()


def test_weak_pbe_reads_the_iteration_count(result):
    f = _by_rule(result)["C07_WEAK_PBE"][0]
    assert f.extra["iterations"] == 1000
    problems = " ".join(f.extra["problems"])
    assert "iteration count" in problems and "salt" in problems


def test_seeded_secure_random_traces_the_literal(result):
    f = _by_rule(result)["C06_SEEDED_SECURE_RANDOM"][0]
    assert f.evidence[0].detail["slice_value"] == "fixed-seed-value"


def test_findings_carry_a_bytecode_snippet(result):
    for f in result.findings:
        if f.rule_id == "C14_NO_HARDWARE_KEYSTORE":
            continue
        snippet = f.evidence[0].snippet
        assert snippet and ">>" in snippet, f"{f.rule_id} has no located snippet"


# -- the benign twin: this is the false-positive measurement -------------------

def test_hardened_class_produces_no_findings(result):
    offenders = [
        (f.rule_id, f.evidence[0].detail.get("method"))
        for f in result.findings
        if f.evidence[0].detail.get("class") == HARDENED_CLASS
    ]
    assert not offenders, f"false positives on the correctly-written class: {offenders}"


def test_random_iv_is_not_reported_as_static(result):
    """
    The hardened fixture allocates an array and fills it with SecureRandom. The
    slicer must see the filler call, not just the constant allocation size.
    """
    assert "randomIv" not in _methods_for(result, "C03_STATIC_IV")
    assert "randomIv" not in _methods_for(result, "C05_INSECURE_RANDOM")


def test_strong_pbkdf2_is_not_reported(result):
    assert "strongPbkdf2" not in _methods_for(result, "C07_WEAK_PBE")


def test_modern_tls_is_not_reported(result):
    assert "modernTls" not in _methods_for(result, "C13_OBSOLETE_TLS")


# -- attribution ---------------------------------------------------------------

def test_sdk_finding_is_attributed_to_the_library(result):
    sdk_findings = [f for f in result.findings
                    if f.evidence[0].detail.get("class") == SDK_CLASS]
    assert sdk_findings, "the bundled-SDK class produced no finding"
    f = sdk_findings[0]
    assert f.attribution == Attribution.THIRD_PARTY_SDK
    assert f.sdk_name == "AppsFlyer"


def test_app_findings_are_attributed_to_app_code(result):
    app = [f for f in result.findings if f.evidence[0].detail.get("class") == VULNERABLE_CLASS]
    assert app and all(f.attribution == Attribution.APP_CODE for f in app)


# -- envelope interaction ------------------------------------------------------

def test_obfuscation_caps_confidence(crypto_apk, tmp_path):
    from apkaudit.engines.config import EngineConfig
    cfg = EngineConfig(jadx_bin="jadx-not-installed")
    ctx = build_context(crypto_apk, tmp_path / "ws", cfg, decompile=False)
    ctx.flags.add(EnvelopeFlag.OBFUSCATED)
    res = CryptoEngine().run(ctx, cfg)
    assert res.stats["confidence_cap"] == "MEDIUM"
    assert all(f.confidence.value != "HIGH" for f in res.findings)


def test_determinism(crypto_apk, tmp_path):
    from apkaudit.engines.config import EngineConfig
    cfg = EngineConfig(jadx_bin="jadx-not-installed")
    runs = []
    for name in ("a", "b"):
        ctx = build_context(crypto_apk, tmp_path / name, cfg, decompile=False)
        runs.append(sorted(f.fingerprint for f in CryptoEngine().run(ctx, cfg).findings))
    assert runs[0] == runs[1]


# -- transformation parsing ----------------------------------------------------

@pytest.mark.parametrize("raw,algo,mode,padding", [
    ("AES/GCM/NoPadding", "AES", "GCM", "NOPADDING"),
    ("AES/ECB/PKCS5Padding", "AES", "ECB", "PKCS5PADDING"),
    ("AES", "AES", None, None),
    ("aes/cbc/pkcs7padding", "AES", "CBC", "PKCS7PADDING"),
    ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA", "ECB", "OAEPWITHSHA-256ANDMGF1PADDING"),
])
def test_transformation_parsing(raw, algo, mode, padding):
    t = Transformation.parse(raw)
    assert (t.algorithm, t.mode, t.padding) == (algo, mode, padding)


@pytest.mark.parametrize("raw,ecb_explicit,ecb_default", [
    ("AES/ECB/PKCS5Padding", True, False),
    ("AES", False, True),
    ("DES", False, True),
    ("AES/GCM/NoPadding", False, False),
    ("AES/CBC/PKCS5Padding", False, False),
    ("ChaCha20", False, False),
])
def test_ecb_classification(raw, ecb_explicit, ecb_default):
    t = Transformation.parse(raw)
    assert t.is_explicit_ecb is ecb_explicit
    assert t.defaults_to_ecb is ecb_default


@pytest.mark.parametrize("raw,weak", [
    ("RSA", True),
    ("RSA/ECB/PKCS1Padding", True),
    ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", False),
    ("AES/GCM/NoPadding", False),
])
def test_rsa_padding_classification(raw, weak):
    assert Transformation.parse(raw).is_rsa_without_oaep is weak


# -- slicer unit tests ---------------------------------------------------------

@pytest.fixture(scope="module")
def loaded(crypto_apk):
    from apkaudit.engines.unpack.apk_loader import load_apk
    return load_apk(str(crypto_apk))


def _body_for(loaded, method_name: str) -> MethodBody:
    for ma in loaded.analysis.find_methods(classname=VULNERABLE_CLASS, methodname=method_name):
        if str(ma.name) == method_name:
            body = MethodBody.from_encoded(VULNERABLE_CLASS, ma.get_method())
            if body:
                return body
    pytest.fail(f"{method_name} not found")


def test_slicer_resolves_a_string_literal(loaded):
    body = _body_for(loaded, "weakHashMd5")
    invoke = next(i for i in body.instrs if i.is_invoke)
    v = resolve_register(body, invoke.index, invoke.call_args[0])
    assert v.kind == SliceKind.STRING and v.value == "MD5"
    assert v.is_constant


def test_slicer_resolves_bytes_through_getbytes(loaded):
    body = _body_for(loaded, "hardcodedKey")
    ctor = next(i for i in body.instrs if i.ref and "SecretKeySpec;-><init>" in i.ref)
    v = resolve_register(body, ctor.index, ctor.call_args[0])
    assert v.kind == SliceKind.BYTES_FROM_LITERAL
    assert v.value == "MySuperSecretAesKey2026!"


def test_slicer_reports_a_parameter_as_non_constant(loaded):
    """A value arriving as an argument is not a literal and must not be reported as one."""
    body = _body_for(loaded, "weakHashMd5")
    v = resolve_register(body, 0, 9)          # never defined in this method
    assert v.kind == SliceKind.FROM_PARAM
    assert not v.is_constant


def test_slicer_does_not_mistake_a_call_result_for_a_literal(loaded):
    """
    CryptoGuard's documented false positive: a literal passed to a lookup call
    must not be reported as the key itself. FROM_CALL is the distinction.
    """
    body = _body_for(loaded, "insecureRandomKey")
    invoke = next(i for i in body.instrs if i.ref and "nextBytes" in i.ref)
    v = resolve_register(body, invoke.index, invoke.call_args[0])
    assert v.kind in (SliceKind.FROM_WEAK_RANDOM, SliceKind.CONST_ARRAY, SliceKind.UNKNOWN)
    assert not (v.kind == SliceKind.STRING)


def test_method_body_offsets_match_androguard_xrefs(loaded):
    """The slicer indexes by offset, so our offsets must equal androguard's."""
    body = _body_for(loaded, "hardcodedKey")
    for ma in loaded.analysis.find_methods(
            classname="Ljavax/crypto/spec/SecretKeySpec;", methodname="<init>"):
        for _c, m, off in ma.get_xref_from():
            if str(m.name) == "hardcodedKey":
                assert body.at(int(off)) is not None
                assert body.at(int(off)).is_invoke
                return
    pytest.fail("no xref into hardcodedKey")
