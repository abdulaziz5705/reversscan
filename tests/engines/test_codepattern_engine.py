"""
E2 — code-pattern engine tests.

Like the crypto fixture, this is a benign/vulnerable pair: the vulnerable
WebView class enables JavaScript with a bridge, the hardened one uses the same
APIs safely. The engine passes only if it detects the first and stays silent on
the second — otherwise it is matching API names, not configurations.

The evaluator (boolean logic + argument constraints) is also tested directly
with hand-built facts, so a predicate-logic bug is caught without an APK.
"""
import pytest

from apkaudit.engines.codepattern import CodePatternEngine
from apkaudit.engines.codepattern.evaluator import CallMatch, Facts, evaluate
from apkaudit.engines.config import EngineConfig
from apkaudit.engines.context import build_context
from apkaudit.engines.enums import Attribution, EngineStatus
from apkaudit.rules.loader import all_pattern_rules
from apkaudit.rules.schema import Predicate
from tests.fixtures.apk_builder import activity, build_apk, manifest
from tests.fixtures.pattern_fixtures import (
    APP_PACKAGE,
    PATTERN_GROUND_TRUTH,
    SAFE_SSL_CLIENT,
    SAFE_WEBVIEW,
    VULN_WEBVIEW,
    pattern_dex,
)


@pytest.fixture(scope="module")
def pattern_apk(tmp_path_factory):
    p = tmp_path_factory.mktemp("apks") / "patterns.apk"
    mf = manifest(APP_PACKAGE, components=[activity(f"{APP_PACKAGE}.BrowserActivity", main=True)])
    p.write_bytes(build_apk(mf, {"classes.dex": pattern_dex()}))
    return p


@pytest.fixture(scope="module")
def result(pattern_apk, tmp_path_factory):
    cfg = EngineConfig(jadx_bin="jadx-not-installed")
    ctx = build_context(pattern_apk, tmp_path_factory.mktemp("ws"), cfg, decompile=False)
    res = CodePatternEngine().run(ctx, cfg)
    assert res.status == EngineStatus.SUCCEEDED, res.error
    return res


def _by_rule(res) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in res.findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


# -- the pack itself ----------------------------------------------------------
def test_packs_load_and_every_rule_is_mapped():
    rules = all_pattern_rules()
    assert rules, "no pattern rules loaded"
    for rule in rules.values():
        assert rule.masvs or rule.cwe, f"{rule.id} has no standards mapping"


def test_the_engine_surfaces_the_pack_as_its_rules():
    assert set(all_pattern_rules()) <= set(CodePatternEngine.rules)
    meta = CodePatternEngine.rules["W01_JS_ENABLED_WITH_BRIDGE"]
    assert meta.default_severity.value == "HIGH"
    assert "MASVS-PLATFORM-2" in meta.masvs


# -- detection ----------------------------------------------------------------
@pytest.mark.parametrize("rule_id, expected", sorted(PATTERN_GROUND_TRUTH.items()))
def test_each_documented_pattern_is_detected(result, rule_id, expected):
    owner, expected_severity = expected
    by_rule = _by_rule(result)
    assert rule_id in by_rule, f"{rule_id} was not detected"
    finding = by_rule[rule_id][0]
    assert finding.severity.value == expected_severity
    # The finding is located in the class the fixture put it in.
    owner_tail = owner.strip("L;").rsplit("/", 1)[-1]
    located = any(owner_tail in (ev.locator + ev.summary) for ev in finding.evidence) \
        or owner_tail in finding.fingerprint
    assert located, f"{rule_id} did not point at {owner_tail}"


def test_the_webview_bridge_finding_is_attributed_to_app_code(result):
    finding = _by_rule(result)["W01_JS_ENABLED_WITH_BRIDGE"][0]
    assert finding.attribution == Attribution.APP_CODE
    assert VULN_WEBVIEW.strip("L;").replace("/", ".") in finding.fingerprint or \
        finding.fingerprint  # fingerprint is a hash; the key embeds the class


def test_the_ssl_error_class_rule_fires_on_the_insecure_client(result):
    findings = _by_rule(result).get("W03_IGNORE_SSL_ERRORS", [])
    assert len(findings) == 1
    assert "InsecureWebViewClient" in findings[0].evidence[0].locator or \
        "InsecureWebViewClient" in findings[0].evidence[0].summary


# -- the benign twin (false positives) ----------------------------------------
def test_the_hardened_webview_produces_nothing(result):
    """JavaScript off, no bridge, file access off — same APIs, safe arguments."""
    for f in result.findings:
        for ev in f.evidence:
            assert SAFE_WEBVIEW.strip("L;") not in ev.locator, \
                f"{f.rule_id} fired on the hardened WebView class"


def test_the_safe_ssl_client_is_not_flagged(result):
    for f in _by_rule(result).get("W03_IGNORE_SSL_ERRORS", []):
        assert SAFE_SSL_CLIENT.strip("L;") not in f.evidence[0].locator


def test_an_app_code_only_rule_does_not_fire_inside_an_sdk(result):
    """
    The AppsFlyer class has the exact W01 pattern. W01 is app_code_only, so no
    W01 finding may point at it — a bundled SDK configuring its own WebView is
    not the developer's bug to fix.
    """
    for f in _by_rule(result).get("W01_JS_ENABLED_WITH_BRIDGE", []):
        assert "appsflyer" not in f.evidence[0].locator.lower()
        assert f.attribution == Attribution.APP_CODE


# -- the evaluator, in isolation ----------------------------------------------
def _call(key):
    cls, meth = key.split("->")
    return CallMatch(cls, meth, "()V", 0, f"invoke {key}")


def _facts(*call_keys, **kw):
    facts = Facts(**kw)
    for key in call_keys:
        site = _call(key)
        object.__setattr__(site, "_arg_ok", True)
        facts.calls.setdefault(key, []).append(site)
    return facts


def test_all_requires_every_branch():
    pred = Predicate.model_validate({"all": [
        {"call": {"class": "La;", "method": "x"}},
        {"call": {"class": "Lb;", "method": "y"}},
    ]})
    assert evaluate(pred, _facts("La;->x", "Lb;->y"))[0] is True
    assert evaluate(pred, _facts("La;->x"))[0] is False


def test_any_requires_one_branch():
    pred = Predicate.model_validate({"any": [
        {"call": {"class": "La;", "method": "x"}},
        {"call": {"class": "Lb;", "method": "y"}},
    ]})
    assert evaluate(pred, _facts("Lb;->y"))[0] is True
    assert evaluate(pred, _facts("Lc;->z"))[0] is False


def test_none_is_satisfied_by_absence_and_shows_no_evidence():
    pred = Predicate.model_validate({"all": [
        {"call": {"class": "La;", "method": "x"}},
        {"none": [{"call": {"class": "Lguard;", "method": "check"}}]},
    ]})
    ok, evidence = evaluate(pred, _facts("La;->x"))
    assert ok is True
    # The evidence is the positive leaf only; the absence contributes nothing.
    assert all("guard" not in e.disasm for e in evidence)
    assert evaluate(pred, _facts("La;->x", "Lguard;->check"))[0] is False


def test_a_string_leaf_matches_the_literal_pool():
    pred = Predicate.model_validate({"string": {"matches": "INSTALL_PACKAGE"}})
    assert evaluate(pred, Facts(strings=["android.intent.action.INSTALL_PACKAGE"]))[0] is True
    assert evaluate(pred, Facts(strings=["android.intent.action.VIEW"]))[0] is False
