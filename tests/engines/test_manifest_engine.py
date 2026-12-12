from apkaudit.engines.context import build_context
from apkaudit.engines.enums import EngineStatus, Severity
from apkaudit.engines.manifest import ManifestEngine


def _run(apk_path, cfg, tmp_path):
    ctx = build_context(apk_path, tmp_path / "ws", cfg, decompile=False)
    return ManifestEngine().run(ctx, cfg)


def _rules(result) -> set[str]:
    return {f.rule_id for f in result.findings}


def test_vulnerable_manifest_fires_expected_rules(vulnerable_apk, engine_cfg, tmp_path):
    res = _run(vulnerable_apk, engine_cfg, tmp_path)
    assert res.status == EngineStatus.SUCCEEDED, res.error
    rules = _rules(res)
    expected = {
        "M01_DEBUGGABLE", "M02_ALLOW_BACKUP", "M03_CLEARTEXT_TRAFFIC", "M06_EXPORTED_COMPONENT",
        "M07_WEAK_CUSTOM_PERMISSION", "M08_LOW_MIN_SDK", "M09_STALE_TARGET_SDK", "M10_SHARED_USER_ID",
        "M11_TASK_HIJACK", "M12_PROVIDER_GRANT_URI", "M13_UNVERIFIED_DEEP_LINK",
        "M14_DANGEROUS_PERMISSIONS", "M15_SENSITIVE_PERMISSIONS", "M16_NO_NSC",
        "M17_TAPJACKING_ABSENT",
    }
    missing = expected - rules
    assert not missing, f"rules that should have fired but did not: {missing}"


def test_tapjacking_is_silent_when_application_opts_in(hardened_apk, engine_cfg, tmp_path):
    """
    The hardened fixture sets filterTouchesWhenObscured on <application>, which
    applies to every activity. M17 must not fire — one opt-in is enough.
    """
    res = _run(hardened_apk, engine_cfg, tmp_path)
    assert "M17_TAPJACKING_ABSENT" not in _rules(res)


def test_exported_components_are_individually_reported(vulnerable_apk, engine_cfg, tmp_path):
    res = _run(vulnerable_apk, engine_cfg, tmp_path)
    exported = [f for f in res.findings if f.rule_id == "M06_EXPORTED_COMPONENT"]
    names = {f.evidence[0].detail["component"] for f in exported}
    # SyncService (explicit), BootReceiver (implicit via intent-filter), DeepLinkActivity (explicit)
    assert {"com.example.vulnerable.SyncService", "com.example.vulnerable.BootReceiver",
            "com.example.vulnerable.DeepLinkActivity"} <= names
    # The MAIN/LAUNCHER activity is exported by design and must NOT be flagged
    assert "com.example.vulnerable.MainActivity" not in names
    # Explicit export → HIGH confidence; implicit → MEDIUM
    by_name = {f.evidence[0].detail["component"]: f for f in exported}
    assert by_name["com.example.vulnerable.SyncService"].confidence.value == "HIGH"
    assert by_name["com.example.vulnerable.BootReceiver"].confidence.value == "MEDIUM"


def test_provider_with_grant_uri_is_high(vulnerable_apk, engine_cfg, tmp_path):
    res = _run(vulnerable_apk, engine_cfg, tmp_path)
    prov = [f for f in res.findings if f.rule_id == "M12_PROVIDER_GRANT_URI"]
    assert len(prov) == 1 and prov[0].severity == Severity.HIGH


def test_hardened_manifest_is_quiet(hardened_apk, engine_cfg, tmp_path):
    res = _run(hardened_apk, engine_cfg, tmp_path)
    assert res.status == EngineStatus.SUCCEEDED, res.error
    noisy = _rules(res) - {"M16_NO_NSC"}   # NSC ref points at a resource we did not pack
    assert not noisy, f"hardened manifest produced findings: {noisy}"


def test_fingerprints_are_stable_across_rebuilds(vulnerable_apk, engine_cfg, tmp_path):
    a = _run(vulnerable_apk, engine_cfg, tmp_path / "a")
    b = _run(vulnerable_apk, engine_cfg, tmp_path / "b")
    assert sorted(f.fingerprint for f in a.findings) == sorted(f.fingerprint for f in b.findings)


def test_every_rule_has_standards_mapping():
    for rid, meta in ManifestEngine.rules.items():
        assert meta.masvs, f"{rid} has no MASVS mapping"
        assert meta.remediation and meta.description, rid
