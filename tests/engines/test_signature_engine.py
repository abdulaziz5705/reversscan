from apkaudit.engines.context import build_context
from apkaudit.engines.enums import EngineStatus, Severity
from apkaudit.engines.signature import SignatureEngine


def test_unsigned_apk_is_critical(vulnerable_apk, engine_cfg, tmp_path):
    ctx = build_context(vulnerable_apk, tmp_path / "ws", engine_cfg, decompile=False)
    res = SignatureEngine().run(ctx, engine_cfg)
    assert res.status == EngineStatus.SUCCEEDED, res.error
    assert [f.rule_id for f in res.findings] == ["S01_UNSIGNED"]
    assert res.findings[0].severity == Severity.CRITICAL
    assert res.stats["schemes"] == []
