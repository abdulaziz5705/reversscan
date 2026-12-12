"""
Tests for the engine time budget and the standalone CLI.

Both exist to make claims the architecture makes checkable: that a runaway engine
degrades instead of hanging a scan, and that the detection engines genuinely run
without Django.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from apkaudit.engines.base import Deadline, Engine, EngineResult
from apkaudit.engines.config import EngineConfig
from apkaudit.engines.context import build_context
from apkaudit.engines.enums import EngineStatus
from apkaudit.engines.registry import ENGINE_ORDER
from tests.fixtures.apk_builder import build_apk
from tests.fixtures.privacy_fixtures import privacy_dex, privacy_manifest

ROOT = Path(__file__).resolve().parents[2]


# -- Deadline ------------------------------------------------------------------

def test_deadline_without_a_limit_never_expires():
    d = Deadline(None)
    assert d.expired is False
    assert d.remaining is None


def test_deadline_expires_after_its_budget():
    d = Deadline(0.05)
    assert d.expired is False
    time.sleep(0.08)
    assert d.expired is True
    assert d.remaining == 0.0


def test_deadline_reports_remaining_budget():
    d = Deadline(10)
    assert 9 < d.remaining <= 10
    assert d.elapsed < 1


# -- the budget is actually enforced by Engine.run ----------------------------

class _SlowEngine(Engine):
    engine_id = "E_TEST_SLOW"
    name = "deliberately slow"
    rules = {}

    def analyse(self, ctx, cfg, out: EngineResult) -> None:
        for _ in range(100):
            if self.out_of_time(out):
                return
            time.sleep(0.01)


class _CrashingEngine(Engine):
    engine_id = "E_TEST_CRASH"
    name = "deliberately broken"
    rules = {}

    def analyse(self, ctx, cfg, out):
        raise RuntimeError("boom")


@pytest.fixture(scope="module")
def privacy_apk(tmp_path_factory):
    p = tmp_path_factory.mktemp("apks") / "privacy.apk"
    p.write_bytes(build_apk(privacy_manifest(), {"classes.dex": privacy_dex()}))
    return p


@pytest.fixture(scope="module")
def ctx(privacy_apk, tmp_path_factory):
    cfg = EngineConfig(jadx_bin="jadx-not-installed")
    return build_context(privacy_apk, tmp_path_factory.mktemp("ws"), cfg, decompile=False)


def test_engine_over_budget_reports_timed_out(ctx):
    cfg = EngineConfig(jadx_bin="x", engine_time_limits={"E_TEST_SLOW": 0.05})
    res = _SlowEngine().run(ctx, cfg)
    assert res.status == EngineStatus.TIMED_OUT
    assert res.stats["timed_out"] is True
    assert "stopped_after_s" in res.stats
    assert "partial" in res.error
    # It stopped early rather than running all 100 iterations (which take ~1s).
    assert res.duration_s < 0.5


def test_engine_within_budget_succeeds(ctx):
    cfg = EngineConfig(jadx_bin="x", engine_time_limits={"E_TEST_SLOW": 30})
    res = _SlowEngine().run(ctx, cfg)
    assert res.status == EngineStatus.SUCCEEDED
    assert res.stats.get("timed_out") is None
    assert res.stats["time_budget_s"] == 30


def test_engine_without_a_configured_budget_runs_unbounded(ctx):
    res = _SlowEngine().run(ctx, EngineConfig(jadx_bin="x"))
    assert res.status == EngineStatus.SUCCEEDED
    assert "time_budget_s" not in res.stats


def test_a_crashing_engine_is_isolated(ctx):
    """One broken engine must degrade the report, not kill the scan."""
    res = _CrashingEngine().run(ctx, EngineConfig(jadx_bin="x"))
    assert res.status == EngineStatus.FAILED
    assert "RuntimeError: boom" in res.error
    assert res.findings == []


def test_real_engines_all_have_a_configured_budget():
    """A production engine without a budget can hang a scan indefinitely."""
    from django.conf import settings
    limits = settings.ANALYSIS["ENGINE_TIME_LIMITS"]
    missing = [e for e in ENGINE_ORDER if e not in limits]
    assert not missing, f"engines with no time budget: {missing}"


# -- the CLI -------------------------------------------------------------------

def _cli(*args, cwd=ROOT):
    return subprocess.run(
        [sys.executable, "-m", "apkaudit.engines.cli", *args],
        cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace",
    )


def test_cli_runs_without_django_installed(privacy_apk, tmp_path):
    """
    The architectural claim, made executable: the CLI imports the engines with
    Django blocked at the import hook and still produces findings.
    """
    guard = tmp_path / "sitecustomize.py"
    guard.write_text(
        "import builtins\n"
        "_real = builtins.__import__\n"
        "def _guard(name, *a, **k):\n"
        "    if name == 'django' or name.startswith('django.'):\n"
        "        raise ImportError('django reached from the engine CLI: ' + name)\n"
        "    return _real(name, *a, **k)\n"
        "builtins.__import__ = _guard\n",
        encoding="utf-8",
    )
    env = {"PYTHONPATH": f"{tmp_path}{';' if sys.platform == 'win32' else ':'}{ROOT}",
           "PATH": "", "SYSTEMROOT": "C:\\Windows"}
    proc = subprocess.run(
        [sys.executable, "-m", "apkaudit.engines.cli", str(privacy_apk), "--quiet"],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
        errors="replace", env=env,
    )
    assert "django reached from the engine CLI" not in (proc.stdout + proc.stderr)
    assert proc.returncode == 1, proc.stderr          # findings present
    assert "P01_SENSITIVE_DATA_EGRESS" in proc.stdout


def test_cli_json_output_is_wellformed(privacy_apk, tmp_path):
    out = tmp_path / "r.json"
    proc = _cli(str(privacy_apk), "--json", str(out), "--quiet")
    assert proc.returncode == 1, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["package"] == "com.example.pf"
    assert {e["engine_id"] for e in data["engines"]} == set(ENGINE_ORDER)
    e3 = next(e for e in data["engines"] if e["engine_id"] == "E3_PRIVACY_FLOW")
    assert e3["status"] == "SUCCEEDED" and e3["findings"]
    assert data["summary"]["CRITICAL"] >= 1


def test_cli_engine_selection(privacy_apk, tmp_path):
    out = tmp_path / "r.json"
    proc = _cli(str(privacy_apk), "--engine", "E1_MANIFEST", "--json", str(out), "--quiet")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert [e["engine_id"] for e in data["engines"]] == ["E1_MANIFEST"]
    assert proc.returncode in (0, 1)


def test_cli_min_severity_filters_and_sets_exit_code(privacy_apk):
    low = _cli(str(privacy_apk), "--min-severity", "LOW", "--quiet", "--no-colour")
    crit = _cli(str(privacy_apk), "--min-severity", "CRITICAL", "--quiet", "--no-colour")
    assert len(crit.stdout) < len(low.stdout)
    assert crit.returncode == 1          # a CRITICAL finding exists in this fixture
    assert "P04_SENSITIVE_DATA_IN_LOG" not in crit.stdout


def test_cli_rejects_a_zip_bomb(tmp_path):
    """A host-resource threat still stops the CLI with exit status 2."""
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"x")
        zf.writestr("assets/zeros", b"\x00" * (300 * 1024 * 1024))
    bad = tmp_path / "bomb.apk"
    bad.write_bytes(buf.getvalue())
    proc = _cli(str(bad), "--quiet")
    assert proc.returncode == 2
    assert "rejected" in proc.stderr.lower()


def test_cli_analyses_an_apk_with_a_tampered_entry(tmp_path, privacy_apk):
    """
    An APK that contains a traversal/absolute-path entry is analysed, not refused:
    a security auditor must be able to inspect a tampered package.
    """
    import io
    import zipfile
    data = privacy_apk.read_bytes()
    buf = io.BytesIO(data)
    with zipfile.ZipFile(buf, "a") as zf:
        zf.writestr("/AndroidManifest.xml/classes.dex.png", b"evil")
    bad = tmp_path / "tampered.apk"
    bad.write_bytes(buf.getvalue())
    proc = _cli(str(bad), "--quiet", "--min-severity", "HIGH")
    assert proc.returncode in (0, 1), proc.stderr        # analysed, not a code-2 rejection
    assert "rejected" not in proc.stderr.lower()


def test_cli_reports_a_missing_file(tmp_path):
    proc = _cli(str(tmp_path / "nope.apk"))
    assert proc.returncode == 2 and "is not a file" in proc.stderr


def test_cli_rejects_an_unknown_engine(privacy_apk):
    proc = _cli(str(privacy_apk), "--engine", "E9_NONSENSE")
    assert proc.returncode == 2 and "unknown engine" in proc.stderr


def test_cli_lists_the_rule_catalogue():
    proc = _cli("--list-rules", "x")
    assert proc.returncode == 0
    for engine_id in ENGINE_ORDER:
        assert engine_id in proc.stdout
    assert "MASVS" in proc.stdout and "CWE-" in proc.stdout


def test_cli_output_survives_a_legacy_console(privacy_apk):
    """
    Finding titles contain an arrow; a cp1252 console cannot encode it, and that
    once crashed the run mid-report. Output must be reconfigured, not left to fail.
    """
    import os
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONPATH=str(ROOT))
    proc = subprocess.run(
        [sys.executable, "-m", "apkaudit.engines.cli", str(privacy_apk),
         "--min-severity", "HIGH", "--no-colour"],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
        errors="replace", env=env,
    )
    assert "UnicodeEncodeError" not in proc.stderr
    assert proc.returncode == 1
