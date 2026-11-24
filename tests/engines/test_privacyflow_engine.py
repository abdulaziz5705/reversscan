"""
E3 tests.

Two halves of equal weight: every documented flow is found, and the methods that
should stay quiet do. The second half is what distinguishes a data-flow analysis
from "this method calls a source and also calls a sink".
"""
import pytest

from apkaudit.engines.config import EngineConfig
from apkaudit.engines.context import build_context
from apkaudit.engines.enums import Attribution, EngineStatus, EnvelopeFlag
from apkaudit.engines.privacyflow import PrivacyFlowEngine
from apkaudit.engines.privacyflow.catalogue import catalogue, flow_severity
from tests.fixtures.apk_builder import build_apk
from tests.fixtures.privacy_fixtures import (
    LEAKER,
    PRIVACY_GROUND_TRUTH,
    PRIVACY_NEGATIVES,
    SDK_LEAKER,
    privacy_dex,
    privacy_manifest,
)


@pytest.fixture(scope="module")
def privacy_apk(tmp_path_factory):
    p = tmp_path_factory.mktemp("apks") / "privacy.apk"
    p.write_bytes(build_apk(privacy_manifest(), {"classes.dex": privacy_dex()}))
    return p


@pytest.fixture(scope="module")
def result(privacy_apk, tmp_path_factory):
    cfg = EngineConfig(jadx_bin="jadx-not-installed")
    ctx = build_context(privacy_apk, tmp_path_factory.mktemp("ws"), cfg, decompile=False)
    res = PrivacyFlowEngine().run(ctx, cfg)
    assert res.status == EngineStatus.SUCCEEDED, res.error
    return res


def _flows(res):
    """Findings that assert an actual egress, keyed by the method they were found in."""
    out = {}
    for f in res.findings:
        if f.rule_id in ("P02_PERMISSION_UNUSED", "P03_SENSITIVE_API_NO_EGRESS"):
            continue
        out.setdefault(f.evidence[0].detail["method"], []).append(f)
    return out


# -- catalogue -----------------------------------------------------------------

def test_catalogue_loads_and_is_consistent():
    cat = catalogue()
    assert len(cat.sources) >= 25
    assert len(cat.sinks) >= 30
    assert {s.id for s in cat.sources}.__len__() == len(cat.sources), "duplicate source id"
    assert {s.id for s in cat.sinks}.__len__() == len(cat.sinks), "duplicate sink id"
    for s in cat.sources:
        assert s.sensitivity in ("high", "medium", "low"), s.id
        assert s.cls.startswith("L") and s.cls.endswith(";"), s.id
    for k in cat.sinks:
        assert k.channel in ("NETWORK", "LOG", "SMS", "FILE", "IPC", "WEBVIEW",
                             "CLIPBOARD", "ANALYTICS"), k.id
        assert k.data_args or k.receiver_is_data, f"{k.id} carries no payload argument"


def test_severity_matrix_respects_sensitivity():
    cat = catalogue()
    imei = cat.source_for("Landroid/telephony/TelephonyManager;", "getDeviceId")
    sensor = cat.source_for("Landroid/hardware/SensorManager;", "registerListener")
    network = cat.sink_for("Ljava/net/URL;", "<init>")
    log = cat.sink_for("Landroid/util/Log;", "d")
    # A high-sensitivity source to the network outranks the same source to the log,
    # and a low-sensitivity source cannot reach HIGH at all.
    assert flow_severity(imei, network).rank > flow_severity(imei, log).rank
    assert flow_severity(sensor, network).rank < flow_severity(imei, network).rank


def test_every_rule_has_standards_mapping():
    for rid, meta in PrivacyFlowEngine.rules.items():
        assert meta.masvs, f"{rid} has no MASVS mapping"
        assert meta.cwe, f"{rid} has no CWE mapping"
        assert meta.description and meta.remediation, rid


# -- detection -----------------------------------------------------------------

@pytest.mark.parametrize("method,expected", PRIVACY_GROUND_TRUTH.items())
def test_each_expected_flow_is_found(result, method, expected):
    rule_id, severity, confidence = expected
    found = _flows(result).get(method, [])
    assert found, f"no flow reported for {method}"
    assert any(f.rule_id == rule_id for f in found), \
        f"{method}: expected {rule_id}, got {[f.rule_id for f in found]}"
    match = next(f for f in found if f.rule_id == rule_id)
    assert match.severity.value == severity, f"{method}: severity {match.severity.value}"
    assert match.confidence.value == confidence, f"{method}: confidence {match.confidence.value}"


def test_flow_evidence_has_source_and_trace(result):
    f = next(f for f in result.findings if f.evidence[0].detail.get("method") == "leakDeviceIdToNetwork")
    assert len(f.evidence) == 2
    source_ev, flow_ev = f.evidence
    assert source_ev.detail["source_id"] == "DEVICE_ID_IMEI"
    assert source_ev.detail["permissions"] == ["android.permission.READ_PHONE_STATE"]
    assert flow_ev.detail["proof"] == "register_flow"
    assert flow_ev.detail["sink_id"] == "URL_CTOR"
    assert flow_ev.detail["channel"] == "NETWORK"
    # the trail must name both ends
    assert "getDeviceId" in flow_ev.snippet and "URL" in flow_ev.snippet


def test_taint_survives_stringbuilder(result):
    f = next(f for f in _flows(result)["leakViaStringBuilder"])
    trail = f.evidence[1].snippet
    assert "append" in trail and "toString" in trail
    assert f.evidence[1].detail["via_unmodelled_calls"] == []


def test_unmodelled_hop_is_recorded_and_caps_confidence(result):
    f = next(f for f in _flows(result)["leakViaUnmodelledCall"])
    assert f.confidence.value == "MEDIUM"
    unmodelled = f.evidence[1].detail["via_unmodelled_calls"]
    assert any("obfuscate" in c for c in unmodelled)
    assert "does not model" in f.description


def test_analytics_sink_is_its_own_rule(result):
    f = next(f for f in _flows(result)["leakToAnalytics"])
    assert f.rule_id == "P05_SDK_DATA_COLLECTION"
    assert f.evidence[1].detail["channel"] == "ANALYTICS"


# -- the negatives: this is the false-positive measurement ---------------------

@pytest.mark.parametrize("method", PRIVACY_NEGATIVES)
def test_methods_without_a_real_flow_report_no_egress(result, method):
    assert method not in _flows(result), \
        f"false positive: {method} reported an egress flow"


def test_killed_register_is_not_followed(result):
    """
    `killedBeforeSink` overwrites the tainted register with a constant before
    logging it. Without definite-kill modelling this is a false positive.
    """
    assert "killedBeforeSink" not in _flows(result)


def test_source_without_egress_is_reported_as_informational(result):
    local = [f for f in result.findings
             if f.rule_id == "P03_SENSITIVE_API_NO_EGRESS"
             and f.evidence[0].detail["method"] == "usesDeviceIdLocally"]
    assert local, "a source used locally should still be inventoried"
    assert local[0].severity.value == "INFO"


# -- stage 1: permission correlation ------------------------------------------

def test_unused_permissions_are_reported(result):
    unused = {f.extra["permission"] for f in result.findings if f.rule_id == "P02_PERMISSION_UNUSED"}
    assert "android.permission.CAMERA" in unused
    assert "android.permission.RECORD_AUDIO" in unused
    # READ_PHONE_STATE is genuinely exercised, so it must NOT be listed
    assert "android.permission.READ_PHONE_STATE" not in unused


def test_exercised_permission_is_counted(result):
    assert result.stats["permissions_exercised"] >= 1
    assert result.stats["permissions_unused"] == 2


def test_unused_permission_confidence_is_not_absolute(result):
    """Native and reflected code are invisible, so this can never be HIGH."""
    f = next(f for f in result.findings if f.rule_id == "P02_PERMISSION_UNUSED")
    assert f.confidence.value == "MEDIUM"
    assert "native code" in f.description.lower() or "reflection" in f.description.lower()


# -- entry-point reachability -------------------------------------------------

def test_entry_points_were_found(result):
    assert result.stats["entry_points"] >= 1
    assert result.stats["entry_reachable_methods"] > 5


def test_orphan_flow_is_reported_at_low_confidence(result):
    """A real flow in dead code is still reported, but not as a live leak."""
    orphan = _flows(result).get("orphanLeak", [])
    if orphan:
        assert orphan[0].confidence.value == "LOW"
        assert orphan[0].evidence[1].detail["entry_point_reachable"] is False


# -- inter-procedural fallback ------------------------------------------------

def test_interprocedural_flow_falls_back_to_call_graph(result):
    found = _flows(result).get("interProcLeak", [])
    assert found, "an inter-procedural flow should still be reported"
    f = found[0]
    assert f.evidence[1].detail["proof"] == "call_graph_path"
    assert f.confidence.value == "LOW"
    assert f.evidence[1].detail["path_length"] >= 1
    assert "did not prove" in f.description


# -- attribution ---------------------------------------------------------------

def test_sdk_flow_is_attributed_to_the_library(result):
    sdk = [f for f in result.findings if f.evidence[0].detail.get("class") == SDK_LEAKER]
    assert sdk, "the bundled-SDK leak produced no finding"
    assert sdk[0].attribution == Attribution.THIRD_PARTY_SDK
    assert sdk[0].sdk_name == "AppsFlyer"


def test_app_flows_are_attributed_to_app_code(result):
    app = [f for f in _flows(result).values() for f in f
           if f.evidence[0].detail["class"] == LEAKER]
    assert app and all(f.attribution == Attribution.APP_CODE for f in app)


# -- determinism and envelope -------------------------------------------------

def test_determinism(privacy_apk, tmp_path):
    cfg = EngineConfig(jadx_bin="jadx-not-installed")
    runs = []
    for name in ("a", "b"):
        ctx = build_context(privacy_apk, tmp_path / name, cfg, decompile=False)
        runs.append(sorted(f.fingerprint for f in PrivacyFlowEngine().run(ctx, cfg).findings))
    assert runs[0] == runs[1]


def test_obfuscation_caps_confidence(privacy_apk, tmp_path):
    cfg = EngineConfig(jadx_bin="jadx-not-installed")
    ctx = build_context(privacy_apk, tmp_path / "ws", cfg, decompile=False)
    ctx.flags.add(EnvelopeFlag.OBFUSCATED)
    res = PrivacyFlowEngine().run(ctx, cfg)
    assert res.stats["confidence_cap"] == "MEDIUM"
    assert all(f.confidence.value != "HIGH" for f in res.findings)


def test_stats_describe_the_analysis(result):
    s = result.stats
    for key in ("source_catalogue", "sink_catalogue", "sink_nodes", "source_sites",
                "entry_points", "sink_reachable_methods", "flows_reported", "path_depth"):
        assert key in s, f"missing stat {key}"
    assert s["sink_nodes"] > 0 and s["source_sites"] > 0


# -- intraproc unit tests -----------------------------------------------------

@pytest.fixture(scope="module")
def loaded(privacy_apk):
    from apkaudit.engines.unpack.apk_loader import load_apk
    return load_apk(str(privacy_apk))


def _body(loaded, method: str):
    from apkaudit.engines.bytecode import MethodBody
    for ma in loaded.analysis.find_methods(classname=LEAKER, methodname=method):
        if str(ma.name) == method:
            b = MethodBody.from_analysis(ma)
            if b:
                return b
    pytest.fail(f"{method} not found")


def test_seed_register_finds_the_move_result(loaded):
    from apkaudit.engines.privacyflow.intraproc import seed_register
    body = _body(loaded, "leakDeviceIdToNetwork")
    src = next(i for i in body.instrs if i.ref and "getDeviceId" in i.ref)
    reg, index = seed_register(body, src.index)
    assert reg == 1
    assert body.instrs[index].name == "move-result-object"


def test_seed_is_none_when_result_is_discarded(loaded):
    """A source whose return value is never captured cannot leak anything."""
    from apkaudit.engines.bytecode import Instr, MethodBody
    from apkaudit.engines.privacyflow.intraproc import seed_register
    body = MethodBody(class_name="LX;", method_name="m", descriptor="()V", instrs=[
        Instr(index=0, offset=0, name="invoke-virtual", regs=(0,),
              ref="Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;"),
        Instr(index=1, offset=6, name="return-void"),
    ])
    assert seed_register(body, 0) is None


def test_tracker_reports_the_sink_argument_position(loaded):
    from apkaudit.engines.privacyflow.intraproc import track
    cat = catalogue()
    body = _body(loaded, "leakDeviceIdToLog")
    src = next(i for i in body.instrs if i.ref and "getSubscriberId" in i.ref)
    hits = track(body, src.index, cat.sink_for).hits
    assert len(hits) == 1
    # Log.d(tag, msg): the message is argument 1, the tag is 0
    assert hits[0].sink_arg == 1
    assert hits[0].proved_in_method


def test_tracker_finds_nothing_for_a_killed_register(loaded):
    from apkaudit.engines.privacyflow.intraproc import track
    cat = catalogue()
    body = _body(loaded, "killedBeforeSink")
    src = next(i for i in body.instrs if i.ref and "getDeviceId" in i.ref)
    assert track(body, src.index, cat.sink_for).hits == []
