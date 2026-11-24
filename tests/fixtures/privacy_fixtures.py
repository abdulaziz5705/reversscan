"""
Ground-truth DEX fixtures for E3.

Each method encodes one flow shape the engine must get right, including the ones
it must stay quiet about. The entry-point class matters: `MainActivity.onCreate`
calls most of the leakers, so entry-point reachability is exercised, and
`orphanLeak` is deliberately called by nobody.
"""
from __future__ import annotations

from .dex_builder import ACC_CONSTRUCTOR, ACC_PUBLIC, DexBuilder

STRING = "Ljava/lang/String;"
OBJECT = "Ljava/lang/Object;"
TELEPHONY = "Landroid/telephony/TelephonyManager;"
LOCATION_MGR = "Landroid/location/LocationManager;"
LOCATION = "Landroid/location/Location;"
LOG = "Landroid/util/Log;"
URL = "Ljava/net/URL;"
SB = "Ljava/lang/StringBuilder;"
APPSFLYER = "Lcom/appsflyer/AppsFlyerLib;"
CONTEXT = "Landroid/content/Context;"
PKG_MANAGER = "Landroid/content/pm/PackageManager;"

ACTIVITY = "Lcom/example/pf/MainActivity;"
LEAKER = "Lcom/example/pf/Leaker;"
UTIL = "Lcom/example/pf/Util;"
SDK_LEAKER = "Lcom/appsflyer/internal/AFTracker;"

# method name -> (rule_id, severity, confidence)
#
# Severities come from the matrix in privacyflow/catalogue.py: sensitivity of the
# source times reach of the channel, with regulated categories (here the phone
# number) escalated when they reach a network, SMS or analytics channel.
PRIVACY_GROUND_TRUTH = {
    "leakDeviceIdToNetwork":  ("P01_SENSITIVE_DATA_EGRESS", "HIGH", "HIGH"),
    "leakDeviceIdToLog":      ("P04_SENSITIVE_DATA_IN_LOG", "MEDIUM", "HIGH"),
    # getLine1Number is PHONE_NUMBER, a regulated category, reaching the network.
    "leakViaStringBuilder":   ("P01_SENSITIVE_DATA_EGRESS", "CRITICAL", "HIGH"),
    "leakViaUnmodelledCall":  ("P04_SENSITIVE_DATA_IN_LOG", "MEDIUM", "MEDIUM"),
    "leakToAnalytics":        ("P05_SDK_DATA_COLLECTION", "HIGH", "HIGH"),
}

# Methods that must produce NO egress finding. This half measures false positives.
PRIVACY_NEGATIVES = (
    "usesDeviceIdLocally",     # source read, result returned, never sent
    "logsOnlyConstants",       # a sink with no sensitive data
    "killedBeforeSink",        # tainted register overwritten before the sink
    "untaintedArgToSink",      # source present, but a different value reaches the sink
)


def _ctor(cls, descriptor: str) -> None:
    c = cls.add_method("<init>", "()V", access=ACC_PUBLIC | ACC_CONSTRUCTOR, locals_=0)
    c.invoke_direct(OBJECT, "<init>", "()V", [c.param_reg(0)])
    c.return_void()


def _leaker(dex: DexBuilder) -> None:
    c = dex.add_class(LEAKER, source_file="Leaker.java")
    _ctor(c, LEAKER)

    # P01 — IMEI straight into a URL. Register-level proof, one method.
    m = c.add_method("leakDeviceIdToNetwork", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.new_instance(2, URL)
    m.invoke_direct(URL, "<init>", f"({STRING})V", [2, 1])
    m.return_void()

    # P04 — IMEI into the system log.
    m = c.add_method("leakDeviceIdToLog", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getSubscriberId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.const_string(2, "AppTag")
    m.invoke_static(LOG, "d", f"({STRING}{STRING})I", [2, 1])
    m.return_void()

    # P01 — through StringBuilder: taint must survive append() and toString().
    m = c.add_method("leakViaStringBuilder", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getLine1Number", f"(){STRING}", [0])
    m.move_result_object(1)
    m.new_instance(2, SB)
    m.invoke_direct(SB, "<init>", "()V", [2])
    m.const_string(3, "https://collect.example.net/?n=")
    m.invoke_virtual(SB, "append", f"({STRING}){SB}", [2, 3])
    m.invoke_virtual(SB, "append", f"({STRING}){SB}", [2, 1])
    m.invoke_virtual(SB, "toString", f"(){STRING}", [2])
    m.move_result_object(4)
    m.new_instance(5, URL)
    m.invoke_direct(URL, "<init>", f"({STRING})V", [5, 4])
    m.return_void()

    # P04 at MEDIUM — the value passes through a method the engine does not model,
    # so the flow is followed but not claimed as proved.
    m = c.add_method("leakViaUnmodelledCall", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.invoke_static(UTIL, "obfuscate", f"({STRING}){STRING}", [1])
    m.move_result_object(2)
    m.const_string(3, "Tag")
    m.invoke_static(LOG, "i", f"({STRING}{STRING})I", [3, 2])
    m.return_void()

    # P05 — handed to an attribution SDK.
    m = c.add_method("leakToAnalytics", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.const4(2, 0)
    m.const_string(3, "install")
    m.invoke_static(APPSFLYER, "logEvent", f"({CONTEXT}{STRING}{STRING})V", [2, 3, 1])
    m.return_void()

    # --- negatives ------------------------------------------------------------
    # Source read and returned to the caller; no sink in this method.
    m = c.add_method("usesDeviceIdLocally", f"(){STRING}")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.return_object(1)

    # A sink, but only constants reach it.
    m = c.add_method("logsOnlyConstants", "()V")
    m.const_string(0, "Tag")
    m.const_string(1, "starting up")
    m.invoke_static(LOG, "d", f"({STRING}{STRING})I", [0, 1])
    m.return_void()

    # The tainted register is overwritten before the sink: a definite kill.
    m = c.add_method("killedBeforeSink", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.const_string(1, "redacted")            # v1 no longer holds the IMEI
    m.const_string(2, "Tag")
    m.invoke_static(LOG, "d", f"({STRING}{STRING})I", [2, 1])
    m.return_void()

    # Source present in the method, but an unrelated constant reaches the sink.
    m = c.add_method("untaintedArgToSink", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.const_string(2, "Tag")
    m.const_string(3, "no personal data here")
    m.invoke_static(LOG, "d", f"({STRING}{STRING})I", [2, 3])
    m.return_void()

    # Reachable from nothing: a real flow in dead code.
    m = c.add_method("orphanLeak", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.const_string(2, "Orphan")
    m.invoke_static(LOG, "d", f"({STRING}{STRING})I", [2, 1])
    m.return_void()

    # Inter-procedural: the source is here, the sink is in a callee. The
    # intra-procedural tracker cannot prove this, so it must fall back to the
    # call graph and report LOW confidence.
    m = c.add_method("interProcLeak", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.invoke_static(UTIL, "forward", f"({STRING})V", [1])
    m.return_void()


def _util(dex: DexBuilder) -> None:
    c = dex.add_class(UTIL, source_file="Util.java")
    _ctor(c, UTIL)
    # Not in the transparent list, so taint through it is MEDIUM, not HIGH.
    m = c.add_method("obfuscate", f"({STRING}){STRING}", locals_=0)
    m.return_object(m.param_reg(0))
    # The sink lives here, one call away from the source.
    m = c.add_method("forward", f"({STRING})V", locals_=1)
    m.const_string(0, "Fwd")
    m.invoke_static(LOG, "d", f"({STRING}{STRING})I", [0, m.param_reg(0)])
    m.return_void()


def _sdk_leaker(dex: DexBuilder) -> None:
    """The same leak, but inside a bundled SDK package, for attribution."""
    c = dex.add_class(SDK_LEAKER, source_file="AFTracker.java")
    m = c.add_method("collect", "()V")
    m.const4(0, 0)
    m.invoke_virtual(TELEPHONY, "getDeviceId", f"(){STRING}", [0])
    m.move_result_object(1)
    m.new_instance(2, URL)
    m.invoke_direct(URL, "<init>", f"({STRING})V", [2, 1])
    m.return_void()


def _activity(dex: DexBuilder) -> None:
    """Entry point: onCreate is framework-invoked, so everything it calls is live."""
    c = dex.add_class(ACTIVITY, super_="Landroid/app/Activity;", source_file="MainActivity.java")
    _ctor(c, ACTIVITY)
    m = c.add_method("onCreate", "(Landroid/os/Bundle;)V", access=ACC_PUBLIC, locals_=0)
    for name in ("leakDeviceIdToNetwork", "leakDeviceIdToLog", "leakViaStringBuilder",
                 "leakViaUnmodelledCall", "leakToAnalytics", "logsOnlyConstants",
                 "killedBeforeSink", "untaintedArgToSink", "interProcLeak"):
        m.invoke_static(LEAKER, name, "()V", [])
    m.invoke_static(LEAKER, "usesDeviceIdLocally", f"(){STRING}", [])
    m.invoke_static(SDK_LEAKER, "collect", "()V", [])
    m.return_void()


def privacy_dex() -> bytes:
    dex = DexBuilder()
    _leaker(dex)
    _util(dex)
    _sdk_leaker(dex)
    _activity(dex)
    return dex.build()


def privacy_manifest():
    """
    Permissions are chosen so stage 1 has something to find both ways:
    READ_PHONE_STATE is genuinely exercised, CAMERA and RECORD_AUDIO are not.
    """
    from .apk_builder import activity, manifest
    return manifest(
        "com.example.pf",
        min_sdk=26, target_sdk=35,
        permissions=[
            "android.permission.INTERNET",
            "android.permission.READ_PHONE_STATE",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
        ],
        application_attrs={"allowBackup": False, "usesCleartextTraffic": False},
        components=[activity("com.example.pf.MainActivity", exported=True, main=True)],
    )
