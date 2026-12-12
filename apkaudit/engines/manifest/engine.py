"""
E1 — Manifest & configuration engine.

Pure androguard + lxml over the decoded AndroidManifest.xml and the Network
Security Config. No decompilation required, so this engine runs on every APK and
is the first real finding in the vertical slice.
"""
from __future__ import annotations

from ..base import Engine, EngineResult, Evidence, RuleMeta
from ..config import EngineConfig
from ..context import ANDROID_NS, AnalysisContext, as_bool, axml_attr
from ..enums import Confidence, EvidenceKind, Severity
from .nsc import parse_network_security_config

# Android "dangerous" permission groups (API 23+ runtime model). Used for the
# inventory finding that E3 later correlates with code.
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG", "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP", "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.BODY_SENSORS", "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH", "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.BLUETOOTH_SCAN", "android.permission.BLUETOOTH_CONNECT",
    "android.permission.NEARBY_WIFI_DEVICES", "android.permission.POST_NOTIFICATIONS",
}

# Permissions that are not "dangerous" but routinely abused for data collection.
SENSITIVE_NORMAL_PERMISSIONS = {
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    "android.permission.READ_LOGS",
    "android.permission.PACKAGE_USAGE_STATS",
}

R = RuleMeta  # brevity

RULES: dict[str, RuleMeta] = {
    "M01_DEBUGGABLE": R(
        "M01_DEBUGGABLE", "Application is debuggable",
        "android:debuggable=\"true\" lets any user with ADB access attach a debugger, dump memory, "
        "and invoke arbitrary code in the app's process. Release builds must never ship with it.",
        "Remove android:debuggable from the manifest (release builds default to false) and verify "
        "the build variant used for distribution.",
        Severity.HIGH, masvs=("MASVS-RESILIENCE-4", "MASVS-CODE-4"), maswe=("MASWE-0067",),
        cwe=(489,), mastg=("MASTG-TEST-0226",),
    ),
    "M02_ALLOW_BACKUP": R(
        "M02_ALLOW_BACKUP", "Application data can be backed up via ADB",
        "android:allowBackup=\"true\" (or unspecified below API 31) permits `adb backup` to export the "
        "app's private data, including databases and shared preferences, to an attacker-controlled host.",
        "Set android:allowBackup=\"false\", or if backup is required, restrict it with "
        "android:fullBackupContent / android:dataExtractionRules and exclude sensitive files.",
        Severity.MEDIUM, masvs=("MASVS-STORAGE-1",), maswe=("MASWE-0004",), cwe=(530,),
        mastg=("MASTG-TEST-0262",),
    ),
    "M03_CLEARTEXT_TRAFFIC": R(
        "M03_CLEARTEXT_TRAFFIC", "Cleartext (HTTP) network traffic is permitted",
        "The application allows unencrypted HTTP connections, exposing traffic to interception and "
        "modification on any shared network.",
        "Set android:usesCleartextTraffic=\"false\" and/or provide a Network Security Config with "
        "cleartextTrafficPermitted=\"false\"; migrate all endpoints to HTTPS.",
        Severity.HIGH, masvs=("MASVS-NETWORK-1",), maswe=("MASWE-0050",), cwe=(319,),
        mastg=("MASTG-TEST-0024",),
    ),
    "M04_NSC_USER_TRUST_ANCHORS": R(
        "M04_NSC_USER_TRUST_ANCHORS", "Network Security Config trusts user-installed certificates",
        "A <trust-anchors> entry with <certificates src=\"user\"/> makes the app trust CAs installed by the "
        "device user, which enables trivial TLS interception by anyone who can install a certificate.",
        "Remove src=\"user\" from base-config / domain-config trust anchors in release builds; keep it "
        "only inside <debug-overrides>.",
        Severity.HIGH, masvs=("MASVS-NETWORK-1",), maswe=("MASWE-0052",), cwe=(295,),
        mastg=("MASTG-TEST-0021",),
    ),
    "M05_NSC_DEBUG_OVERRIDES": R(
        "M05_NSC_DEBUG_OVERRIDES", "Network Security Config ships debug overrides",
        "<debug-overrides> is present. Android ignores it when debuggable=false, but its presence in a "
        "release artefact indicates debug configuration leaking into distribution.",
        "Keep debug-overrides in a debug-only source set.",
        Severity.LOW, masvs=("MASVS-NETWORK-1",), cwe=(489,),
    ),
    "M06_EXPORTED_COMPONENT": R(
        "M06_EXPORTED_COMPONENT", "Exported component without permission protection",
        "The component is reachable by any other application on the device and declares no "
        "android:permission. Depending on its logic this enables intent spoofing, data access, or "
        "privilege escalation.",
        "Set android:exported=\"false\" unless external access is intended; otherwise protect it with a "
        "signature-level permission and validate all incoming intents.",
        Severity.MEDIUM, masvs=("MASVS-PLATFORM-1",), maswe=("MASWE-0070",), cwe=(926,),
        mastg=("MASTG-TEST-0029",),
    ),
    "M07_WEAK_CUSTOM_PERMISSION": R(
        "M07_WEAK_CUSTOM_PERMISSION", "Custom permission with weak protection level",
        "A custom permission is declared with protectionLevel \"normal\" (or unspecified). Any app can "
        "request it silently, so components guarded by it are effectively unprotected.",
        "Use protectionLevel=\"signature\" for permissions that guard internal components.",
        Severity.MEDIUM, masvs=("MASVS-PLATFORM-1",), cwe=(276,),
    ),
    "M08_LOW_MIN_SDK": R(
        "M08_LOW_MIN_SDK", "Low minSdkVersion permits installation on unsupported Android versions",
        "Devices below the runtime-permission model (API 23) and modern TLS defaults receive no security "
        "updates; supporting them widens the attack surface for every user.",
        "Raise minSdkVersion to at least 23 (ideally 26+) unless there is a documented requirement.",
        Severity.LOW, masvs=("MASVS-CODE-1",), maswe=("MASWE-0077",), cwe=(1104,),
    ),
    "M09_STALE_TARGET_SDK": R(
        "M09_STALE_TARGET_SDK", "targetSdkVersion lags current platform hardening",
        "A low targetSdkVersion opts the app out of platform mitigations introduced in later releases "
        "(scoped storage, exported-component enforcement, cleartext blocking, pending-intent mutability).",
        "Target the current or previous Android API level and address the behaviour changes.",
        Severity.MEDIUM, masvs=("MASVS-CODE-1",), maswe=("MASWE-0077",), cwe=(1104,),
    ),
    "M10_SHARED_USER_ID": R(
        "M10_SHARED_USER_ID", "sharedUserId is set",
        "Apps sharing a user ID share a sandbox: any app signed with the same key and declaring the same "
        "sharedUserId reads this app's private data. The attribute is deprecated since API 29.",
        "Remove android:sharedUserId; migrate with android:sharedUserMaxSdkVersion if needed.",
        Severity.MEDIUM, masvs=("MASVS-STORAGE-1",), cwe=(250,),
    ),
    "M11_TASK_HIJACK": R(
        "M11_TASK_HIJACK", "Activity configuration susceptible to task hijacking (StrandHogg)",
        "An exported activity with a custom taskAffinity or singleTask/singleInstance launch mode on a "
        "target below API 28 can be placed into a malicious task, enabling UI spoofing.",
        "Set android:taskAffinity=\"\" for sensitive activities, avoid singleTask where unnecessary, "
        "and raise targetSdkVersion.",
        Severity.LOW, masvs=("MASVS-PLATFORM-3",), cwe=(1021,),
    ),
    "M12_PROVIDER_GRANT_URI": R(
        "M12_PROVIDER_GRANT_URI", "Exported ContentProvider grants URI permissions without a permission",
        "An exported provider with grantUriPermissions=\"true\" and no read/write permission lets other "
        "apps obtain persistent access to its data via URI grants.",
        "Set exported=\"false\" or require android:readPermission / android:writePermission, and scope "
        "grants with <grant-uri-permission> paths.",
        Severity.HIGH, masvs=("MASVS-PLATFORM-1",), cwe=(926,),
    ),
    "M13_UNVERIFIED_DEEP_LINK": R(
        "M13_UNVERIFIED_DEEP_LINK", "HTTP(S) deep link without App Links verification",
        "An intent-filter handles http/https URLs without android:autoVerify=\"true\", so a malicious app "
        "can register the same URL pattern and intercept links meant for this app.",
        "Add android:autoVerify=\"true\" and publish assetlinks.json; validate all deep-link parameters.",
        Severity.LOW, masvs=("MASVS-PLATFORM-1",), maswe=("MASWE-0071",), cwe=(939,),
        mastg=("MASTG-TEST-0028",),
    ),
    "M14_DANGEROUS_PERMISSIONS": R(
        "M14_DANGEROUS_PERMISSIONS", "Dangerous permissions requested (inventory)",
        "Inventory of runtime (dangerous) and sensitive permissions. On its own this is NOT a "
        "vulnerability; E3 correlates each permission with code that actually exercises it.",
        "Request only permissions the app's core functionality requires; declare rationale in-app.",
        Severity.INFO, masvs=("MASVS-PRIVACY-1",), maswe=("MASWE-0117",),
    ),
    "M15_SENSITIVE_PERMISSIONS": R(
        "M15_SENSITIVE_PERMISSIONS", "Highly sensitive capability permission requested",
        "Permissions such as QUERY_ALL_PACKAGES, BIND_ACCESSIBILITY_SERVICE or READ_LOGS grant "
        "broad surveillance capability and are restricted by store policy.",
        "Remove unless essential; document the justification for store review.",
        Severity.MEDIUM, masvs=("MASVS-PRIVACY-1",), cwe=(250,),
    ),
    "M16_NO_NSC": R(
        "M16_NO_NSC", "No Network Security Config declared",
        "Without a Network Security Config the app relies on platform defaults; below targetSdk 28 "
        "that means cleartext is allowed and no certificate pinning is declared.",
        "Add res/xml/network_security_config.xml with cleartextTrafficPermitted=\"false\" and, where "
        "appropriate, <pin-set> entries.",
        Severity.LOW, masvs=("MASVS-NETWORK-1",), mastg=("MASTG-TEST-0024",),
    ),
    "M17_TAPJACKING_ABSENT": R(
        "M17_TAPJACKING_ABSENT", "No activity declares tapjacking protection",
        "No activity (or application) in the manifest sets android:filterTouchesWhenObscured=\"true\". "
        "An overlay rendered by another app can intercept taps on sensitive buttons — approve, pay, "
        "grant permission — while the user believes they are tapping this app. The platform does not "
        "turn this protection on by default; a sensitive screen must opt in. See CVE-2010-5054 and "
        "later overlay-tapjacking cases.",
        "Add android:filterTouchesWhenObscured=\"true\" on the root view of every sensitive activity "
        "(login, payment, permission grants), or on <application> to apply it everywhere. For custom "
        "views, override onFilterTouchEventForSecurity.",
        Severity.INFO, masvs=("MASVS-PLATFORM-1",), maswe=("MASWE-0084",), cwe=(1021,),
        mastg=("MASTG-TEST-0032",),
    ),
}


class ManifestEngine(Engine):
    engine_id = "E1_MANIFEST"
    name = "Manifest & configuration"
    rules = RULES

    def analyse(self, ctx: AnalysisContext, cfg: EngineConfig, out: EngineResult) -> None:
        root = ctx.manifest
        app = root.find("application")
        target_sdk = ctx.metadata.target_sdk or 0
        min_sdk = ctx.metadata.min_sdk or 0
        out.stats.update({"target_sdk": target_sdk, "min_sdk": min_sdk})

        if app is not None:
            self._application_flags(ctx, cfg, out, app, target_sdk)
            self._components(ctx, cfg, out, app, target_sdk, min_sdk)
            self._tapjacking(ctx, out, app)
        self._network_security(ctx, cfg, out, app, target_sdk)
        self._sdk_levels(ctx, cfg, out, min_sdk, target_sdk)
        self._permissions(ctx, cfg, out, root)

    # ------------------------------------------------------------------ tapjacking
    def _tapjacking(self, ctx, out, app) -> None:
        """
        Emit M17 when no activity (and not the application itself) opts into the
        tap-filter. filterTouchesWhenObscured can be set on <application> for
        every activity at once, on a single <activity>, or on a root view in the
        layout XML — we can only see the first two from the manifest, so the
        rule's finding is advisory (LOW / MEDIUM confidence): a layout attribute
        set programmatically would be a false positive.
        """
        if as_bool(axml_attr(app, "filterTouchesWhenObscured")) is True:
            return
        for comp in app.findall("activity") + app.findall("activity-alias"):
            if as_bool(axml_attr(comp, "filterTouchesWhenObscured")) is True:
                return
        self.emit(out, "M17_TAPJACKING_ABSENT",
                  [self._ev("application", "filterTouchesWhenObscured", "(absent on <application> and every <activity>)")],
                  confidence=Confidence.MEDIUM)

    # ------------------------------------------------------------------ application
    def _application_flags(self, ctx, cfg, out, app, target_sdk):
        if as_bool(axml_attr(app, "debuggable")):
            self.emit(out, "M01_DEBUGGABLE", [self._ev("application", "debuggable", "true")])

        allow_backup = as_bool(axml_attr(app, "allowBackup"))
        backup_rules = axml_attr(app, "fullBackupContent") or axml_attr(app, "dataExtractionRules")
        # Default is true; API 31+ ignores allowBackup for cloud backup but adb backup is still gated by it
        if (allow_backup is None and target_sdk < 31) or allow_backup is True:
            if not backup_rules:
                sev = Severity.MEDIUM if allow_backup is True else Severity.LOW
                self.emit(
                    out, "M02_ALLOW_BACKUP",
                    [self._ev("application", "allowBackup", "true" if allow_backup else "(default true)")],
                    severity=sev,
                    confidence=Confidence.HIGH if allow_backup is True else Confidence.MEDIUM,
                )

        shared = axml_attr(ctx.manifest, "sharedUserId")
        if shared:
            self.emit(out, "M10_SHARED_USER_ID", [self._ev("manifest", "sharedUserId", shared)])

    # ------------------------------------------------------------------ network
    def _network_security(self, ctx, cfg, out, app, target_sdk):
        if app is None:
            return
        cleartext_attr = as_bool(axml_attr(app, "usesCleartextTraffic"))
        nsc_ref = axml_attr(app, "networkSecurityConfig")
        nsc = parse_network_security_config(ctx.apk, nsc_ref) if nsc_ref else None
        out.stats["nsc_present"] = nsc is not None

        # Effective cleartext policy
        if nsc is not None:
            if nsc.base_cleartext_permitted is True or nsc.any_domain_cleartext:
                where = "base-config" if nsc.base_cleartext_permitted else "domain-config"
                self.emit(
                    out, "M03_CLEARTEXT_TRAFFIC",
                    [Evidence(EvidenceKind.MANIFEST_NODE, f"{nsc.path}//{where}[@cleartextTrafficPermitted=true]",
                              f"cleartextTrafficPermitted=\"true\" in {where}", snippet=nsc.raw_excerpt,
                              detail={"domains": nsc.cleartext_domains})],
                    severity=Severity.MEDIUM if (where == "domain-config" and nsc.cleartext_domains) else Severity.HIGH,
                )
            if nsc.user_trust_anchors_outside_debug:
                self.emit(out, "M04_NSC_USER_TRUST_ANCHORS",
                          [Evidence(EvidenceKind.MANIFEST_NODE, f"{nsc.path}//trust-anchors/certificates[@src=user]",
                                    "User CA store trusted in release configuration", snippet=nsc.raw_excerpt)])
            if nsc.has_debug_overrides:
                self.emit(out, "M05_NSC_DEBUG_OVERRIDES",
                          [Evidence(EvidenceKind.MANIFEST_NODE, f"{nsc.path}//debug-overrides",
                                    "<debug-overrides> present in shipped config")],
                          confidence=Confidence.MEDIUM)
        elif cleartext_attr is True:
            self.emit(out, "M03_CLEARTEXT_TRAFFIC", [self._ev("application", "usesCleartextTraffic", "true")])
        elif cleartext_attr is None and target_sdk < 28:
            self.emit(
                out, "M03_CLEARTEXT_TRAFFIC",
                [self._ev("application", "usesCleartextTraffic", f"(default true for targetSdk {target_sdk} < 28)")],
                severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                description="No cleartext policy is declared and targetSdkVersion is below 28, where the "
                            "platform default permits HTTP.",
            )
        if nsc is None and not nsc_ref:
            self.emit(out, "M16_NO_NSC", [self._ev("application", "networkSecurityConfig", "(absent)")],
                      confidence=Confidence.HIGH,
                      severity=Severity.LOW if target_sdk >= 28 else Severity.MEDIUM)

    # ------------------------------------------------------------------ components
    def _components(self, ctx, cfg, out, app, target_sdk, min_sdk):
        exported_count = 0
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in app.findall(tag):
                name = axml_attr(comp, "name") or "?"
                filters = comp.findall("intent-filter")
                exported = self._is_exported(comp, tag, bool(filters), target_sdk, min_sdk)
                if not exported:
                    continue
                exported_count += 1
                perm = axml_attr(comp, "permission")
                read_perm = axml_attr(comp, "readPermission")
                write_perm = axml_attr(comp, "writePermission")
                is_main = any(
                    (a.get(f"{{{ANDROID_NS}}}name") == "android.intent.action.MAIN")
                    for f in filters for a in f.findall("action")
                )
                locator = f"AndroidManifest.xml//{tag}[@name={name}]"
                detail = {"component": name, "type": tag, "has_intent_filter": bool(filters),
                          "explicit_exported": axml_attr(comp, "exported")}

                if tag == "provider":
                    grants = as_bool(axml_attr(comp, "grantUriPermissions"))
                    if not (perm or read_perm or write_perm):
                        rule = "M12_PROVIDER_GRANT_URI" if grants else "M06_EXPORTED_COMPONENT"
                        self.emit(out, rule,
                                  [Evidence(EvidenceKind.MANIFEST_NODE, locator,
                                            f"Exported provider {name} without permission", detail=detail)],
                                  severity=Severity.HIGH, fingerprint_key=name)
                elif not perm and not is_main:
                    sev = {"service": Severity.MEDIUM, "receiver": Severity.MEDIUM,
                           "activity": Severity.LOW, "activity-alias": Severity.LOW}[tag]
                    # Implicitly exported (via intent-filter only) is lower confidence as a problem
                    conf = Confidence.HIGH if axml_attr(comp, "exported") else Confidence.MEDIUM
                    self.emit(out, "M06_EXPORTED_COMPONENT",
                              [Evidence(EvidenceKind.MANIFEST_NODE, locator,
                                        f"Exported {tag} {name} without android:permission", detail=detail)],
                              severity=sev, confidence=conf, fingerprint_key=name,
                              title=f"Exported {tag} without permission: {name.rsplit('.', 1)[-1]}")

                if tag in ("activity", "activity-alias"):
                    self._deep_links(out, comp, name, filters)
                    self._task_hijack(out, comp, name, target_sdk)
        out.stats["exported_components"] = exported_count

        # custom permissions
        for p in ctx.manifest.findall("permission"):
            pname = axml_attr(p, "name") or "?"
            level = (axml_attr(p, "protectionLevel") or "normal").lower()
            # androguard may render protectionLevel as hex flags; "0x0" == normal
            if level in {"normal", "0x0", "0x00000000"}:
                self.emit(out, "M07_WEAK_CUSTOM_PERMISSION",
                          [Evidence(EvidenceKind.MANIFEST_NODE, f"AndroidManifest.xml//permission[@name={pname}]",
                                    f"{pname} protectionLevel={level}", detail={"permission": pname})],
                          fingerprint_key=pname)

    @staticmethod
    def _is_exported(comp, tag, has_filters, target_sdk, min_sdk) -> bool:
        explicit = as_bool(axml_attr(comp, "exported"))
        if explicit is not None:
            return explicit
        if tag == "provider":
            # providers default exported=true only when minSdk < 17
            return min_sdk < 17
        # API 31+ requires an explicit value when filters exist; absent → install fails,
        # so a parsed APK with filters and no attribute is pre-31 behaviour.
        return has_filters

    def _deep_links(self, out, comp, name, filters):
        for f in filters:
            schemes = {axml_attr(d, "scheme") for d in f.findall("data")} - {None}
            if schemes & {"http", "https"} and not as_bool(axml_attr(f, "autoVerify")):
                hosts = sorted({axml_attr(d, "host") for d in f.findall("data")} - {None})
                self.emit(out, "M13_UNVERIFIED_DEEP_LINK",
                          [Evidence(EvidenceKind.MANIFEST_NODE,
                                    f"AndroidManifest.xml//activity[@name={name}]/intent-filter[data@scheme=http]",
                                    f"{name} handles "
                                    f"{', '.join(sorted(schemes & {'http', 'https'}))} links "
                                    f"for {hosts or ['*']} without autoVerify",
                                    detail={"component": name, "hosts": hosts})],
                          fingerprint_key=f"{name}:{','.join(hosts)}")
                break

    def _task_hijack(self, out, comp, name, target_sdk):
        if target_sdk >= 28:
            return
        affinity = axml_attr(comp, "taskAffinity")
        launch = _launch_mode(axml_attr(comp, "launchMode"))
        risky_launch = launch in {"singletask", "singleinstance"}
        if affinity or risky_launch:
            self.emit(out, "M11_TASK_HIJACK",
                      [Evidence(EvidenceKind.MANIFEST_NODE, f"AndroidManifest.xml//activity[@name={name}]",
                                f"taskAffinity={affinity!r} launchMode={launch or 'standard'} targetSdk={target_sdk}",
                                detail={"component": name})],
                      confidence=Confidence.MEDIUM, fingerprint_key=name)

    # ------------------------------------------------------------------ sdk levels
    def _sdk_levels(self, ctx, cfg, out, min_sdk, target_sdk):
        if min_sdk and min_sdk < cfg.min_sdk_warn_below:
            self.emit(out, "M08_LOW_MIN_SDK", [self._ev("uses-sdk", "minSdkVersion", str(min_sdk))],
                      severity=Severity.MEDIUM if min_sdk < 21 else Severity.LOW)
        if target_sdk and target_sdk < cfg.target_sdk_warn_below:
            self.emit(out, "M09_STALE_TARGET_SDK", [self._ev("uses-sdk", "targetSdkVersion", str(target_sdk))],
                      severity=Severity.HIGH if target_sdk < cfg.target_sdk_high_below else Severity.MEDIUM)

    # ------------------------------------------------------------------ permissions
    def _permissions(self, ctx, cfg, out, root):
        requested = sorted({axml_attr(p, "name") for p in root.findall("uses-permission")} - {None})
        dangerous = [p for p in requested if p in DANGEROUS_PERMISSIONS]
        sensitive = [p for p in requested if p in SENSITIVE_NORMAL_PERMISSIONS]
        out.stats.update({"permissions_requested": len(requested), "permissions_dangerous": len(dangerous)})
        if dangerous:
            self.emit(out, "M14_DANGEROUS_PERMISSIONS",
                      [Evidence(EvidenceKind.MANIFEST_NODE, f"AndroidManifest.xml//uses-permission[{p}]",
                                p, detail={"permission": p}) for p in dangerous],
                      fingerprint_key="inventory", permissions=dangerous, all_requested=requested)
        for p in sensitive:
            self.emit(out, "M15_SENSITIVE_PERMISSIONS",
                      [Evidence(EvidenceKind.MANIFEST_NODE, f"AndroidManifest.xml//uses-permission[{p}]", p,
                                detail={"permission": p})],
                      fingerprint_key=p, title=f"Sensitive permission requested: {p.rsplit('.', 1)[-1]}")

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _ev(tag: str, attr: str, value: str) -> Evidence:
        return _ev(tag, attr, value)


_LAUNCH_MODES = {0: "standard", 1: "singletop", 2: "singletask", 3: "singleinstance", 4: "singleinstanceperTask"}


def _launch_mode(raw: str | None) -> str:
    """AXML renders enum attrs as hex ('0x00000002'); source XML uses names."""
    if not raw:
        return "standard"
    v = raw.strip().lower()
    if v.startswith("0x") or v.isdigit():
        try:
            return _LAUNCH_MODES.get(int(v, 0), v)
        except ValueError:
            return v
    return v


def _ev(tag: str, attr: str, value: str) -> Evidence:
        return Evidence(EvidenceKind.MANIFEST_NODE, f"AndroidManifest.xml//{tag}[@{attr}]",
                        f"<{tag} android:{attr}=\"{value}\">", detail={"tag": tag, "attribute": attr, "value": value})
