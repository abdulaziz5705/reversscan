"""
E3 — Permission → source → sink reachability engine.

This is the part of the system that answers the question the assignment actually
asks: does the application collect data it has no business collecting? A declared
permission does not answer it, and neither does the presence of an API call. Three
separate pieces of evidence are required before an egress finding is raised:

  1. the permission that guards the data is declared (or none is needed),
  2. a source API that reads the data is present and reachable from an entry point,
  3. the value returned by that source reaches an egress sink.

Each piece is reported separately so a reader can check the chain rather than
trust the conclusion. Where only the first two hold, the finding says exactly
that (P03) instead of being inflated into a leak.

Design lineage: the source/sink model follows FlowDroid and SuSi; the
backward-from-sinks search direction follows DamFlow; the confidence tiering
exists because this is not a sound IFDS analysis and should not be read as one.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from ..attribution import classify
from ..base import Engine, EngineResult, Evidence, RuleMeta
from ..bytecode import MethodBody
from ..config import EngineConfig
from ..context import AnalysisContext, axml_attr
from ..enums import Attribution, Confidence, EnvelopeFlag, EvidenceKind, Severity
from .catalogue import Sink, Source, catalogue, flow_severity
from .intraproc import TaintHit, track
from .reachability import (
    DEFAULT_CUTOFF,
    backward_from_sinks,
    build_index,
    find_entry_points,
    forward_from_entrypoints,
    shortest_call_path,
)

log = logging.getLogger(__name__)

MAX_FINDINGS = 400
MAX_SOURCE_SITES = 2000

R = RuleMeta
RULES: dict[str, RuleMeta] = {
    "P01_SENSITIVE_DATA_EGRESS": R(
        "P01_SENSITIVE_DATA_EGRESS", "Sensitive data reaches an egress channel",
        "A value read from a privacy-sensitive API reaches a channel that sends it out of the "
        "application: a network request, an SMS, an inter-process message or a WebView. The data flow "
        "is shown as a bytecode trail, so the claim can be checked rather than taken on trust. Static "
        "analysis establishes that the path exists; whether the transfer is disclosed to the user and "
        "covered by consent is a question about the app's privacy policy, which this tool does not read.",
        "Confirm the transfer is necessary, disclosed in the privacy policy and covered by the store "
        "data-safety declaration. Minimise what is sent: prefer a coarse value, a salted per-install "
        "identifier or on-device processing over sending a hardware identifier or precise location.",
        Severity.HIGH, masvs=("MASVS-PRIVACY-1", "MASVS-PRIVACY-3"), maswe=("MASWE-0108",),
        cwe=(200, 359), mastg=("MASTG-TEST-0206",),
    ),
    "P02_PERMISSION_UNUSED": R(
        "P02_PERMISSION_UNUSED", "Declared permission is never exercised in code",
        "A dangerous permission is requested in the manifest, but no API guarded by it was found in "
        "the application's bytecode. The permission enlarges the app's attack surface and its consent "
        "prompt without any functionality depending on it. Note that native code, reflection and "
        "dynamically loaded code are invisible to this analysis, so an unused result is evidence of "
        "over-declaration, not proof of it.",
        "Remove the permission from the manifest. If a bundled SDK requires it, confirm which one and "
        "whether that SDK is still needed; `tools:node=\"remove\"` can strip a permission a dependency "
        "declares on your behalf.",
        Severity.LOW, masvs=("MASVS-PRIVACY-1",), maswe=("MASWE-0117",), cwe=(250, 272),
    ),
    "P03_SENSITIVE_API_NO_EGRESS": R(
        "P03_SENSITIVE_API_NO_EGRESS", "Sensitive API used with no egress path found",
        "A privacy-sensitive API is called and reachable from an entry point, but no path from its "
        "result to an egress channel was found. This is the expected shape for data used locally, and "
        "is recorded so the permission inventory is complete rather than because it is a problem.",
        "No action required. Listed so that a reviewer can see which sensitive APIs the app uses and "
        "confirm each has a purpose the user would expect.",
        Severity.INFO, masvs=("MASVS-PRIVACY-1",), cwe=(359,),
    ),
    "P04_SENSITIVE_DATA_IN_LOG": R(
        "P04_SENSITIVE_DATA_IN_LOG", "Sensitive data written to the system log",
        "A privacy-sensitive value reaches the Android log. On API 16 and above the log is not readable "
        "by other ordinary apps, but it is captured by bug reports, by anyone with ADB access, by "
        "crash-reporting SDKs that attach logs, and by any app holding READ_LOGS on a rooted or "
        "instrumented device. Logging statements also survive into release builds far more often than "
        "developers expect.",
        "Remove the logging, or strip it at build time — guard it behind BuildConfig.DEBUG, or have "
        "ProGuard/R8 remove android.util.Log calls in release builds.",
        Severity.MEDIUM, masvs=("MASVS-STORAGE-2", "MASVS-PRIVACY-1"), maswe=("MASWE-0002",),
        cwe=(532, 359), mastg=("MASTG-TEST-0003",),
    ),
    "P05_SDK_DATA_COLLECTION": R(
        "P05_SDK_DATA_COLLECTION", "Sensitive data passed to a third-party analytics SDK",
        "A privacy-sensitive value is handed to an analytics, attribution or crash-reporting SDK, which "
        "transmits it to a third party under that vendor's terms rather than the app's. This is the "
        "most commonly under-disclosed data flow in mobile apps, and it is the app publisher — not the "
        "SDK vendor — who is accountable for it in a store data-safety declaration.",
        "Confirm the SDK is declared in the store data-safety form and the privacy policy, and that a "
        "lawful basis covers it. Stop passing hardware or user identifiers to it: use the SDK's own "
        "resettable identifier, or disable collection until the user consents.",
        Severity.HIGH, masvs=("MASVS-PRIVACY-1", "MASVS-PRIVACY-3"), maswe=("MASWE-0108",),
        cwe=(200, 359),
    ),
}

CHANNEL_RULE = {
    "LOG": "P04_SENSITIVE_DATA_IN_LOG",
    "ANALYTICS": "P05_SDK_DATA_COLLECTION",
}

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS",
    "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_SMS",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.BODY_SENSORS", "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.QUERY_ALL_PACKAGES", "android.permission.ACCESS_WIFI_STATE",
    "android.permission.BLUETOOTH_CONNECT",
}


@dataclass
class SourceSite:
    """One call to a source API, located in the calling method."""
    source: Source
    body: MethodBody
    index: int
    offset: int
    caller_node: object | None = None

    @property
    def locator(self) -> str:
        return f"{self.body.locator} @{self.offset:#06x}"


class PrivacyFlowEngine(Engine):
    engine_id = "E3_PRIVACY_FLOW"
    name = "Privacy data-flow"
    requires_dex = True
    rules = RULES

    def analyse(self, ctx: AnalysisContext, cfg: EngineConfig, out: EngineResult) -> None:
        cat = catalogue()
        self._package = ctx.metadata.package
        self._cat = cat
        degraded = bool(ctx.flags & {EnvelopeFlag.OBFUSCATED, EnvelopeFlag.DYNAMIC_LOADING,
                                     EnvelopeFlag.REFLECTION_USED})
        self._cap = Confidence.MEDIUM if degraded else Confidence.HIGH
        cutoff = int(cfg.extra.get("PRIVACY_PATH_DEPTH", DEFAULT_CUTOFF))
        out.stats.update({
            "source_catalogue": cat.source_version,
            "sink_catalogue": cat.sink_version,
            "confidence_cap": self._cap.value,
            "path_depth": cutoff,
        })

        index = build_index(ctx.call_graph)
        sink_nodes = self._locate_sinks(index, cat)
        source_sites = self._locate_source_sites(ctx, cat)
        out.stats["sink_nodes"] = len(sink_nodes)
        out.stats["source_sites"] = len(source_sites)

        # Stage 1 — which code the framework can actually reach.
        components = self._component_classes(ctx)
        entry_nodes = find_entry_points(index, components)
        reachable = forward_from_entrypoints(index, entry_nodes, cutoff)
        self._entry_points_known = bool(entry_nodes)
        out.stats["entry_points"] = len(entry_nodes)
        out.stats["entry_reachable_methods"] = len(reachable)

        # Stage 2 — one backward traversal from every sink.
        sink_reachable = backward_from_sinks(index, list(sink_nodes), cutoff)
        out.stats["sink_reachable_methods"] = len(sink_reachable)

        exercised_permissions: set[str] = set()
        flows = 0
        for site in source_sites:
            if self.out_of_time(out):
                break
            if len(out.findings) >= MAX_FINDINGS:
                out.stats["truncated"] = True
                break
            exercised_permissions.update(site.source.permissions)
            if self._handle_site(site, index, sink_nodes, sink_reachable, reachable, cutoff, out):
                flows += 1

        out.stats["flows_reported"] = flows
        self._check_unused_permissions(ctx, exercised_permissions, out)

    # ------------------------------------------------------------------ discovery
    def _locate_sinks(self, index, cat) -> dict:
        """Graph nodes that are sink APIs, mapped to their catalogue entry."""
        found: dict = {}
        for sink in cat.sinks:
            for node in index.nodes_for(sink.cls, sink.method):
                found[node] = sink
        return found

    def _locate_source_sites(self, ctx: AnalysisContext, cat) -> list[SourceSite]:
        sites: list[SourceSite] = []
        bodies: dict[str, MethodBody | None] = {}
        for source in cat.sources:
            try:
                matches = list(ctx.analysis.find_methods(classname=source.cls, methodname=source.method))
            except Exception as exc:  # noqa: BLE001
                log.debug("find_methods(%s) failed: %s", source.id, exc)
                continue
            for ma in matches:
                if str(ma.class_name) != source.cls or str(ma.name) != source.method:
                    continue
                try:
                    xrefs = list(ma.get_xref_from())
                except Exception as exc:  # noqa: BLE001 — one unreadable xref set
                    log.debug("xrefs unavailable for source %s: %s", source.id, exc)
                    continue
                for _cls, caller, offset in xrefs:
                    key = f"{caller.class_name}->{caller.name}{caller.descriptor}"
                    if key not in bodies:
                        bodies[key] = MethodBody.from_analysis(caller)
                    body = bodies[key]
                    if body is None:
                        continue
                    idx = body.index_at(int(offset))
                    if idx is None:
                        continue
                    sites.append(SourceSite(source=source, body=body, index=idx, offset=int(offset),
                                            caller_node=_encoded_of(caller)))
                    if len(sites) >= MAX_SOURCE_SITES:
                        return sites
        return sites

    @staticmethod
    def _component_classes(ctx: AnalysisContext) -> set[str]:
        """Declared component class names, in Dalvik descriptor form."""
        out: set[str] = set()
        package = ctx.metadata.package
        app = ctx.manifest.find("application")
        if app is None:
            return out
        names = []
        app_name = axml_attr(app, "name")
        if app_name:
            names.append(app_name)
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in app.findall(tag):
                n = axml_attr(comp, "name")
                if n:
                    names.append(n)
        for n in names:
            if n.startswith("."):
                n = package + n
            elif "." not in n:
                n = f"{package}.{n}"
            out.add("L" + n.replace(".", "/") + ";")
        return out

    # ------------------------------------------------------------------ per-site
    def _handle_site(self, site, index, sink_nodes, sink_reachable, reachable, cutoff,
                     out: EngineResult) -> bool:
        node = site.caller_node
        entry_reachable = (not self._entry_points_known) or (node in reachable) if node else True

        # Stage 3 — register-level proof inside the method.
        report = track(site.body, site.index, self._cat.sink_for)
        if report.hits:
            for hit in report.hits[:3]:
                self._report_flow(site, hit, None, entry_reachable, out)
            return True

        # Stage 2 fallback — a caller chain to a sink, without register proof.
        #
        # Only legitimate when the value actually left the method. If stage 3
        # tracked it to its death inside this method, the graph cannot know better:
        # reporting anyway turned every method that merely happened to call a sink
        # into a false positive.
        if node is not None and report.escaped and node in sink_reachable:
            path = shortest_call_path(index, node, list(sink_nodes), cutoff)
            if path and len(path) > 2:
                # len(path) == 2 means the sink is called directly by this method,
                # which stage 3 already examined and rejected.
                sink = sink_nodes.get(path[-1])
                self._report_graph_flow(site, path, sink, index, report.escapes,
                                        entry_reachable, out)
                return True

        # Source present, no egress path found.
        if entry_reachable:
            self._report_no_egress(site, out)
        return False

    def _report_flow(self, site: SourceSite, hit: TaintHit, _unused, entry_reachable: bool,
                     out: EngineResult) -> None:
        sink_cls, sink_meth = hit.sink_instr.target
        sink = self._cat.sink_for(sink_cls, sink_meth)
        if sink is None:
            return
        rule_id = CHANNEL_RULE.get(sink.channel, "P01_SENSITIVE_DATA_EGRESS")
        severity = flow_severity(site.source, sink)
        confidence = Confidence.HIGH if hit.proved_in_method else Confidence.MEDIUM
        if not entry_reachable:
            confidence = Confidence.LOW
        self._emit_flow(
            site, sink, rule_id, severity, confidence, out,
            summary=(f"{site.source.label} reaches {sink.label} "
                     f"in {site.body.method_name}()"),
            trail=site.body.slice_lines(hit.trail),
            detail_extra={
                "proof": "register_flow",
                "sink_locator": f"{site.body.locator} @{hit.sink_instr.offset:#06x}",
                "sink_argument": hit.sink_arg,
                "via_unmodelled_calls": list(hit.unmodelled_calls),
                "entry_point_reachable": entry_reachable,
            },
            description_suffix=self._explain_register_flow(site, sink, hit, entry_reachable),
        )

    def _report_graph_flow(self, site: SourceSite, path, sink: Sink | None, index,
                           escapes: list[str], entry_reachable: bool, out: EngineResult) -> None:
        if sink is None:
            return
        rule_id = CHANNEL_RULE.get(sink.channel, "P01_SENSITIVE_DATA_EGRESS")
        severity = flow_severity(site.source, sink)
        severity = _downgrade(severity)      # no register proof: argue it down, not up
        chain = [index.label(n) for n in path]
        self._emit_flow(
            site, sink, rule_id, severity, Confidence.LOW, out,
            summary=(f"{site.source.label} may reach {sink.label} "
                     f"via {len(path) - 1} call(s)"),
            trail="\n".join(f"   {i}. {c}" for i, c in enumerate(chain)),
            detail_extra={
                "proof": "call_graph_path",
                "call_chain": chain,
                "path_length": len(path) - 1,
                "escapes": list(escapes),
                "entry_point_reachable": entry_reachable,
            },
            description_suffix=(
                f"Evidence level: call-graph reachability only. {site.source.label} is read in "
                f"{site.body.method_name}(), the value then leaves that method ("
                + "; ".join(escapes[:2]) +
                f"), and a chain of {len(path) - 1} call(s) reaches {sink.label}. The engine did not "
                f"prove that the value itself travels along that chain, so this is reported at LOW "
                f"confidence and needs manual confirmation."
            ),
        )

    def _emit_flow(self, site: SourceSite, sink: Sink, rule_id: str, severity: Severity,
                   confidence: Confidence, out: EngineResult, *, summary: str, trail: str,
                   detail_extra: dict, description_suffix: str) -> None:
        conf = confidence if confidence.rank <= self._cap.rank else self._cap
        attribution, sdk = classify(site.body.class_name, self._package)
        if sink.channel == "ANALYTICS":
            sdk_attr, sdk_name = classify(sink.cls, self._package)
            if sdk_attr is Attribution.THIRD_PARTY_SDK:
                sdk = sdk or sdk_name
        meta = RULES[rule_id]
        self.emit(
            out, rule_id,
            [
                Evidence(
                    kind=EvidenceKind.CODE_SITE,
                    locator=site.locator,
                    summary=f"source: {site.source.label} ({site.source.id})",
                    snippet=site.body.window(site.index, before=1, after=2),
                    detail={
                        "source_id": site.source.id,
                        "source_class": site.source.cls,
                        "source_method": site.source.method,
                        "category": site.source.category,
                        "sensitivity": site.source.sensitivity,
                        "permissions": list(site.source.permissions),
                        "class": site.body.class_name,
                        "method": site.body.method_name,
                        "descriptor": site.body.descriptor,
                        "offset": site.offset,
                    },
                ),
                Evidence(
                    kind=EvidenceKind.FLOW_TRACE,
                    locator=f"{site.body.locator}#flow",
                    summary=f"sink: {sink.label} ({sink.id}, channel {sink.channel})",
                    snippet=trail,
                    detail={
                        "sink_id": sink.id, "sink_class": sink.cls,
                        "sink_method": sink.method, "channel": sink.channel,
                        **detail_extra,
                    },
                ),
            ],
            severity=severity, confidence=conf,
            title=(summary[:1].upper() + summary[1:])[:200],
            description=meta.description + " " + description_suffix,
            attribution=attribution, sdk_name=sdk,
            fingerprint_key=f"{site.source.id}:{sink.id}:{site.body.class_name}->{site.body.method_name}",
            source_id=site.source.id, sink_id=sink.id, channel=sink.channel,
            category=site.source.category,
        )

    def _report_no_egress(self, site: SourceSite, out: EngineResult) -> None:
        self.emit(
            out, "P03_SENSITIVE_API_NO_EGRESS",
            [Evidence(
                kind=EvidenceKind.CODE_SITE,
                locator=site.locator,
                summary=f"{site.source.label} read, no egress path found",
                snippet=site.body.window(site.index, before=1, after=2),
                detail={
                    "source_id": site.source.id, "category": site.source.category,
                    "permissions": list(site.source.permissions),
                    "class": site.body.class_name, "method": site.body.method_name,
                },
            )],
            confidence=Confidence.MEDIUM,
            title=f"Sensitive API used locally: {site.source.label} in {site.body.method_name}()"[:200],
            attribution=classify(site.body.class_name, self._package)[0],
            sdk_name=classify(site.body.class_name, self._package)[1],
            fingerprint_key=f"{site.source.id}:noegress:{site.body.class_name}->{site.body.method_name}",
            source_id=site.source.id, category=site.source.category,
        )

    # ------------------------------------------------------------------ stage 1
    def _check_unused_permissions(self, ctx: AnalysisContext, exercised: set[str],
                                  out: EngineResult) -> None:
        declared = {
            axml_attr(p, "name") for p in ctx.manifest.findall("uses-permission")
        } - {None}
        dangerous = {p for p in declared if p in DANGEROUS_PERMISSIONS}
        covered = self._cat.permissions_covered
        unused = sorted(p for p in dangerous if p in covered and p not in exercised)
        out.stats.update({
            "permissions_declared_dangerous": len(dangerous),
            "permissions_exercised": len(dangerous & exercised),
            "permissions_unused": len(unused),
        })
        for perm in unused:
            self.emit(
                out, "P02_PERMISSION_UNUSED",
                [Evidence(
                    kind=EvidenceKind.MANIFEST_NODE,
                    locator=f"AndroidManifest.xml//uses-permission[{perm}]",
                    summary=f"{perm} is declared but no API guarded by it was found",
                    detail={"permission": perm,
                            "sources_that_would_use_it": [
                                s.id for s in self._cat.sources if perm in s.permissions]},
                )],
                confidence=Confidence.MEDIUM,     # native/reflected code is invisible here
                title=f"Unused permission: {perm.rsplit('.', 1)[-1]}",
                fingerprint_key=f"P02:{perm}",
                permission=perm,
            )

    # ------------------------------------------------------------------ prose
    @staticmethod
    def _explain_register_flow(site: SourceSite, sink: Sink, hit: TaintHit,
                               entry_reachable: bool) -> str:
        where = "the receiver" if hit.sink_arg < 0 else f"argument {hit.sink_arg}"
        parts = [
            f"Evidence level: register-level data flow proved inside "
            f"{site.body.class_name.strip('L;').replace('/', '.')}."
            f"{site.body.method_name}(). The value returned by {site.source.method}() reaches "
            f"{where} of {sink.method}(), which {sink.label} treats as payload."
        ]
        if hit.via_unmodelled:
            parts.append(
                "The value passes through "
                + ", ".join(c.split('->')[-1] + "()" for c in hit.unmodelled_calls[:3])
                + ", whose behaviour the engine does not model, so confidence is capped at MEDIUM."
            )
        if not entry_reachable:
            parts.append(
                "The enclosing method was not reachable from any application entry point, so this "
                "code may be dead; confidence is reduced accordingly."
            )
        return " ".join(parts)


def _downgrade(sev: Severity) -> Severity:
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    return order[max(0, order.index(sev) - 1)]


def _encoded_of(method_analysis):
    """The call-graph node for a MethodAnalysis (nodes are EncodedMethod objects)."""
    try:
        return method_analysis.get_method()
    except Exception:  # noqa: BLE001
        return None
