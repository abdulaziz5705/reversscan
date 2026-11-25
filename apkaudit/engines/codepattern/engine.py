"""
E2 — code-pattern engine.

Runs the declarative rule packs (`apkaudit/rules/packs/*.yaml`) over the DEX.
This is the engine the YAML schema exists for: everything specific to a rule
lives in data, and this file is only the machinery that gathers facts and asks
the evaluator whether each rule holds.

Scope decides where a rule is tested:
  * **method** — the predicate must hold within one method's own code. This is
    the common case (a WebView configured unsafely in one place).
  * **class** — the predicate holds over a class: any of its methods' calls, plus
    the class's interfaces, superclass and empty-override shape.
  * **app** — the predicate holds anywhere in the application.

Facts are gathered once. Watched calls (every `call` leaf across every rule) are
located through androguard's method cross-references, exactly as E4 does, and the
containing method body is decoded so an argument constraint can be resolved on the
spot. Strings, interfaces and superclasses are gathered for the class- and
app-scoped rules.
"""
from __future__ import annotations

import logging

from ...rules.loader import all_pattern_rules, as_rule_meta
from ...rules.schema import CallLeaf, Rule
from ..attribution import classify
from ..base import Engine, EngineResult, Evidence, RuleMeta
from ..config import EngineConfig
from ..context import AnalysisContext
from ..crypto.slicing import MethodBody, SliceKind, resolve_register  # noqa: F401 — SliceKind re-exported for tests
from ..enums import Attribution, Confidence, EnvelopeFlag, EvidenceKind, Severity
from .evaluator import CallMatch, Facts, evaluate

log = logging.getLogger(__name__)
MAX_FINDINGS = 400


class _PackRules(dict):
    """
    E2's rules, surfaced in the shape every other engine uses — but read from the
    YAML packs lazily, on first access, rather than at import.

    The packs live on disk and are loaded once, cached, and turned into RuleMeta.
    Doing it lazily means the module imports cleanly whether or not the packs have
    been written yet, and a test that rewrites the packs can clear the loader's
    cache and see the change. The registry, the correlator, the report and the
    i18n catalogue all read `CodePatternEngine.rules` and never know the
    difference from a Python-defined rule set.
    """

    _loaded = False
    _filling = False

    def _ensure(self):
        # Guard against re-entrancy: dict.update/clear below do not touch the
        # overridden accessors, but the comparison and construction must not loop
        # back into _ensure through this instance.
        if self._filling:
            return
        self._filling = True
        try:
            current = {rid: as_rule_meta(rule) for rid, rule in all_pattern_rules().items()}
            if not self._loaded or dict.__ne__(self, current):
                dict.clear(self)
                dict.update(self, current)
                self._loaded = True
        finally:
            self._filling = False

    def __getitem__(self, key):
        self._ensure()
        return super().__getitem__(key)

    def __contains__(self, key):
        self._ensure()
        return super().__contains__(key)

    def __iter__(self):
        self._ensure()
        return super().__iter__()

    def __len__(self):
        self._ensure()
        return super().__len__()

    def values(self):
        self._ensure()
        return super().values()

    def items(self):
        self._ensure()
        return super().items()

    def keys(self):
        self._ensure()
        return super().keys()

    def get(self, key, default=None):
        self._ensure()
        return super().get(key, default)


class CodePatternEngine(Engine):
    engine_id = "E2_CODE_PATTERN"
    name = "Code pattern"
    requires_dex = True

    # The declarative pack, read lazily (see _PackRules). Every other part of the
    # system sees E2's rules like any other engine's.
    rules: dict[str, RuleMeta] = _PackRules()

    def analyse(self, ctx: AnalysisContext, cfg: EngineConfig, out: EngineResult) -> None:
        pattern_rules = all_pattern_rules()
        if not pattern_rules:
            out.stats["rules"] = 0
            return

        degraded = bool(ctx.flags & {EnvelopeFlag.OBFUSCATED, EnvelopeFlag.DYNAMIC_LOADING,
                                     EnvelopeFlag.REFLECTION_USED})
        self._cap = Confidence.MEDIUM if degraded else Confidence.HIGH
        self._package = ctx.metadata.package
        out.stats["confidence_cap"] = self._cap.value
        out.stats["rules"] = len(pattern_rules)

        watched = self._watched_calls(pattern_rules.values())
        call_index = self._index_calls(ctx, watched, out)
        string_index = self._index_strings(ctx)
        class_shapes = self._index_classes(ctx, pattern_rules.values())

        for rule in pattern_rules.values():
            if self.out_of_time(out) or len(out.findings) >= MAX_FINDINGS:
                break
            self._apply(rule, call_index, string_index, class_shapes, out)

    # -- fact gathering ------------------------------------------------------
    def _watched_calls(self, rules) -> set[tuple[str, str]]:
        watched: set[tuple[str, str]] = set()
        for rule in rules:
            for leaf in rule.match.leaves():
                if isinstance(leaf, CallLeaf):
                    watched.add((leaf.class_, leaf.method))
        return watched

    def _index_calls(self, ctx, watched, out) -> dict:
        """
        Every watched call site, grouped so facts can be built per scope.

        Returns a structure holding, for each containing method, the CallMatch
        objects in it; and a flat map of class -> method keys. The decoded body
        and the call's argument registers are attached so an argument constraint
        resolves without re-decoding.
        """
        by_method: dict[str, Facts] = {}
        by_class: dict[str, list[str]] = {}
        examined = 0
        for cls, meth in watched:
            if self.out_of_time(out):
                break
            try:
                matches = list(ctx.analysis.find_methods(classname=cls, methodname=meth))
            except Exception as exc:  # noqa: BLE001
                log.debug("find_methods(%s,%s) failed: %s", cls, meth, exc)
                continue
            for ma in matches:
                if str(ma.class_name) != cls or str(ma.name) != meth:
                    continue
                for site_body, ins in self._call_sites_of(ma, ctx):
                    examined += 1
                    key = site_body.locator
                    facts = by_method.setdefault(key, Facts())
                    cm = CallMatch(site_body.class_name, site_body.method_name,
                                   site_body.descriptor, ins.offset, ins.disasm())
                    # Attach the body and arg state for the argument-constraint check,
                    # resolved lazily by _attach_arg below when a rule needs it.
                    object.__setattr__(cm, "_body", site_body)  # type: ignore[attr-defined]
                    object.__setattr__(cm, "_use_index", ins.index)  # type: ignore[attr-defined]
                    object.__setattr__(cm, "_call_regs", ins.call_args)  # type: ignore[attr-defined]
                    facts.calls.setdefault(f"{cls}->{meth}", []).append(cm)
                    by_class.setdefault(site_body.class_name, []).append(key)
        out.stats["call_sites_examined"] = examined
        return {"by_method": by_method, "by_class": by_class}

    def _call_sites_of(self, method_analysis, ctx):
        """Decode each caller of a watched method and yield (body, invoke instr)."""
        try:
            xrefs = list(method_analysis.get_xref_from())
        except Exception as exc:  # noqa: BLE001
            log.debug("xrefs unavailable: %s", exc)
            return
        for xref in xrefs:
            caller = xref[1] if isinstance(xref, tuple) else xref
            body = MethodBody.from_analysis(caller)
            if body is None:
                continue
            target = f"{method_analysis.class_name}->{method_analysis.name}"
            for ins in body.instrs:
                if ins.is_invoke and ins.ref:
                    cls, mname = ins.target
                    if f"{cls}->{mname}" == target:
                        yield body, ins

    def _index_strings(self, ctx) -> dict[str, set[str]]:
        """class name -> the string literals referenced from it, plus an app-wide set."""
        per_class: dict[str, set[str]] = {}
        app: set[str] = set()
        try:
            strings = list(ctx.analysis.get_strings())
        except Exception:  # noqa: BLE001
            return {"_app": app}
        for sa in strings:
            try:
                value = str(sa.get_value())
            except Exception as exc:  # noqa: BLE001 — an unreadable string entry is skipped
                log.debug("could not read a string value: %s", exc)
                continue
            app.add(value)
            try:
                xrefs = sa.get_xref_from()
            except Exception:  # noqa: BLE001
                xrefs = []
            for xref in xrefs:
                holder = xref[0] if isinstance(xref, tuple) else getattr(xref, "class_name", None)
                if holder is not None:
                    per_class.setdefault(str(holder), set()).add(value)
        per_class["_app"] = app
        return per_class

    def _index_classes(self, ctx, rules) -> dict[str, Facts]:
        """
        Interfaces, superclass and empty-override facts, only for classes a rule
        could care about. Walking every class to decode every method would cost
        more than the rest of E2; class-shape rules are rare, so this stays cheap.
        """
        wants_shape = any(
            leaf.kind in {"implements", "extends", "empty_override"}
            for rule in rules for leaf in rule.match.leaves())
        if not wants_shape:
            return {}
        override_names = {leaf.method for rule in rules for leaf in rule.match.leaves()
                          if leaf.kind == "empty_override"}
        shapes: dict[str, Facts] = {}
        for cls in _safe_classes(ctx):
            try:
                if cls.is_external():
                    continue
                name = str(cls.name)
                interfaces = set(str(i) for i in (cls.implements or ()))
                superclass = str(cls.extends) if cls.extends else ""
            except Exception as exc:  # noqa: BLE001 — a class we cannot introspect is skipped
                log.debug("could not read class shape: %s", exc)
                continue
            facts = Facts(interfaces=interfaces, supers={superclass} if superclass else set())
            for encoded in _safe_methods(cls):
                if encoded.get_name() in override_names:
                    body = MethodBody.from_encoded(name, encoded)
                    if body is not None and _is_empty_body(body):
                        facts.empty_overrides[encoded.get_name()] = CallMatch(
                            name, encoded.get_name(), encoded.get_descriptor(), 0,
                            f"{encoded.get_name()} has an empty body")
            shapes[name] = facts
        return shapes

    # -- rule application ----------------------------------------------------
    def _apply(self, rule: Rule, call_index, string_index, class_shapes, out) -> None:
        if rule.scope == "method":
            self._apply_method(rule, call_index, string_index, out)
        elif rule.scope == "class":
            self._apply_class(rule, call_index, string_index, class_shapes, out)
        else:
            self._apply_app(rule, call_index, string_index, out)

    def _apply_method(self, rule, call_index, string_index, out) -> None:
        for method_key, facts in call_index["by_method"].items():
            class_name = method_key.split("->", 1)[0]
            facts.strings = sorted(string_index.get(class_name, set()))
            ok, evidence = evaluate(rule.match, facts)
            if ok and self._attributable(rule, class_name):
                self._emit(rule, class_name, evidence, out)

    def _apply_class(self, rule, call_index, string_index, class_shapes, out) -> None:
        classes = set(call_index["by_class"]) | set(class_shapes)
        for class_name in classes:
            facts = self._class_facts(class_name, call_index, string_index, class_shapes)
            ok, evidence = evaluate(rule.match, facts)
            if ok and self._attributable(rule, class_name):
                self._emit(rule, class_name, evidence, out)

    def _apply_app(self, rule, call_index, string_index, out) -> None:
        facts = Facts(strings=sorted(string_index.get("_app", set())))
        for method_facts in call_index["by_method"].values():
            for key, sites in method_facts.calls.items():
                facts.calls.setdefault(key, []).extend(sites)
        ok, evidence = evaluate(rule.match, facts)
        if ok:
            self._emit(rule, self._package or "application", evidence, out)

    def _class_facts(self, class_name, call_index, string_index, class_shapes) -> Facts:
        shape = class_shapes.get(class_name, Facts())
        facts = Facts(interfaces=set(shape.interfaces), supers=set(shape.supers),
                     empty_overrides=dict(shape.empty_overrides),
                     strings=sorted(string_index.get(class_name, set())))
        for key in call_index["by_class"].get(class_name, []):
            for call_key, sites in call_index["by_method"][key].calls.items():
                facts.calls.setdefault(call_key, []).extend(sites)
        return facts

    def _attributable(self, rule, class_name) -> bool:
        """An app_code_only rule is not raised against a bundled SDK's own code."""
        if not rule.app_code_only:
            return True
        attribution, _ = classify(class_name, self._package)
        return attribution == Attribution.APP_CODE

    def _emit(self, rule, owning_class, evidence, out) -> None:
        attribution, sdk = classify(owning_class, self._package)
        confidence = Confidence(rule.confidence)
        if confidence.rank > self._cap.rank:
            confidence = self._cap
        ev = [
            Evidence(kind=EvidenceKind.CODE_SITE, locator=m.locator or owning_class,
                     summary=m.disasm, detail=self._detail(m))
            for m in evidence[:6]
        ] or [Evidence(kind=EvidenceKind.CODE_SITE, locator=owning_class,
                       summary=f"{rule.title} in {owning_class}")]
        self.emit(
            out, rule.id, ev,
            severity=Severity(rule.severity),
            confidence=confidence,
            attribution=attribution,
            sdk_name=sdk,
            fingerprint_key=f"{rule.id}:{owning_class}",
            category=rule.data_category or "",
            pack_rule=True,
        )

    def _detail(self, m: CallMatch) -> dict:
        detail = {}
        if m.class_name:
            detail["class"] = m.class_name
        if m.method_name:
            detail["method"] = m.method_name
        return detail


# -- helpers reused from the crypto engine's class walk ----------------------
def _is_empty_body(body: MethodBody) -> bool:
    meaningful = [i for i in body.instrs if not i.name.startswith("nop")]
    return len(meaningful) == 1 and meaningful[0].name.startswith("return")


def _safe_classes(ctx: AnalysisContext):
    try:
        return list(ctx.analysis.get_classes())
    except Exception:  # noqa: BLE001
        return []


def _safe_methods(cls):
    try:
        return list(cls.get_vm_class().get_methods())
    except Exception:  # noqa: BLE001
        return []
