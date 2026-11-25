"""
Evaluating a declarative predicate against decompiled bytecode.

The engine does the finding; this module answers one question: given a method (or
a class, or the whole app) and a predicate, does the predicate hold, and what is
the evidence? Keeping it apart from the engine means the boolean logic is tested
on its own, with hand-built facts, without an APK in sight.

The one subtlety is argument constraints. `setJavaScriptEnabled(true)` must match
while `setJavaScriptEnabled(someFlag)` must not, so a `call` leaf with an `arg`
resolves that argument with the same backward slicer E4 uses. A value the slicer
cannot pin down (it came from a field, a parameter, another call) does **not**
satisfy an argument constraint: the engine reports what it can prove, and an
unresolved argument is not proof.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ...rules.schema import ArgConstraint, CallLeaf, Predicate, StringLeaf
from ..crypto.slicing import SliceKind, resolve_register


@dataclass(frozen=True)
class CallMatch:
    """One call site that satisfied a `call` leaf."""
    class_name: str
    method_name: str
    descriptor: str
    offset: int
    disasm: str

    @property
    def locator(self) -> str:
        # A class-shape or string match has no call site; it returns "" so the
        # engine falls back to locating the finding at the owning class.
        if not self.class_name and not self.method_name:
            return ""
        return f"{self.class_name}->{self.method_name}{self.descriptor} @{self.offset:#06x}"


@dataclass
class Facts:
    """
    What is true about one scope, gathered once and queried by the predicate.

    `calls` maps "Lclass;->method" to the sites where it is invoked *within this
    scope* (a method's own code, a class's methods, or the whole app). `strings`
    is the literal pool visible in the scope. `interfaces` and `supers` are the
    class-shape facts, empty for a method scope.
    """
    calls: dict[str, list[CallMatch]] = field(default_factory=dict)
    strings: list[str] = field(default_factory=list)
    interfaces: set[str] = field(default_factory=set)
    supers: set[str] = field(default_factory=set)
    #: method_name -> True when that method is an empty override in this class.
    empty_overrides: dict[str, CallMatch] = field(default_factory=dict)


def _arg_satisfied(site_body, use_index: int, constraint: ArgConstraint, call_regs: tuple[int, ...]) -> bool:
    """Whether the constrained argument of a call resolves to the required value."""
    if constraint.index >= len(call_regs):
        return False
    reg = call_regs[constraint.index]
    value = resolve_register(site_body, use_index, reg)

    if constraint.is_ is not None:
        # A boolean argument is an int literal 0/1 in Dalvik.
        if value.kind is not SliceKind.INT:
            return False
        return bool(value.value) is constraint.is_

    if constraint.equals is not None:
        if value.kind is SliceKind.STRING:
            return str(value.value) == str(constraint.equals)
        if value.kind is SliceKind.INT:
            try:
                return int(value.value) == int(constraint.equals)
            except (TypeError, ValueError):
                return False
        return False

    if constraint.matches is not None:
        if value.kind is not SliceKind.STRING or value.value is None:
            return False
        return re.search(constraint.matches, str(value.value)) is not None

    return False


def _leaf_matches(leaf, facts: Facts) -> list[CallMatch]:
    """The evidence a leaf produces, or [] when it does not hold."""
    if isinstance(leaf, CallLeaf):
        key = f"{leaf.class_}->{leaf.method}"
        sites = facts.calls.get(key, [])
        if leaf.arg is None:
            return list(sites)
        # The argument constraint is resolved here, against each site, because it
        # belongs to *this* leaf: two rules — or two branches of one rule — can
        # constrain the same call differently (MODE_WORLD_READABLE vs _WRITEABLE),
        # so the check cannot be precomputed once per call site. Each site carries
        # its decoded body and the invoke's argument registers.
        matched = []
        for site in sites:
            body = getattr(site, "_body", None)
            if body is None:
                continue
            if _arg_satisfied(body, getattr(site, "_use_index", 0), leaf.arg,
                              getattr(site, "_call_regs", ())):
                matched.append(site)
        return matched
    if isinstance(leaf, StringLeaf):
        hits = [s for s in facts.strings
                if len(s) >= leaf.min_length and re.search(leaf.matches, s)]
        return [CallMatch("", "", "", 0, f'string literal: "{h[:120]}"') for h in hits[:4]]
    if leaf.kind == "implements":
        return [CallMatch("", "", "", 0, f"implements {leaf.interface}")] if leaf.interface in facts.interfaces else []
    if leaf.kind == "extends":
        return [CallMatch("", "", "", 0, f"extends {leaf.superclass}")] if leaf.superclass in facts.supers else []
    if leaf.kind == "empty_override":
        site = facts.empty_overrides.get(leaf.method)
        return [site] if site is not None else []
    return []


def evaluate(predicate: Predicate, facts: Facts) -> tuple[bool, list[CallMatch]]:
    """
    Whether the predicate holds over the facts, and the evidence for it.

    Evidence is the union of what the *positive* leaves matched: a `none` branch
    contributes nothing to show, because "X does not happen here" has no location
    a reader could inspect.
    """
    if predicate.leaf is not None:
        matches = _leaf_matches(predicate.leaf, facts)
        return bool(matches), matches

    if predicate.all is not None:
        evidence: list[CallMatch] = []
        for node in predicate.all:
            ok, ev = evaluate(node, facts)
            if not ok:
                return False, []
            evidence.extend(ev)
        return True, evidence

    if predicate.any is not None:
        for node in predicate.any:
            ok, ev = evaluate(node, facts)
            if ok:
                return True, ev
        return False, []

    if predicate.none is not None:
        for node in predicate.none:
            ok, _ = evaluate(node, facts)
            if ok:
                return False, []          # a forbidden pattern is present
        return True, []                   # none present; no evidence to show
    return False, []
