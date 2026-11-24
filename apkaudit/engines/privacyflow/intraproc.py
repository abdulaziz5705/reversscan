"""
Intra-procedural, register-level taint tracking — stage 3 of the privacy engine.

Call-graph reachability alone over-approximates badly: a method that calls both a
source and a sink has not necessarily passed one to the other. This pass answers
the narrower question that actually matters — *did the value returned by the
source reach an argument the sink treats as payload?* — by following the data
through Dalvik registers, array elements and object fields.

Precision is stated, not assumed:
  * definite kills are modelled, so overwriting a tainted register clears it;
  * transformations that carry data (`StringBuilder.append`, `String.valueOf`,
    Base64, URL encoding) propagate taint and are listed explicitly;
  * any other call propagates taint to its result but sets `via_unmodelled`,
    which caps the finding's confidence at MEDIUM rather than claiming proof.

What it does not do: branches are ignored (instructions are walked in linear
order), and taint is not followed into a callee. Those are the limits that make a
sound IFDS analysis like FlowDroid expensive, and the engine reports confidence
tiers instead of pretending to that standard.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..bytecode import Instr, MethodBody, split_ref

# Calls whose return value carries their input's data. The receiver is also
# tainted for the mutating ones, because the object itself now holds the data.
PURE_TRANSPARENT = {
    "Ljava/lang/String;->valueOf", "Ljava/lang/String;->concat",
    "Ljava/lang/String;->substring", "Ljava/lang/String;->trim",
    "Ljava/lang/String;->replace", "Ljava/lang/String;->replaceAll",
    "Ljava/lang/String;->toLowerCase", "Ljava/lang/String;->toUpperCase",
    "Ljava/lang/String;->getBytes", "Ljava/lang/String;->toCharArray",
    "Ljava/lang/String;->split", "Ljava/lang/String;->format",
    "Ljava/lang/String;->join", "Ljava/lang/String;->toString",
    "Ljava/lang/Object;->toString", "Ljava/lang/StringBuilder;->toString",
    "Ljava/lang/Integer;->toString", "Ljava/lang/Long;->toString",
    "Ljava/lang/Double;->toString", "Ljava/lang/Float;->toString",
    "Ljava/lang/Boolean;->toString",
    "Landroid/util/Base64;->encodeToString", "Landroid/util/Base64;->encode",
    "Landroid/util/Base64;->decode",
    "Ljava/net/URLEncoder;->encode", "Ljava/net/URLDecoder;->decode",
    "Landroid/net/Uri;->encode", "Landroid/net/Uri;->toString",
    "Lorg/json/JSONObject;->toString", "Lorg/json/JSONArray;->toString",
    "Landroid/location/Location;->getLatitude", "Landroid/location/Location;->getLongitude",
    "Landroid/database/Cursor;->getString", "Landroid/database/Cursor;->getBlob",
}
MUTATING_TRANSPARENT = {
    "Ljava/lang/StringBuilder;->append", "Ljava/lang/StringBuffer;->append",
    "Lorg/json/JSONObject;->put", "Lorg/json/JSONArray;->put",
    "Landroid/os/Bundle;->putString", "Landroid/os/Bundle;->putCharSequence",
    "Landroid/content/ContentValues;->put",
    "Landroid/net/Uri$Builder;->appendQueryParameter",
    "Landroid/net/Uri$Builder;->appendPath",
    "Ljava/util/Map;->put", "Ljava/util/HashMap;->put",
    "Ljava/util/List;->add", "Ljava/util/ArrayList;->add",
}

MAX_STEPS = 4000


@dataclass
class TaintHit:
    """A proved flow from the seeded source to a sink argument."""
    sink_instr: Instr
    sink_arg: int                      # data-argument index, or -1 for the receiver
    sink_ref: str
    trail: tuple[int, ...] = ()        # instruction indices that carried the value
    via_unmodelled: bool = False
    unmodelled_calls: tuple[str, ...] = ()

    @property
    def proved_in_method(self) -> bool:
        return not self.via_unmodelled


@dataclass
class TaintReport:
    """
    What the tracker concluded about one source call site.

    `escapes` matters as much as `hits`. If the taint died inside the method — it
    was overwritten, or simply never used — then there is nothing for the
    inter-procedural fallback to look for, and falling back anyway would report a
    flow the tracker has already ruled out. The fallback is only legitimate when
    the value demonstrably left the method.
    """
    hits: list[TaintHit] = field(default_factory=list)
    escapes: list[str] = field(default_factory=list)

    @property
    def escaped(self) -> bool:
        return bool(self.escapes)


@dataclass
class TaintState:
    regs: set[int] = field(default_factory=set)
    fields: set[str] = field(default_factory=set)
    trail: list[int] = field(default_factory=list)
    via_unmodelled: bool = False
    unmodelled: list[str] = field(default_factory=list)

    def taint(self, reg: int, index: int) -> None:
        self.regs.add(reg)
        self.trail.append(index)

    def kill(self, reg: int) -> None:
        self.regs.discard(reg)


def seed_register(body: MethodBody, source_index: int) -> tuple[int, int] | None:
    """
    Where the source's return value lands: (register, instruction index).

    A source is invoked and its result is captured by the following `move-result*`.
    If there is no `move-result`, the return value was discarded and nothing can
    flow. The index is returned as well because tracking must begin *after* that
    instruction — starting on it would read the seed as an ordinary assignment and
    immediately kill the taint it was supposed to introduce.
    """
    for j in range(source_index + 1, min(source_index + 3, len(body.instrs))):
        ins = body.instrs[j]
        if ins.name.startswith("move-result"):
            return (ins.regs[0], j) if ins.regs else None
        if ins.is_invoke:
            break
    return None


def track(body: MethodBody, source_index: int, sink_lookup) -> TaintReport:
    """
    Follow the source's value forward from `source_index`.

    `sink_lookup(class_name, method_name)` returns a sink descriptor (with
    `data_args` and `receiver_is_data`) or None. Reports every sink argument the
    value demonstrably reached, and every way it left the method.
    """
    report = TaintReport()
    seeded = seed_register(body, source_index)
    if seeded is None:
        return report
    seed_reg, seed_index = seeded

    state = TaintState()
    state.taint(seed_reg, source_index)
    hits = report.hits
    pending_result: bool = False
    pending_from_unmodelled: bool = False
    steps = 0

    # Start after the move-result that introduced the taint.
    for i in range(seed_index + 1, len(body.instrs)):
        steps += 1
        if steps > MAX_STEPS:
            break
        ins = body.instrs[i]
        name = ins.name

        # -- the result of the previous invoke --------------------------------
        if name.startswith("move-result"):
            dest = ins.regs[0] if ins.regs else None
            if dest is not None:
                if pending_result:
                    state.taint(dest, i)
                    if pending_from_unmodelled:
                        state.via_unmodelled = True
                else:
                    state.kill(dest)
            pending_result = pending_from_unmodelled = False
            continue
        pending_result = pending_from_unmodelled = False

        # -- calls ------------------------------------------------------------
        if ins.is_invoke:
            cls, meth = split_ref(ins.ref)
            base = f"{cls}->{meth}"
            args = ins.call_args
            recv = ins.receiver

            sink = sink_lookup(cls, meth)
            if sink is not None:
                for pos in sink.data_args:
                    if pos < len(args) and args[pos] in state.regs:
                        hits.append(TaintHit(
                            sink_instr=ins, sink_arg=pos, sink_ref=ins.ref or base,
                            trail=tuple(state.trail + [i]),
                            via_unmodelled=state.via_unmodelled,
                            unmodelled_calls=tuple(state.unmodelled),
                        ))
                        break
                else:
                    if sink.receiver_is_data and recv is not None and recv in state.regs:
                        hits.append(TaintHit(
                            sink_instr=ins, sink_arg=-1, sink_ref=ins.ref or base,
                            trail=tuple(state.trail + [i]),
                            via_unmodelled=state.via_unmodelled,
                            unmodelled_calls=tuple(state.unmodelled),
                        ))

            touched = [r for r in ins.regs if r in state.regs]
            if touched:
                if base in MUTATING_TRANSPARENT:
                    if recv is not None:
                        state.taint(recv, i)
                    pending_result = True
                elif base in PURE_TRANSPARENT:
                    state.trail.append(i)
                    pending_result = True
                else:
                    # Unknown callee: the value may well come back out, so follow
                    # it, but stop claiming the flow was proved here. It has also
                    # left this method, which licenses the inter-procedural search.
                    state.trail.append(i)
                    pending_result = True
                    pending_from_unmodelled = True
                    if base and base not in state.unmodelled:
                        state.unmodelled.append(base)
                    if sink is None and base:
                        escape = f"passed to {base}()"
                        if escape not in report.escapes:
                            report.escapes.append(escape)
            continue

        # -- data movement ----------------------------------------------------
        if name.startswith("move") and len(ins.regs) >= 2:
            dest, src = ins.regs[0], ins.regs[1]
            if src in state.regs:
                state.taint(dest, i)
            else:
                state.kill(dest)
            continue

        if name.startswith("const"):
            if ins.regs:
                state.kill(ins.regs[0])
            continue

        if name.startswith("aput") and len(ins.regs) >= 2:
            if ins.regs[0] in state.regs:
                state.taint(ins.regs[1], i)          # the array now holds tainted data
            continue

        if name.startswith("aget") and len(ins.regs) >= 2:
            if ins.regs[1] in state.regs:
                state.taint(ins.regs[0], i)
            else:
                state.kill(ins.regs[0])
            continue

        if name.startswith(("iput", "sput")) and ins.regs and ins.ref:
            if ins.regs[0] in state.regs:
                state.fields.add(ins.ref)
                state.trail.append(i)
                escape = f"stored in field {ins.ref}"
                if escape not in report.escapes:
                    report.escapes.append(escape)
            continue

        if name.startswith(("iget", "sget")) and ins.regs and ins.ref:
            if ins.ref in state.fields:
                state.taint(ins.regs[0], i)
            else:
                state.kill(ins.regs[0])
            continue

        if name.startswith("new-") and ins.regs:
            state.kill(ins.regs[0])
            continue

        if name.startswith("check-cast"):
            continue                                  # same register, same taint

        if name.startswith("return") and ins.regs and ins.regs[0] in state.regs:
            escape = "returned to the caller"
            if escape not in report.escapes:
                report.escapes.append(escape)
            continue

    return report
