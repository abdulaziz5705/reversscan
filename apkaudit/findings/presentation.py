"""
Turn stored evidence into the shapes the pages draw, in the interface language.

The engines store evidence for machines — locators, provenance lists, flow traces,
English summaries. This module reshapes it for a reader: an ordered trail with a
start, intermediate steps and an end, labelled from the translation catalogue by
the engines' stable identifiers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from apkaudit import i18n

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

_LINE_PREFIX = re.compile(r"^\s*(?:>>)?\s*")
_TRAILING_IDS = re.compile(r"\s*\([A-Z0-9_]+(?:,[^)]*)?\)\s*$")


@dataclass
class TrailStep:
    role: str            # "source" | "step" | "sink" | "origin" | "use" | "body"
    code: str            # one line of bytecode or a method reference


@dataclass
class Trail:
    kind: str                          # "flow" | "path" | "slice" | "body"
    title: str
    proof: str                         # how strong the evidence is, in one or two sentences
    steps: list[TrailStep] = field(default_factory=list)
    start_label: str = ""
    end_label: str = ""


def _clean(line: str) -> str:
    return _LINE_PREFIX.sub("", str(line)).rstrip()


def _english_label(summary: str, prefix: str) -> str:
    """Fallback when a catalogue id has no translation: the engine's own words, ids stripped."""
    s = summary or ""
    if s.lower().startswith(prefix):
        s = s[len(prefix):]
    return _TRAILING_IDS.sub("", s)


def _method_name(ref: str) -> str:
    return ref.split("(")[0].split("->")[-1] if ref else ""


def evidence_trail(finding) -> Trail | None:
    """
    A trail for findings whose evidence is a path; None for the rest (manifest
    attributes, certificate fields), which read better as a plain list.
    """
    ev = finding.evidence or []
    if not ev:
        return None
    first = ev[0].get("detail") or {}

    # -- E3: data flow, proved in registers or inferred from the call graph ------
    if len(ev) >= 2 and ev[1].get("kind") == "FLOW_TRACE":
        flow = ev[1].get("detail") or {}
        source = i18n.source_label(first.get("source_id", ""),
                                   _english_label(ev[0].get("summary", ""), "source: "))
        sink = i18n.sink_label(flow.get("sink_id", ""),
                               _english_label(ev[1].get("summary", ""), "sink: "))
        channel = i18n.channel_label(flow.get("channel", ""))
        end = f"{sink}: {channel}" if channel else sink

        if flow.get("proof") == "call_graph_path":
            chain = flow.get("call_chain") or []
            steps = [TrailStep(role="source" if i == 0 else "sink" if i == len(chain) - 1 else "step",
                               code=ref) for i, ref in enumerate(chain)]
            return Trail(
                kind="path", title="Manbadan sink'gacha chaqiruvlar zanjiri",
                proof=("Chaqiruvlar grafigidan xulosa qilingan. Qiymat oʻqilgan metoddan chiqib ketadi va "
                       "chaqiruvlar zanjiri sink'ga yetib boradi, lekin qiymatning oʻzi bu zanjir boʻylab "
                       "kuzatilmagan. Qoʻlda tasdiqlash kerak."),
                steps=steps, start_label=source, end_label=end,
            )

        lines = [_clean(x) for x in (ev[1].get("snippet") or "").splitlines() if x.strip()]
        steps = [TrailStep(role="source" if i == 0 else "sink" if i == len(lines) - 1 else "step",
                           code=line) for i, line in enumerate(lines)]
        unmodelled = flow.get("via_unmodelled_calls") or []
        if unmodelled:
            via = ", ".join(_method_name(u) + "()" for u in unmodelled[:3])
            proof = (f"Registrlar orqali kuzatilgan, lekin qiymat {via} orqali oʻtadi va tahlilchi bu "
                     "metodning ishini modellashtirmaydi. Shuning uchun bu isbot emas, ehtimol.")
        else:
            proof = ("Registrlar darajasida isbotlangan: manba qaytargan qiymat bir instruksiyadan "
                     "ikkinchisiga kuzatilib, sink argumentigacha yetib borgani koʻrsatilgan.")
        if flow.get("entry_point_reachable") is False:
            proof += " Bu metodga hech qanday kirish nuqtasidan yetib borilmaydi — u ishlatilmaydigan kod boʻlishi mumkin."
        return Trail(kind="flow", title="Maʼlumot qanday yoʻl bosib oʻtadi",
                     proof=proof, steps=steps, start_label=source, end_label=end)

    # -- E4: a value traced backwards from a crypto call --------------------------
    provenance = first.get("provenance")
    if provenance:
        forward = [_clean(p) for p in reversed(provenance)]
        call_line = next((_clean(x) for x in (ev[0].get("snippet") or "").splitlines()
                          if x.lstrip().startswith(">>")), None)
        steps = [TrailStep(role="origin" if i == 0 else "step", code=line)
                 for i, line in enumerate(forward)]
        if call_line and (not forward or call_line != forward[-1]):
            steps.append(TrailStep(role="use", code=call_line))
        value = first.get("slice_value")
        if isinstance(value, str):
            start = f"«{value}» konstantasi"
        elif first.get("slice_kind") == "CONST_ARRAY":
            start = "oʻzgarmas baytlar massivi"
        elif first.get("slice_kind") == "INT":
            start = f"{value} soni"
        else:
            start = "konstanta"
        method = _method_name(first.get("target") or "")
        return Trail(
            kind="slice", title="Qiymat qayerdan keladi",
            proof=("Chaqiruvdan boshlab registrlar orqali orqaga, unga yetib kelgan qiymatgacha kuzatilgan. "
                   "Koʻrsatilgan har bir qadam shu metoddagi instruksiya."),
            steps=steps, start_label=start, end_label=f"{method}()" if method else "",
        )

    # -- E4 class rules: the whole method body is the evidence --------------------
    body = first.get("body")
    if body:
        return Trail(
            kind="body", title="Metodning toʻliq tanasi",
            proof="Bu metoddagi barcha instruksiyalar. Unda hech qanday tekshiruv mantigʻi yoʻq.",
            steps=[TrailStep(role="body", code=_clean(line)) for line in body],
        )
    return None


def finding_subject(finding) -> list[tuple[str, str]]:
    """
    What this particular finding is about, as label/value pairs.

    The page heading is the rule's translated title, which is the same for every
    instance of a rule; this is what tells two instances apart — which method,
    which component, which file.
    """
    ev = finding.evidence or []
    if not ev:
        return []
    d = ev[0].get("detail") or {}
    out: list[tuple[str, str]] = []

    def short(cls: str) -> str:
        s = cls[1:-1] if cls.startswith("L") and cls.endswith(";") else cls
        return s.rsplit("/", 1)[-1]

    if d.get("pattern_id") or d.get("surface"):
        if d.get("pattern_id"):
            out.append(("Turi", i18n.pattern_name(d["pattern_id"], d["pattern_id"])))
        if d.get("file"):
            out.append(("Fayl", d["file"]))
        if d.get("redacted"):
            out.append(("Qiymat", d["redacted"]))
        return out

    if d.get("method") and d.get("class"):
        out.append(("Metod", f"{short(d['class'])}.{d['method']}()"))
        call = ev[0].get("summary") or ""
        if finding.engine_id == "E4_CRYPTO" and call and "(" in call:
            out.append(("Chaqiruv", call))
        return out

    if d.get("permission"):
        out.append(("Ruxsat", str(d["permission"]).rsplit(".", 1)[-1]))
        return out
    if d.get("component"):
        out.append(("Komponent", f"{str(d['component']).rsplit('.', 1)[-1]} ({d.get('type', '')})"))
        return out
    if finding.rule_id == "M14_DANGEROUS_PERMISSIONS":
        perms = finding.extra.get("permissions") or []
        out.append(("Ruxsatlar", ", ".join(p.rsplit(".", 1)[-1] for p in perms)))
        return out
    if d.get("attribute"):
        out.append(("Atribut", f"<{d.get('tag', '')} android:{d['attribute']}=\"{d.get('value', '')}\">"))
        return out
    if d.get("subject"):
        out.append(("Sertifikat", d["subject"]))
    return out


def severity_distribution(by_severity: dict) -> list[dict]:
    """
    Rows for the severity bars. Widths are relative to the largest category, so
    the biggest bar spans the track and the rest read as proportions of it.
    """
    counts = {s: int(by_severity.get(s, 0) or 0) for s in SEVERITIES}
    peak = max(counts.values()) or 1
    total = sum(counts.values())
    # Width is pre-formatted as a string on purpose. A float would be localised by
    # the template engine, and with LANGUAGE_CODE = "uz" that renders "50,0" — a
    # comma decimal — which is invalid inside a CSS declaration, so every bar
    # silently rendered at full width.
    return [
        {"severity": s, "label": i18n.severity(s), "count": counts[s],
         "width": f"{counts[s] / peak * 100:.1f}",
         "share": round(counts[s] / total * 100) if total else 0}
        for s in SEVERITIES
    ]
