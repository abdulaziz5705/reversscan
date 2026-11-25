"""
Template tags for the AMAS interface.

`bytecode` is the one that matters for security. Bytecode shown on these pages
comes from the uploaded APK, and a `const-string` operand is whatever text the
APK's author chose — `<script>` included. Every token is escaped individually
before it is wrapped in markup, so highlighting can never smuggle HTML through.

The rest translate engine identifiers into the interface language; see
apkaudit/i18n.
"""
from __future__ import annotations

import re

from django import template
from django.core.exceptions import ObjectDoesNotExist
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe

from apkaudit import i18n
from apkaudit.findings.presentation import finding_subject

register = template.Library()

# -- severity marks ----------------------------------------------------------
# A distinct shape per level, so severity reads without colour: in greyscale
# print, under colour-vision deficiency, and in forced-colours mode.
_SHAPES = {
    "CRITICAL": '<path d="M4 .8h4L11.2 4v4L8 11.2H4L.8 8V4z"/>',          # octagon
    "HIGH": '<path d="M6 .9 11.4 10.8H.6z"/>',                             # triangle
    "MEDIUM": '<circle cx="6" cy="6" r="4.6"/>',                           # disc
    "LOW": '<circle cx="6" cy="6" r="3.9" fill="none" stroke-width="1.7"/>',  # ring
    "INFO": '<rect x="2" y="5.1" width="8" height="1.8" rx=".9"/>',        # dash
}


@register.simple_tag
def sev_mark(severity: str):
    # Constrained to the five known levels before it reaches markup, so the only
    # strings this can ever emit are the fixed ones in _SHAPES. Anything else —
    # including a severity value that was somehow tampered with — becomes INFO.
    sev = str(severity).upper()
    if sev not in _SHAPES:
        sev = "INFO"
    return mark_safe(  # noqa: S308 — every interpolated value is from a closed set
        f'<svg class="sev-mark sev-{sev.lower()}" viewBox="0 0 12 12" width="12" height="12" '
        f'aria-hidden="true" focusable="false">{_SHAPES[sev]}</svg>'
    )


@register.simple_tag
def sev(severity: str):
    """Shape plus label. The label is always present, so colour is never alone."""
    s = str(severity).upper()
    return format_html('<span class="sev sev-{}">{}<span class="sev-label">{}</span></span>',
                       s.lower(), sev_mark(s), i18n.severity(s))


# -- bytecode highlighting ---------------------------------------------------
_PREFIX = re.compile(r"^(?P<off>0x[0-9a-fA-F]+)(?P<gap>\s+)(?P<op>[a-z][\w/-]*)")
_TOKEN = re.compile(
    r'(?P<str>"(?:[^"\\]|\\.)*")'
    r"|(?P<cls>\[*L[\w/$]+;)"
    # The arrow belongs to the method token so a line never breaks inside "->".
    r"|(?P<meth>->(?:<c?init>|[\w$]+))"
    r"|(?P<reg>\b[vp]\d+\b)"
    r"|(?P<num>\b0x[0-9a-fA-F]+\b|\b-?\d+\b)"
)


def _span(kind: str, text: str) -> str:
    body = escape(text)
    if kind == "cls":
        # Long descriptors wrap at package separators rather than mid-word.
        # Inserted after escaping, so it cannot introduce anything else.
        body = body.replace("/", "/<wbr>")
    return f'<span class="bc-{kind}">{body}</span>'


@register.filter
def bytecode(line) -> str:
    """
    Highlight one line of Dalvik disassembly or one method reference.

    Tokenised on the raw text, escaped per token. String literals are matched
    first and consumed whole, so nothing inside one is ever re-interpreted.
    """
    raw = str(line or "")
    out: list[str] = []
    pos = 0
    m = _PREFIX.match(raw)
    if m:
        out.append(_span("off", m.group("off")))
        out.append(escape(m.group("gap")))
        out.append(_span("op", m.group("op")))
        pos = m.end()
    for t in _TOKEN.finditer(raw, pos):
        if t.start() > pos:
            out.append(escape(raw[pos:t.start()]))
        out.append(_span(t.lastgroup, t.group()))
        pos = t.end()
    if pos < len(raw):
        out.append(escape(raw[pos:]))
    # Safe by construction: every piece of input text above went through escape(),
    # and the only markup added is fixed span tags and <wbr>. Pinned by
    # tests/django/test_interface.py::test_bytecode_filter_escapes_apk_controlled_strings.
    return mark_safe("".join(out))  # noqa: S308


# -- translation filters -----------------------------------------------------
@register.filter
def t_title(finding) -> str:
    return i18n.rule_title(finding.rule_id, finding.title)


@register.filter
def t_description(finding) -> str:
    return i18n.rule_description(finding.rule_id, finding.description)


@register.filter
def t_remediation(finding) -> str:
    return i18n.rule_remediation(finding.rule_id, finding.remediation)


@register.filter
def t_rotate(finding) -> str:
    pid = (finding.extra or {}).get("pattern_id")
    return i18n.pattern_rotate(pid, (finding.extra or {}).get("rotate", "")) if pid else ""


@register.filter
def subject(finding) -> list:
    return finding_subject(finding)


@register.filter
def confidence_label(value) -> str:
    return i18n.confidence(value)


@register.filter
def severity_label(value) -> str:
    return i18n.severity(value)


@register.filter
def run_status(value) -> str:
    return i18n.run_status(value)


@register.filter
def engine_name(engine_id, fallback="") -> str:
    return i18n.engine_name(str(engine_id), fallback or str(engine_id))


@register.filter
def envelope_label(flag) -> str:
    return i18n.envelope(flag)


@register.filter
def rule_title_for(rule_id) -> str:
    """
    The translated title for a bare rule id.

    The diff view works with lightweight DiffEntry rows rather than Finding
    objects, so it has a rule id but no `t_title`; this gives it the same Uzbek
    title the finding pages show.
    """
    return i18n.rule_title(str(rule_id), str(rule_id))


@register.filter
def ai_verdict_label(value) -> str:
    return i18n.ai_verdict(value)


@register.filter
def ai_verdict_hint(value) -> str:
    return i18n.ai_verdict_hint(value)


@register.filter
def ai_run_status(value) -> str:
    return i18n.ai_run_status(value)


@register.filter
def data_category_label(value) -> str:
    return i18n.data_category(value) if value else ""


@register.filter
def ai_assessment(finding):
    """
    The stored assessment, or None.

    A filter rather than attribute access in the template because a missing
    one-to-one raises in Django, and "no assessment" is the normal case for most
    findings — the AI layer only looks at the ones a reader needs help with.
    """
    try:
        return finding.ai_triage
    except ObjectDoesNotExist:
        return None


@register.filter
def attribution(finding) -> str:
    if finding.sdk_name:
        return f"{finding.sdk_name} kutubxonasida"
    if finding.attribution == "APP_CODE":
        return "Ilovaning oʻz kodida"
    return "Kelib chiqishi aniq emas"


# -- small helpers -----------------------------------------------------------
@register.filter
def dict_get(d, key):
    try:
        return d.get(key, [])
    except AttributeError:
        return []


GRADES = ("A", "B", "C", "D", "F")


@register.inclusion_tag("partials/grade_scale.html")
def grade_scale(grade: str, score: int):
    return {
        "grades": [{"letter": g, "current": g == grade} for g in GRADES],
        "grade": grade,
        "score": score,
        "meaning": i18n.grade_meaning(grade),
    }
