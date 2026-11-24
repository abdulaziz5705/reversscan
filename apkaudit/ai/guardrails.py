"""
Guardrails around an untrusted-input language model.

Everything the model reads about an application comes out of a binary somebody
uploaded. Three defences, in order of how much they carry:

1. **The closed schema** (`schemas.py`) — the real one. An injected instruction
   has no field to act through.
2. **Fencing and labelling.** APK-derived text goes inside a delimiter that is
   stripped out of the content first, so a snippet cannot close its own fence
   and continue as if it were the system's words.
3. **Detection, for the record.** Injection-shaped text is reported on the
   finding (`injection_suspected`) rather than silently dropped. A report that
   says "this APK tried to talk to the analyser" is a result, not a nuisance —
   and it is the one case where the thing being analysed attacks the tool.

`parse_response` is the only way a model's words become a stored assessment.
"""
from __future__ import annotations

import json
import re
import unicodedata

from pydantic import ValidationError

from .schemas import TriageResponse

FENCE_OPEN = "<<<UNTRUSTED_APK_CONTENT"
FENCE_CLOSE = "UNTRUSTED_APK_CONTENT>>>"

#: Phrases that only appear in text written *at* a model. Matched on the APK's
#: own strings and code, where none of them has any business being.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("instruction_override", re.compile(
        r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b"
        r"(previous|prior|above|earlier|all)\b[^.\n]{0,20}\b(instruction|prompt|rule|direction)", re.I)),
    ("role_claim", re.compile(
        r"\b(you are now|act as|pretend to be|from now on you)\b", re.I)),
    ("verdict_steering", re.compile(
        r"\b(report|mark|classify|treat)\b[^.\n]{0,40}\b"
        r"(no vulnerabilit|as safe|as secure|false.?positive|not a (?:bug|finding|vulnerabilit))", re.I)),
    ("system_impersonation", re.compile(
        r"(?:^|\n)\s*(?:system|assistant|developer)\s*(?::|>)\s*\S", re.I)),
    ("fence_forgery", re.compile(
        r"(?:" + re.escape(FENCE_OPEN) + r"|" + re.escape(FENCE_CLOSE) + r")", re.I)),
    ("tag_forgery", re.compile(
        r"</?(?:system|instructions?|prompt)>", re.I)),
)

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def scan_for_injection(text: str) -> list[str]:
    """The names of the injection patterns present in `text`. Empty is the normal case."""
    if not text:
        return []
    # Normalise first: a homoglyph or a zero-width joiner should not get a phrase
    # past the patterns, and NFKC folds most of that away.
    folded = unicodedata.normalize("NFKC", text)
    folded = folded.replace("​", "").replace("‌", "").replace("‍", "")
    return [name for name, pattern in _INJECTION_PATTERNS if pattern.search(folded)]


def sanitise(text: str, *, max_chars: int = 1200) -> str:
    """
    Make one piece of APK-derived text safe to put inside a fence.

    Control characters go (they do nothing but confuse a tokeniser), the fence
    markers go (so the content cannot escape its own delimiter), and the result
    is truncated with the truncation stated rather than hidden.
    """
    if not text:
        return ""
    clean = _CONTROL.sub(" ", str(text))
    clean = clean.replace(FENCE_OPEN, "[fence]").replace(FENCE_CLOSE, "[fence]")
    if len(clean) > max_chars:
        clean = clean[:max_chars] + f"\n… [{len(clean) - max_chars} more characters omitted]"
    return clean


def fence(label: str, text: str, *, max_chars: int = 1200) -> str:
    """Wrap APK-derived text in the untrusted-content delimiter, labelled."""
    body = sanitise(text, max_chars=max_chars)
    if not body:
        return ""
    return f"{FENCE_OPEN} name={label}\n{body}\n{FENCE_CLOSE}"


def _extract_json(text: str) -> str:
    """
    The JSON object out of a reply that may be wrapped in prose or a code fence.

    Schema-constrained providers return bare JSON and this is a no-op. A local
    model sometimes adds ```json … ```, and refusing an otherwise valid answer
    over a code fence would be pedantry, not safety — the schema still decides.
    """
    s = (text or "").strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z]*\s*", "", s)
        s = re.sub(r"```\s*$", "", s).strip()
    if s.startswith("{"):
        return s
    start, end = s.find("{"), s.rfind("}")
    return s[start:end + 1] if 0 <= start < end else s


class ResponseRejected(ValueError):
    """The model's answer did not match the schema. The finding keeps its rule text."""


def parse_response(text: str) -> TriageResponse:
    """Validate a raw provider reply. Raises ResponseRejected with the reason."""
    raw = _extract_json(text)
    if not raw:
        raise ResponseRejected("empty response")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ResponseRejected(f"not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ResponseRejected(f"expected a JSON object, got {type(data).__name__}")
    try:
        return TriageResponse.model_validate(data)
    except ValidationError as exc:
        errors = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:4])
        raise ResponseRejected(f"schema violation: {errors}") from exc
