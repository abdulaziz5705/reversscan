"""
Presentation-language lookup.

Every accessor takes the engine's English text as a fallback, so an untranslated
identifier renders in English rather than as a blank or a raw id. That keeps a
newly added rule usable the moment it ships, before anyone has translated it.
"""
from __future__ import annotations

from . import uz

_C = uz


def rule_title(rule_id: str, fallback: str = "") -> str:
    entry = _C.RULES.get(rule_id)
    return entry[0] if entry else fallback


def rule_description(rule_id: str, fallback: str = "") -> str:
    entry = _C.RULES.get(rule_id)
    return entry[1] if entry else fallback


def rule_remediation(rule_id: str, fallback: str = "") -> str:
    entry = _C.RULES.get(rule_id)
    return entry[2] if entry else fallback


def engine_name(engine_id: str, fallback: str = "") -> str:
    entry = _C.ENGINES.get(engine_id)
    return entry[0] if entry else fallback


def engine_summary(engine_id: str, fallback: str = "") -> str:
    entry = _C.ENGINES.get(engine_id)
    return entry[1] if entry else fallback


def source_label(source_id: str, fallback: str = "") -> str:
    return _C.SOURCES.get(source_id, fallback)


def sink_label(sink_id: str, fallback: str = "") -> str:
    return _C.SINKS.get(sink_id, fallback)


def channel_label(channel: str, fallback: str = "") -> str:
    return _C.CHANNELS.get(channel, fallback)


def pattern_name(pattern_id: str, fallback: str = "") -> str:
    entry = _C.PATTERNS.get(pattern_id)
    return entry[0] if entry else fallback


def pattern_rotate(pattern_id: str, fallback: str = "") -> str:
    entry = _C.PATTERNS.get(pattern_id)
    return entry[1] if entry else fallback


def severity(value: str) -> str:
    return _C.SEVERITY.get(str(value).upper(), str(value).title())


def confidence(value: str) -> str:
    return _C.CONFIDENCE.get(str(value).upper(), str(value).lower())


def grade_meaning(grade: str) -> str:
    return _C.GRADE_MEANING.get(grade, "")


def run_status(value: str) -> str:
    return _C.RUN_STATUS.get(str(value), str(value).lower())


def envelope(flag: str) -> str:
    return _C.ENVELOPE.get(str(flag), str(flag).replace("_", " ").lower().capitalize())


def ai_verdict(value: str) -> str:
    return _C.AI_VERDICT.get(str(value).upper(), str(value).replace("_", " ").lower())


def ai_verdict_hint(value: str) -> str:
    return _C.AI_VERDICT_HINT.get(str(value).upper(), "")


def ai_run_status(value: str) -> str:
    return _C.AI_RUN_STATUS.get(str(value).upper(), str(value).lower())


def data_category(value: str) -> str:
    return _C.DATA_CATEGORY.get(str(value).upper(), str(value).replace("_", " ").title())


def coverage() -> dict[str, int]:
    """How many engine identifiers have a translation — reported by the tests."""
    return {
        "rules": len(_C.RULES), "engines": len(_C.ENGINES), "sources": len(_C.SOURCES),
        "sinks": len(_C.SINKS), "patterns": len(_C.PATTERNS),
    }
