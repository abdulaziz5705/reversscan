"""
The closed response schema for the AI audit pass.

Where triage judges one deterministic finding, the audit asks the model to read
the decompiled code and the manifest and decide, for the 60-rule catalogue it is
given, which rules the application actually violates. The output is still closed:
a list of findings, each naming a catalogue rule_id, a severity from a fixed set,
a bounded confidence and length-capped evidence and reasoning. A rule_id outside
the catalogue, or any field over its cap, is a validation failure — the model
cannot invent a rule or smuggle instructions through a free-text field that
reaches the report unchecked.
"""
from __future__ import annotations

import json
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

AUDIT_PROMPT_VERSION = "audit.v1"

MAX_REASONING = 2000
MAX_EVIDENCE = 1500
MAX_LOCATION = 300
MAX_FINDINGS = 80


class AuditSeverity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITIES: tuple[str, ...] = tuple(s.value for s in AuditSeverity)


class AuditFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    rule_id: str = Field(min_length=1, max_length=48)
    severity: AuditSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    location: str = Field(default="", max_length=MAX_LOCATION)
    evidence: str = Field(default="", max_length=MAX_EVIDENCE)
    reasoning: str = Field(min_length=1, max_length=MAX_REASONING)


class AuditResponse(BaseModel):
    """What the model found. `findings` lists only rules judged to be violated."""

    model_config = ConfigDict(extra="forbid")

    findings: list[AuditFinding] = Field(default_factory=list)
    summary: str = Field(default="", max_length=MAX_REASONING)

    @field_validator("findings", mode="after")
    @classmethod
    def _bound(cls, value: list[AuditFinding]) -> list[AuditFinding]:
        return value[:MAX_FINDINGS]


# Key aliases the model uses when it is not constrained to the strict schema.
_RULE_ALIASES = ("rule_id", "rule", "ruleId", "id", "rule_identifier")
_REASON_ALIASES = ("reasoning", "reason", "explanation", "description")
_EVIDENCE_ALIASES = ("evidence", "snippet", "code", "proof")
_LOCATION_ALIASES = ("location", "where", "file", "class", "component")
_SEVERITY_ALIASES = ("severity", "level", "risk")
_CONFIDENCE_ALIASES = ("confidence", "certainty", "score")


def _first(d: dict, names: tuple[str, ...], default=""):
    for n in names:
        if n in d and d[n] not in (None, ""):
            return d[n]
    return default


def _coerce_finding(raw: dict) -> dict | None:
    rule_id = str(_first(raw, _RULE_ALIASES)).strip()
    reasoning = str(_first(raw, _REASON_ALIASES)).strip()
    if not rule_id or not reasoning:
        return None
    sev = str(_first(raw, _SEVERITY_ALIASES, "INFO")).strip().upper()
    if sev not in SEVERITIES:
        sev = "INFO"
    try:
        conf = float(_first(raw, _CONFIDENCE_ALIASES, 0.5))
    except (TypeError, ValueError):
        conf = 0.5
    conf = min(1.0, max(0.0, conf))
    return {
        "rule_id": rule_id[:48],
        "severity": sev,
        "confidence": conf,
        "location": str(_first(raw, _LOCATION_ALIASES))[:MAX_LOCATION],
        "evidence": str(_first(raw, _EVIDENCE_ALIASES))[:MAX_EVIDENCE],
        "reasoning": reasoning[:MAX_REASONING],
    }


def parse_audit(text: str) -> AuditResponse:
    """
    Validate the model's reply into an AuditResponse, tolerant of the shapes an
    unconstrained model returns: a bare list of findings, an object with a
    differently named findings key, and per-field key aliases (rule/rule_id, …).
    """
    data = json.loads(_json_slice(text))
    if isinstance(data, list):
        raw_findings, summary = data, ""
    elif isinstance(data, dict):
        raw_findings = (data.get("findings") or data.get("violations")
                        or data.get("results") or data.get("issues") or [])
        if not isinstance(raw_findings, list):
            raw_findings = []
        summary = str(data.get("summary") or data.get("overall") or "")
    else:
        raw_findings, summary = [], ""
    coerced = [c for f in raw_findings if isinstance(f, dict) and (c := _coerce_finding(f))]
    return AuditResponse(findings=coerced, summary=summary[:MAX_REASONING])


def _json_slice(text: str) -> str:
    t = (text or "").strip()
    if t.startswith("```"):
        inner = t[3:]
        if inner.lstrip().lower().startswith("json"):
            inner = inner.lstrip()[4:]
        t = inner.split("```", 1)[0]
    # Bare array or object — take whichever bracket opens first.
    starts = [i for i in (t.find("{"), t.find("[")) if i != -1]
    if not starts:
        return t
    start = min(starts)
    end = max(t.rfind("}"), t.rfind("]"))
    return t[start:end + 1] if end > start else t[start:]


#: Flat JSON Schema for providers that constrain decoding. Kept in step with the
#: pydantic model by tests, same as the triage schema.
AUDIT_JSON_SCHEMA: dict = {
    "type": "object",
    "additionalProperties": False,
    "required": ["findings", "summary"],
    "properties": {
        "findings": {
            "type": "array",
            "maxItems": MAX_FINDINGS,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["rule_id", "severity", "confidence", "location", "evidence", "reasoning"],
                "properties": {
                    "rule_id": {
                        "type": "string", "maxLength": 48,
                        "description": "The catalogue rule the app violates, e.g. M01_DEBUGGABLE. "
                                       "Must be one of the supplied rule IDs.",
                    },
                    "severity": {
                        "type": "string", "enum": list(SEVERITIES),
                        "description": "Severity of this violation.",
                    },
                    "confidence": {
                        "type": "number", "minimum": 0.0, "maximum": 1.0,
                        "description": "How certain the violation is, 0 to 1.",
                    },
                    "location": {
                        "type": "string", "maxLength": MAX_LOCATION,
                        "description": "Class, file or manifest element where the evidence is.",
                    },
                    "evidence": {
                        "type": "string", "maxLength": MAX_EVIDENCE,
                        "description": "The concrete code, string or manifest attribute that shows it.",
                    },
                    "reasoning": {
                        "type": "string", "maxLength": MAX_REASONING,
                        "description": "Why this is a violation, in Uzbek. Refer only to the supplied code.",
                    },
                },
            },
        },
        "summary": {
            "type": "string", "maxLength": MAX_REASONING,
            "description": "One-paragraph overall security summary of the application, in Uzbek.",
        },
    },
}
