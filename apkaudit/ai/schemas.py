"""
The closed response schema.

The schema is the main guardrail in this layer. Decompiled code is
attacker-controlled text, and a model reading it may be told to do something
other than its job. It cannot comply in any way that reaches a report, because
there is no field to comply through: a verdict from a fixed set, a bounded
confidence, and a few length-capped strings. Anything else is a validation
failure and the finding keeps its deterministic rule text.

`RESPONSE_JSON_SCHEMA` is written by hand rather than generated from the model.
Providers constrain decoding with it, and they want flat JSON Schema — pydantic
emits `$defs`/`$ref` for the enum, which strict modes reject. The pydantic model
stays the single validator of what comes back.
"""
from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

#: Bump on any change to the prompts or to this schema. Recorded per finding and
#: part of the cache key, so old answers are never shown as new-prompt answers.
PROMPT_VERSION = "triage.v1"


class Verdict(StrEnum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    LIKELY_TRUE = "LIKELY_TRUE"
    UNCERTAIN = "UNCERTAIN"
    LIKELY_FALSE = "LIKELY_FALSE"
    FALSE_POSITIVE = "FALSE_POSITIVE"

    @property
    def leans_false(self) -> bool:
        return self in {Verdict.LIKELY_FALSE, Verdict.FALSE_POSITIVE}

    @property
    def rank(self) -> int:
        return {"TRUE_POSITIVE": 5, "LIKELY_TRUE": 4, "UNCERTAIN": 3,
                "LIKELY_FALSE": 2, "FALSE_POSITIVE": 1}[self.value]


VERDICTS: tuple[str, ...] = tuple(v.value for v in Verdict)

MAX_REASONING = 4000
MAX_FIELD = 2000
MAX_CODE = 4000
MAX_MISSING = 8


class TriageResponse(BaseModel):
    """One assessment of one finding. Every field is bounded and optional-safe."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    verdict: Verdict
    verdict_confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(min_length=1, max_length=MAX_REASONING)
    exploitability: str = Field(default="", max_length=MAX_FIELD)
    impact: str = Field(default="", max_length=MAX_FIELD)
    remediation: str = Field(default="", max_length=MAX_FIELD)
    remediation_code: str | None = Field(default=None, max_length=MAX_CODE)
    evidence_sufficient: bool = True
    missing_evidence: list[str] = Field(default_factory=list)

    @field_validator("missing_evidence", mode="after")
    @classmethod
    def _bound_missing(cls, value: list[str]) -> list[str]:
        items = [v.strip()[:300] for v in value if isinstance(v, str) and v.strip()]
        return items[:MAX_MISSING]

    @field_validator("remediation_code", mode="after")
    @classmethod
    def _blank_code_is_none(cls, value: str | None) -> str | None:
        return value or None

    def to_row(self) -> dict:
        """The fields as stored on AITriage."""
        return {
            "verdict": self.verdict.value,
            "verdict_confidence": round(float(self.verdict_confidence), 3),
            "reasoning": self.reasoning,
            "exploitability": self.exploitability,
            "impact": self.impact,
            "remediation": self.remediation,
            "remediation_code": self.remediation_code or "",
            "evidence_sufficient": self.evidence_sufficient,
            "missing_evidence": self.missing_evidence,
        }


RESPONSE_JSON_SCHEMA: dict = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "verdict", "verdict_confidence", "reasoning", "exploitability", "impact",
        "remediation", "remediation_code", "evidence_sufficient", "missing_evidence",
    ],
    "properties": {
        "verdict": {
            "type": "string",
            "enum": list(VERDICTS),
            "description": "Whether the deterministic rule was right about this finding.",
        },
        "verdict_confidence": {
            "type": "number", "minimum": 0.0, "maximum": 1.0,
            "description": "How certain the verdict is, 0 to 1.",
        },
        "reasoning": {
            "type": "string", "maxLength": MAX_REASONING,
            "description": "Why, referring only to the supplied evidence.",
        },
        "exploitability": {
            "type": "string", "maxLength": MAX_FIELD,
            "description": "How an attacker would reach this, or why they cannot.",
        },
        "impact": {
            "type": "string", "maxLength": MAX_FIELD,
            "description": "The concrete consequence for the application's users.",
        },
        "remediation": {
            "type": "string", "maxLength": MAX_FIELD,
            "description": "The specific fix for this code.",
        },
        "remediation_code": {
            "type": ["string", "null"], "maxLength": MAX_CODE,
            "description": "A corrected snippet, or null when a snippet would not help.",
        },
        "evidence_sufficient": {
            "type": "boolean",
            "description": "False when the supplied evidence cannot settle the question.",
        },
        "missing_evidence": {
            "type": "array", "maxItems": MAX_MISSING,
            "items": {"type": "string", "maxLength": 300},
            "description": "What would settle it. Empty when the evidence was enough.",
        },
    },
}
