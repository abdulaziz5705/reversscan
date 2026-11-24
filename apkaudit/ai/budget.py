"""
What one scan is allowed to spend on triage.

A real APK can produce hundreds of findings, most of them INFO. Sending all of
them would cost more than the rest of the analysis put together and add nothing:
the findings a reader needs help with are the severe, uncertain ones. So the
selection is explicit, ordered, and recorded on the run — a report states how
many findings were triaged out of how many, instead of implying the AI looked at
everything.
"""
from __future__ import annotations

from dataclasses import dataclass

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
CONFIDENCE_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


@dataclass(frozen=True)
class TriageBudget:
    #: Findings to assess per scan, highest severity first.
    max_findings: int = 40
    #: Hard ceiling on input+output tokens per scan. The run stops at it.
    max_tokens: int = 120_000
    #: Output cap per request; the schema's fields cannot need more.
    max_output_tokens: int = 1500
    #: Severities below this are not sent at all.
    min_severity: str = "LOW"

    @classmethod
    def from_mapping(cls, cfg: dict | None) -> TriageBudget:
        cfg = cfg or {}
        return cls(
            max_findings=int(cfg.get("MAX_FINDINGS", cls.max_findings)),
            max_tokens=int(cfg.get("MAX_TOKENS", cls.max_tokens)),
            max_output_tokens=int(cfg.get("MAX_OUTPUT_TOKENS", cls.max_output_tokens)),
            min_severity=str(cfg.get("MIN_SEVERITY", cls.min_severity)).upper(),
        )

    def to_dict(self) -> dict:
        return {
            "max_findings": self.max_findings, "max_tokens": self.max_tokens,
            "max_output_tokens": self.max_output_tokens, "min_severity": self.min_severity,
        }


def estimate_tokens(text: str) -> int:
    """
    A deliberately crude estimate: ~4 characters per token.

    It guards a budget, it does not bill anyone — the real counts come back from
    the provider and are what the run records. Counting exactly would mean a
    tokeniser per provider for no gain.
    """
    return max(1, len(text or "") // 4)


def _sort_key(finding) -> tuple:
    """
    Severity first, then *lowest* rule confidence.

    A HIGH-severity finding the engine is only LOW-confident about is exactly
    where a second opinion is worth paying for; a HIGH-confidence CRITICAL needs
    explaining, not checking, and comes next.
    """
    return (
        -SEVERITY_RANK.get(getattr(finding, "severity", ""), 0),
        CONFIDENCE_RANK.get(getattr(finding, "confidence", ""), 0),
        getattr(finding, "pk", 0) or 0,
    )


def select_findings(findings, budget: TriageBudget) -> list:
    """The findings to assess, in the order they will be sent."""
    floor = SEVERITY_RANK.get(budget.min_severity, 1)
    eligible = [
        f for f in findings
        if SEVERITY_RANK.get(getattr(f, "severity", ""), 0) >= floor
        # A human verdict outranks a machine one: a triaged finding is settled.
        and getattr(f, "triage_state", "OPEN") == "OPEN"
    ]
    eligible.sort(key=_sort_key)
    return eligible[: budget.max_findings]
