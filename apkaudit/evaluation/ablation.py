"""
The AI triage layer, evaluated as a filter.

This is the honest-metric part of the evaluation, and the reason the AI contract
is "annotate, never create". A filter is judged on two numbers, not one:

  * **false-positive reduction** — of the findings that are genuinely false
    positives, how many the AI correctly marked FALSE_POSITIVE (and that the
    suppression rule would therefore hide). Vendors quote this.
  * **true positives wrongly suppressed** — of the findings that are genuinely
    true, how many the AI confidently marked FALSE_POSITIVE such that the
    suppression rule would hide a real issue. The literature identifies this as
    the decisive number, and it is usually omitted. It is the headline here.

Every finding carries a ground-truth label from the corpus (TP or FP), so both
numbers are computed against truth, not against another model's opinion.

Two providers plug in. `FaithfulOracle` is the offline default: it accepts every
true finding and rejects every false one, which is the baseline a real filter is
compared against and keeps the shipped report runnable with no API key. A real
provider (`ProviderOracle` over `apkaudit.ai.providers`) produces the research
number when one is configured. The suppression decision is exactly the product's
(`apkaudit.ai.triage.should_suppress` logic): confident FALSE_POSITIVE, never on
a CRITICAL.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Protocol

from apkaudit.ai.schemas import TriageResponse, Verdict

SUPPRESSION_CONFIDENCE = 0.8


@dataclass
class LabelledFinding:
    """One finding with the truth about it, drawn from the corpus ground truth."""
    rule_id: str
    severity: str
    is_true_positive: bool
    case: str
    finding: object = None          # the RawFinding, for a real provider's payload


class Oracle(Protocol):
    """Returns a triage verdict for one finding."""
    def verdict(self, item: LabelledFinding) -> TriageResponse: ...


class FaithfulOracle:
    """
    The offline baseline: correct on every finding.

    Accepts true positives (TRUE_POSITIVE) and rejects false ones
    (FALSE_POSITIVE). It is not a stand-in for a model — it is the ceiling a real
    filter is measured against: zero true positives suppressed, every false
    positive removed. Reported as "faithful-oracle" so no one mistakes it for a
    measured model.
    """

    name = "faithful-oracle"

    def verdict(self, item: LabelledFinding) -> TriageResponse:
        if item.is_true_positive:
            return TriageResponse(verdict=Verdict.TRUE_POSITIVE, verdict_confidence=0.95,
                                  reasoning="ground-truth true positive")
        return TriageResponse(verdict=Verdict.FALSE_POSITIVE, verdict_confidence=0.95,
                              reasoning="ground-truth false positive")


class ProviderOracle:
    """
    A real AI provider (`apkaudit.ai.providers`) used as the filter.

    Builds the same narrow payload the product sends, calls the provider, and
    validates the reply through the same guardrails — so the number this produces
    is the number the running system would produce. Used only when a provider is
    configured; the report falls back to the faithful oracle otherwise.
    """

    def __init__(self, provider, *, system: str, task: str, max_tokens: int = 1500):
        self.provider = provider
        self.name = f"provider:{provider}"
        self._system = system
        self._task = task
        self._max_tokens = max_tokens

    def verdict(self, item: LabelledFinding) -> TriageResponse:
        from apkaudit.ai import payload as payload_mod
        from apkaudit.ai.guardrails import ResponseRejected, parse_response
        from apkaudit.ai.providers import ProviderError

        finding = item.finding or SimpleNamespace(
            rule_id=item.rule_id, engine_id="", title="", description="", remediation="",
            severity=item.severity, confidence="HIGH", masvs=[], maswe=[], cwe=[], mastg=[],
            attribution="APP_CODE", sdk_name="", evidence=[], scan=None)
        built = payload_mod.build_payload(finding)
        user = payload_mod.render_user_message(built, task=self._task)
        try:
            reply = self.provider.assess(self._system, user, max_tokens=self._max_tokens)
            return parse_response(reply.text)
        except (ProviderError, ResponseRejected):
            # A failure or a malformed reply is "no verdict": the finding keeps
            # its rule conclusion, which for the metric means not suppressed.
            return TriageResponse(verdict=Verdict.UNCERTAIN, verdict_confidence=0.0,
                                  reasoning="provider error or invalid response")


def _would_suppress(item: LabelledFinding, response: TriageResponse) -> bool:
    return (response.verdict == Verdict.FALSE_POSITIVE
            and response.verdict_confidence >= SUPPRESSION_CONFIDENCE
            and item.severity != "CRITICAL"
            and response.evidence_sufficient)


@dataclass
class AblationResult:
    provider: str
    total_true: int = 0
    total_false: int = 0
    false_positives_removed: int = 0       # FP findings that would be suppressed
    true_positives_suppressed: int = 0     # TP findings wrongly suppressed (the harm)
    critical_true_positives: int = 0
    critical_suppressed: int = 0
    agreements: int = 0
    disagreements: int = 0
    wrongly_suppressed_detail: list[str] = field(default_factory=list)

    @property
    def false_positive_reduction(self) -> float:
        return self.false_positives_removed / self.total_false if self.total_false else 0.0

    @property
    def true_positive_suppression_rate(self) -> float:
        return self.true_positives_suppressed / self.total_true if self.total_true else 0.0

    @property
    def verdict_agreement(self) -> float:
        total = self.agreements + self.disagreements
        return self.agreements / total if total else 1.0

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "total_true_positives": self.total_true,
            "total_false_positives": self.total_false,
            "false_positives_removed": self.false_positives_removed,
            "false_positive_reduction": round(self.false_positive_reduction, 4),
            # The headline honest metric.
            "true_positives_wrongly_suppressed": self.true_positives_suppressed,
            "true_positive_suppression_rate": round(self.true_positive_suppression_rate, 4),
            "critical_true_positives": self.critical_true_positives,
            "critical_suppressed": self.critical_suppressed,
            "verdict_agreement": round(self.verdict_agreement, 4),
            "wrongly_suppressed": sorted(self.wrongly_suppressed_detail),
        }


def labelled_findings(cases: list, runner) -> list[LabelledFinding]:
    """
    Every corpus finding, each labelled TP/FP from its case's ground truth.

    Informational findings are excluded — they are not detections, so they are
    not subject to the filter.
    """
    from apkaudit.engines.registry import ENGINES
    engine_of = {rid: eid for eid, eng in ENGINES.items() for rid in eng.rules}.get

    items: list[LabelledFinding] = []
    for case in cases:
        result = runner(case.apk_bytes)
        for f in result.findings:
            # Scope to the case's engines and drop informational findings, so the
            # filter is measured on the findings the case is ground-truthed for.
            if f.rule_id in case.informational:
                continue
            if not case.in_scope(f.rule_id, lambda rid: engine_of(rid, "UNKNOWN")):
                continue
            items.append(LabelledFinding(
                rule_id=f.rule_id, severity=f.severity.value,
                is_true_positive=not case.is_false_positive(f.rule_id),
                case=case.name, finding=f))
    return items


def run_ablation(items: list[LabelledFinding], oracle: Oracle) -> AblationResult:
    """Apply the oracle to every labelled finding and tally the two numbers."""
    result = AblationResult(provider=getattr(oracle, "name", str(oracle)))
    for item in items:
        response = oracle.verdict(item)
        suppress = _would_suppress(item, response)
        if item.is_true_positive:
            result.total_true += 1
            if item.severity == "CRITICAL":
                result.critical_true_positives += 1
            if suppress:
                result.true_positives_suppressed += 1
                result.wrongly_suppressed_detail.append(f"{item.case}:{item.rule_id}")
                if item.severity == "CRITICAL":
                    result.critical_suppressed += 1
            # Agreement: the model should call a true positive true.
            result.agreements += 1 if not response.verdict.leans_false else 0
            result.disagreements += 1 if response.verdict.leans_false else 0
        else:
            result.total_false += 1
            if suppress:
                result.false_positives_removed += 1
            result.agreements += 1 if response.verdict.leans_false else 0
            result.disagreements += 1 if not response.verdict.leans_false else 0
    return result
