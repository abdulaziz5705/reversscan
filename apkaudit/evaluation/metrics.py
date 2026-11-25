"""
Confusion-matrix metrics over the corpus.

The unit of comparison is the rule id. For each case the expected set is ground
truth; the detected set is what the engines produced. From the two:

  * TP — an expected rule that fired,
  * FN — an expected rule that did not fire (a miss),
  * FP — a rule that fired but was neither expected nor informational.

Precision, recall and F1 follow. They are reported three ways — overall, per
engine, and per MASVS category — because the thesis claim is specifically about
the privacy-flow and pattern engines, and a single aggregate number would hide
which engine the precision comes from.

A deliberate choice: informational findings (a permission inventory, "no network
security config") are excluded from both the detected and expected sets, because
they describe an app rather than detecting a defect, and scoring them as false
positives on a benign app would punish the tool for doing its job.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from apkaudit.engines.registry import all_rules
from apkaudit.standards.loader import masvs_group


@dataclass
class Confusion:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def add(self, other: Confusion) -> None:
        self.tp += other.tp
        self.fp += other.fp
        self.fn += other.fn

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    def to_dict(self) -> dict:
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn,
                "precision": round(self.precision, 4), "recall": round(self.recall, 4),
                "f1": round(self.f1, 4)}


@dataclass
class CaseMetrics:
    name: str
    benign: bool
    expected: list[str]
    detected: list[str]
    true_positives: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)
    false_negatives: list[str] = field(default_factory=list)
    duration_s: float = 0.0
    engine_status: dict[str, str] = field(default_factory=dict)

    @property
    def confusion(self) -> Confusion:
        return Confusion(len(self.true_positives), len(self.false_positives), len(self.false_negatives))

    def to_dict(self) -> dict:
        return {
            "name": self.name, "benign": self.benign,
            "expected": sorted(self.expected), "detected": sorted(self.detected),
            "true_positives": sorted(self.true_positives),
            "false_positives": sorted(self.false_positives),
            "false_negatives": sorted(self.false_negatives),
            "confusion": self.confusion.to_dict(),
            "duration_s": round(self.duration_s, 3),
            "engine_status": self.engine_status,
        }


def _engine_index() -> dict[str, str]:
    from apkaudit.engines.registry import ENGINES
    return {rid: eid for eid, eng in ENGINES.items() for rid in eng.rules}


def score_case(case, run_result) -> CaseMetrics:
    """
    One case's confusion.

    Detected rules are restricted to the case's target engine(s) and stripped of
    informational findings, so a case ground-truthed for one engine is not scored
    on another engine's (correct, incidental) detections.
    """
    engine_of = _engine_index().get
    detected = {r for r in run_result.rule_ids
                if case.in_scope(r, lambda rid: engine_of(rid, "UNKNOWN")) and r not in case.informational}
    expected = set(case.expected)
    tp = sorted(expected & detected)
    fn = sorted(expected - detected)
    fp = sorted(r for r in detected if case.is_false_positive(r))
    return CaseMetrics(
        name=case.name, benign=case.benign,
        expected=sorted(expected), detected=sorted(detected),
        true_positives=tp, false_positives=fp, false_negatives=fn,
        duration_s=run_result.total_duration, engine_status=dict(run_result.engine_status),
    )


def _engine_of(rule_id: str, engine_index: dict[str, str]) -> str:
    return engine_index.get(rule_id, "UNKNOWN")


def aggregate(cases: list[CaseMetrics]) -> dict:
    """Overall, per-engine and per-MASVS-category confusion across the corpus."""
    rules = all_rules()
    engine_index = {}
    from apkaudit.engines.registry import ENGINES
    for eid, eng in ENGINES.items():
        for rid in eng.rules:
            engine_index[rid] = eid

    overall = Confusion()
    by_engine: dict[str, Confusion] = {}
    by_category: dict[str, Confusion] = {}

    def bump(bucket: dict[str, Confusion], key: str, *, tp=0, fp=0, fn=0):
        bucket.setdefault(key, Confusion()).add(Confusion(tp, fp, fn))

    for case in cases:
        for rid in case.true_positives:
            overall.add(Confusion(tp=1))
            bump(by_engine, _engine_of(rid, engine_index), tp=1)
            for cat in _categories(rid, rules):
                bump(by_category, cat, tp=1)
        for rid in case.false_negatives:
            overall.add(Confusion(fn=1))
            bump(by_engine, _engine_of(rid, engine_index), fn=1)
            for cat in _categories(rid, rules):
                bump(by_category, cat, fn=1)
        for rid in case.false_positives:
            overall.add(Confusion(fp=1))
            bump(by_engine, _engine_of(rid, engine_index), fp=1)
            for cat in _categories(rid, rules):
                bump(by_category, cat, fp=1)

    return {
        "overall": overall.to_dict(),
        "by_engine": {k: v.to_dict() for k, v in sorted(by_engine.items())},
        "by_masvs_group": {k: v.to_dict() for k, v in sorted(by_category.items())},
    }


def _categories(rule_id: str, rules) -> set[str]:
    meta = rules.get(rule_id)
    if meta is None or not meta.masvs:
        return {"UNMAPPED"}
    return {masvs_group(c) for c in meta.masvs}
