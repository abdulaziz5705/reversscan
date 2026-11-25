"""
The evaluation harness.

Two things are worth pinning. First, the corpus scores exactly against ground
truth — every documented finding is a true positive and nothing spurious is a
false positive, measured per target engine. Second, and more importantly, the
AI-ablation metric actually catches a wrongly-suppressed true positive: the whole
point of the metric is to surface the failure vendors hide, so a test proves it
is not silently zero.

Pure Python: no Django, no database, no network — the harness runs the engines
directly, which is what makes the research result reproducible.
"""
from __future__ import annotations

import pytest

from apkaudit.ai.schemas import TriageResponse, Verdict
from apkaudit.evaluation import ablation, corpus, metrics, runner


@pytest.fixture(scope="module")
def scored():
    cases = corpus.build_corpus()
    return cases, [metrics.score_case(c, runner.run_engines(c.apk_bytes)) for c in cases]


# -- the corpus scores against ground truth ----------------------------------
def test_the_corpus_has_no_misses(scored):
    _, results = scored
    misses = {c.name: c.false_negatives for c in results if c.false_negatives}
    assert not misses, f"ground-truth findings that did not fire: {misses}"


def test_the_corpus_has_no_false_positives(scored):
    _, results = scored
    spurious = {c.name: c.false_positives for c in results if c.false_positives}
    assert not spurious, f"unexpected findings on crafted inputs: {spurious}"


def test_the_benign_manifest_produces_no_detections(scored):
    _, results = scored
    benign = next(c for c in results if c.name == "manifest-hardened")
    assert benign.true_positives == [] and benign.false_positives == []


def test_every_vulnerable_case_detects_something(scored):
    _, results = scored
    for c in results:
        if not c.benign:
            assert c.true_positives, f"{c.name} detected nothing"


def test_aggregate_is_perfect_on_the_crafted_corpus(scored):
    _, results = scored
    agg = metrics.aggregate(results)
    assert agg["overall"]["fn"] == 0
    assert agg["overall"]["fp"] == 0
    assert agg["overall"]["recall"] == 1.0
    # Each engine with a crafted case is represented.
    assert {"E1_MANIFEST", "E2_CODE_PATTERN", "E4_CRYPTO", "E5_SECRETS"} <= set(agg["by_engine"])


def test_a_case_is_scored_only_against_its_target_engine(scored):
    """
    The crypto APK's stub manifest trips M08/M16 and every fixture is unsigned
    (S01). Those are correct detections of other engines, and must not count
    against the crypto case.
    """
    _, results = scored
    crypto = next(c for c in results if c.name == "crypto")
    assert all(r.startswith("C") for r in crypto.detected), crypto.detected
    assert "S01_UNSIGNED" not in crypto.detected
    assert "M08_LOW_MIN_SDK" not in crypto.detected


# -- the metric arithmetic ----------------------------------------------------
def test_confusion_precision_recall_f1():
    c = metrics.Confusion(tp=8, fp=2, fn=0)
    assert c.precision == pytest.approx(0.8)
    assert c.recall == 1.0
    assert c.f1 == pytest.approx(2 * 0.8 * 1.0 / 1.8)


def test_empty_confusion_does_not_divide_by_zero():
    # Nothing expected and nothing detected is treated as perfect, not undefined:
    # precision and recall default to 1.0, so F1 is 1.0. The point of the test is
    # that none of the three raises ZeroDivisionError.
    c = metrics.Confusion()
    assert c.precision == 1.0 and c.recall == 1.0 and c.f1 == 1.0


# -- the AI ablation ----------------------------------------------------------
def _items(cases):
    return ablation.labelled_findings(cases, runner.run_engines)


def test_the_faithful_oracle_suppresses_no_true_positive(scored):
    cases, _ = scored
    result = ablation.run_ablation(_items(cases), ablation.FaithfulOracle())
    assert result.true_positives_suppressed == 0
    assert result.critical_suppressed == 0
    assert result.verdict_agreement == 1.0


def test_the_metric_catches_a_wrongly_suppressed_true_positive(scored):
    """
    The headline. An adversarial oracle that calls every finding a confident
    FALSE_POSITIVE must register as suppressing true positives — otherwise the
    metric is decorative. Critical findings stay unsuppressed (the floor), so
    they are counted but not hidden.
    """
    cases, _ = scored

    class RecklessOracle:
        name = "reckless"

        def verdict(self, item):
            return TriageResponse(verdict=Verdict.FALSE_POSITIVE, verdict_confidence=0.99,
                                  reasoning="suppresses everything")

    result = ablation.run_ablation(_items(cases), RecklessOracle())
    assert result.true_positives_suppressed > 0, "the metric failed to catch suppressed true positives"
    # The suppression floor still protects criticals even from a reckless filter.
    assert result.critical_suppressed == 0
    assert result.critical_true_positives > 0
    assert result.true_positive_suppression_rate > 0


def test_a_critical_finding_is_never_suppressed_by_the_filter(scored):
    cases, _ = scored
    items = _items(cases)
    criticals = [i for i in items if i.severity == "CRITICAL" and i.is_true_positive]
    assert criticals, "the corpus should contain at least one critical true positive"

    class SuppressCriticals:
        name = "evil"

        def verdict(self, item):
            return TriageResponse(verdict=Verdict.FALSE_POSITIVE, verdict_confidence=1.0,
                                  reasoning="try to hide criticals")

    result = ablation.run_ablation(criticals, SuppressCriticals())
    assert result.true_positives_suppressed == 0


def test_false_positive_reduction_is_measured(scored):
    """A finding labelled a false positive that the oracle rejects is a reduction."""
    fp_item = ablation.LabelledFinding(rule_id="X01", severity="LOW", is_true_positive=False, case="synthetic")

    class RejectAll:
        name = "reject"

        def verdict(self, item):
            return TriageResponse(verdict=Verdict.FALSE_POSITIVE, verdict_confidence=0.95, reasoning="no")

    result = ablation.run_ablation([fp_item], RejectAll())
    assert result.false_positives_removed == 1
    assert result.false_positive_reduction == 1.0
    assert result.true_positives_suppressed == 0


# -- the report entry point ---------------------------------------------------
def test_the_report_runs_and_returns_zero_on_a_clean_corpus(tmp_path, capsys):
    from apkaudit.evaluation.report import main

    code = main(["--json", str(tmp_path / "r.json"), "--no-save"])
    out = capsys.readouterr().out
    assert code == 0                      # no misses, no false positives, no suppressed criticals
    assert "Overall: precision 1.000" in out
    assert "the honest metric" in out
    import json
    data = json.loads((tmp_path / "r.json").read_text())
    assert data["aggregate"]["overall"]["f1"] == 1.0
    assert data["ablation"]["true_positives_wrongly_suppressed"] == 0
