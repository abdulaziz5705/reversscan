"""
`python -m apkaudit.evaluation.report` — regenerate every evaluation figure.

One command runs the whole corpus through the engines, scores it against ground
truth, runs the AI ablation, prints the tables, and writes the raw results as
JSON under `results/`. Reproducibility is the point: the dissertation's numbers
come from this, and a committed `results/latest.json` lets a reader diff a re-run
against the recorded result.

Pure Python throughout. With no AI provider configured it runs the faithful
oracle (the offline baseline); `--ai-provider anthropic` (or `ollama`) produces
the measured filter numbers when a provider is reachable.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
from pathlib import Path

from . import ablation, corpus, metrics, runner

RESULTS_DIR = Path(__file__).parent / "results"


def _run_corpus(cases):
    scored = []
    for case in cases:
        result = runner.run_engines(case.apk_bytes)
        scored.append(metrics.score_case(case, result))
    return scored


def _ablation(cases, provider_name: str | None) -> ablation.AblationResult:
    items = ablation.labelled_findings(cases, runner.run_engines)
    oracle: ablation.Oracle
    if provider_name and provider_name.lower() not in {"", "null", "none", "faithful"}:
        # Imported lazily: the ablation's default path is offline and must not
        # need Django (pick_provider lives in the Django-side triage module).
        from apkaudit.ai.cache import prompt_text
        from apkaudit.ai.triage import pick_provider

        provider, _reason = pick_provider(provider_name)
        if provider.is_null:
            oracle = ablation.FaithfulOracle()
        else:
            oracle = ablation.ProviderOracle(
                provider, system=prompt_text("system.v1.md"), task=prompt_text("triage.v1.md"))
    else:
        oracle = ablation.FaithfulOracle()
    return ablation.run_ablation(items, oracle)


def _print_table(title: str, rows: list[tuple]) -> None:
    print(f"\n{title}")
    print("-" * len(title))
    widths = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="apkaudit.evaluation.report",
                                     description="Run the crafted corpus and emit evaluation metrics.")
    parser.add_argument("--ai-provider", default=None,
                        help="AI provider for the ablation (anthropic|openai|ollama). "
                             "Default: the offline faithful oracle.")
    parser.add_argument("--json", type=Path, default=None, help="Write raw results to this file.")
    parser.add_argument("--no-save", action="store_true", help="Do not write results/latest.json.")
    args = parser.parse_args(argv)

    cases = corpus.build_corpus()
    scored = _run_corpus(cases)
    agg = metrics.aggregate(scored)
    abl = _ablation(cases, args.ai_provider)

    # -- per-case table --------------------------------------------------------
    _print_table(
        "Per case (rule-id granularity)",
        [("case", "TP", "FP", "FN", "prec", "recall", "F1")] + [
            (c.name, c.confusion.tp, c.confusion.fp, c.confusion.fn,
             f"{c.confusion.precision:.2f}", f"{c.confusion.recall:.2f}", f"{c.confusion.f1:.2f}")
            for c in scored
        ])

    _print_table(
        "Per engine",
        [("engine", "TP", "FP", "FN", "prec", "recall", "F1")] + [
            (eid, m["tp"], m["fp"], m["fn"], f"{m['precision']:.2f}",
             f"{m['recall']:.2f}", f"{m['f1']:.2f}")
            for eid, m in agg["by_engine"].items()
        ])

    _print_table(
        "Per MASVS group",
        [("group", "TP", "FP", "FN", "F1")] + [
            (g, m["tp"], m["fp"], m["fn"], f"{m['f1']:.2f}")
            for g, m in agg["by_masvs_group"].items()
        ])

    o = agg["overall"]
    print(f"\nOverall: precision {o['precision']:.3f}  recall {o['recall']:.3f}  F1 {o['f1']:.3f} "
          f"(TP {o['tp']}, FP {o['fp']}, FN {o['fn']})")

    # -- AI ablation -----------------------------------------------------------
    a = abl.to_dict()
    print(f"\nAI triage ablation — provider: {a['provider']}")
    print(f"  false positives removed:       {a['false_positives_removed']}/{a['total_false_positives']} "
          f"({a['false_positive_reduction'] * 100:.1f}%)")
    print(f"  true positives WRONGLY hidden: {a['true_positives_wrongly_suppressed']}/{a['total_true_positives']} "
          f"({a['true_positive_suppression_rate'] * 100:.1f}%)   <- the honest metric")
    print(f"  critical true positives:       {a['critical_true_positives']} "
          f"(suppressed: {a['critical_suppressed']}, must be 0)")
    print(f"  verdict agreement with truth:  {a['verdict_agreement'] * 100:.1f}%")
    if a["wrongly_suppressed"]:
        print(f"  wrongly suppressed: {', '.join(a['wrongly_suppressed'])}")

    payload = {
        "generated_at": _dt.datetime.now(_dt.UTC).isoformat(),
        "corpus": [c.to_dict() for c in scored],
        "aggregate": agg,
        "ablation": a,
        "notes": {
            "granularity": "rule-id per APK; crypto/pattern carry their benign twin in-APK",
            "decompile": "engines run without JADX; no detection depends on it",
            "ablation_provider_default": "faithful-oracle (offline baseline, not a measured model)",
        },
    }
    if args.json:
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\nwrote {args.json}")
    if not args.no_save:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / "latest.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"wrote {RESULTS_DIR / 'latest.json'}")

    # Exit non-zero if the corpus regressed: any miss (FN) or any false positive,
    # or — the one that must never happen — a suppressed critical true positive.
    regressed = o["fn"] > 0 or o["fp"] > 0 or a["critical_suppressed"] > 0
    return 1 if regressed else 0


if __name__ == "__main__":
    sys.exit(main())
