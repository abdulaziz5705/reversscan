"""
The evaluation harness — the scientific core (docs/ARCHITECTURE.md §10).

Without this the project is a tool; with it, it is a result. The harness runs the
detection engines over a corpus whose ground truth is known exactly, computes
precision/recall/F1 per rule and per standards category, and measures the AI
triage layer as a *filter* — reporting not only how many false positives it
removed but how many true positives it wrongly suppressed, the metric the
literature identifies as decisive and that vendor claims usually omit.

The corpus is the in-process crafted corpus: `tests/fixtures` builds APKs and DEX
with a minimal AXML encoder and a minimal DEX assembler, each paired with the
exact findings it should produce, declared next to the code that produces it. So
every number here traces to a ground truth with no Android SDK, no download, and
no manual labelling — which is what makes the result reproducible.

Everything here is pure Python: the engines never import Django, so the harness
runs them directly (`python -m apkaudit.evaluation.report`).
"""
