# AMAS — Android APK Security Auditor

Static analysis platform for Android packages: decompiles APKs, detects
misconfiguration, unauthorised data-collection paths and cryptographic misuse with
a deterministic rule/data-flow engine, uses an LLM only as an evidence-constrained
triage layer, and emits an audit report mapped to OWASP MASVS 2.1.0 / MASWE / CWE.

Documentation: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (architecture,
research contribution, build plan) · [`docs/RULES.md`](docs/RULES.md) (the full
rule catalogue, generated from the registry) · [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
(the tool's own attack surface, mapped to tests) · [`docs/API.md`](docs/API.md)
(the REST API).

## Run (Docker — the only supported way; JADX needs a JVM)

```bash
cp .env.example .env          # then set SECRET_KEY and POSTGRES_PASSWORD
docker compose up --build -d
docker compose exec web python manage.py createsuperuser
```

Open <http://localhost:8000>. API docs at `/api/docs/`.

Services: `postgres`, `redis`, `web` (Django), `worker-analysis` (JRE 17 + JADX, on
an internal network with no internet route), `worker-ai` (triage queue).

## Command line

The detection engines run without Django, a database or a web server:

```bash
python -m apkaudit.engines.cli app.apk
```

```bash
python -m apkaudit.engines.cli app.apk --min-severity HIGH --json report.json
```

Exit status is 0 when nothing at or above the threshold was found and 1 when
something was, so it drops into a CI job. `--list-rules` prints the catalogue,
`--engine E4_CRYPTO` runs one engine, `--decompile` adds JADX evidence snippets
(needs a JVM). This is also the harness the evaluation phase runs over a benchmark
corpus.

## Evaluation

The scientific core (`docs/ARCHITECTURE.md` §10). One command runs the crafted
corpus through the engines, scores it against ground truth, runs the AI-triage
ablation, prints the tables and writes `apkaudit/evaluation/results/latest.json`:

```bash
python -m apkaudit.evaluation.report
```

The corpus is the in-process crafted corpus (`tests/fixtures` — a minimal AXML
encoder and DEX assembler), each APK paired with the exact findings it should
produce, so every number traces to a ground truth with no Android SDK and no
download. It reports precision/recall/F1 overall, per engine and per MASVS group,
and the AI layer as a *filter* — false-positive reduction and, the headline, true
positives wrongly suppressed. Exit status is non-zero on any miss, false positive
or suppressed critical, so it is a CI gate. The ablation runs offline against a
faithful-oracle baseline by default; `--ai-provider anthropic` (or `ollama`)
produces the measured filter number when a provider is reachable. DroidBench and
Ghera are not bundled (they need building from old Gradle); the crafted corpus is.

## Tests

```bash
# Engine + security tests: pure Python, no database needed
.venv/Scripts/python -m pytest tests/engines tests/security -q
```

```bash
# Full suite including Django/API: needs PostgreSQL, so run inside the stack.
# This is the canonical target and the one CI runs.
docker compose run --rm -e DJANGO_SETTINGS_MODULE=config.settings.test web python -m pytest tests -q
```

```bash
# Full suite without Docker or PostgreSQL — a convenience on a bare dev machine,
# not a substitute: SQLite does not enforce field lengths, so release checks run
# on PostgreSQL above.
.venv/Scripts/python -m pytest tests --ds=config.settings.test_sqlite -q
```

Test APKs are generated in-process: `tests/fixtures/apk_builder.py` is a minimal
binary-AXML encoder and `tests/fixtures/dex_builder.py` a minimal DEX assembler, so
every test has exact ground truth, needs no Android SDK, and downloads nothing.

## Maintenance

```bash
docker compose exec web python manage.py prune_workspaces --days 7
```

Scans that decompile keep their JADX output so finding pages can show Java
snippets. This applies the retention policy; `--dry-run` reports without deleting
and `--orphans` also removes directories whose scan no longer exists.

## Layout

```
config/              Django settings (base/local/production/test), celery_app, urls
apkaudit/engines/    detection engines — pure Python, no Django imports (enforced by test)
  bytecode.py        shared Dalvik instruction decoding
  attribution.py     app code vs bundled SDK
  cli.py             standalone runner
  manifest/          E1 — manifest & configuration      (16 rules)
  signature/         E6 — signing & integrity            (7 rules)
  secrets/           E5 — embedded credentials           (6 rules)
  codepattern/       E2 — declarative code patterns      (9 rules, from rules/packs/*.yaml)
  crypto/            E4 — cryptographic misuse          (15 rules)
  privacyflow/       E3 — permission → source → sink     (5 rules)
apkaudit/rules/      E2 rule schema, loader, and YAML packs (webview, platform)
apkaudit/ai/         L3 AI triage (app label ai_engine): providers, schema,
                     guardrails, cache, budget — annotates, never creates, findings
apkaudit/{users,projects,scans,findings}/   Django apps
apkaudit/reporting/  report context, templates, PDF/SARIF/JSON export, scan diff
apkaudit/standards/  MASVS catalogue
compose/             Dockerfiles and entrypoints
tests/               engines/, security/, django/, fixtures/
```

Engines never import Django: they operate on an `AnalysisContext` and return
`Evidence`, which is what makes them testable without a database, runnable from the
CLI, and independently benchmarkable. `tests/engines/test_boundaries.py` enforces
the rule, and `test_deadline_and_cli.py` proves it by running the CLI with Django
blocked at the import hook.

## License

AGPL-3.0-or-later. Third-party components and the license boundary (GPL tools are
invoked only as subprocesses) are documented in `docs/ARCHITECTURE.md` §13.
