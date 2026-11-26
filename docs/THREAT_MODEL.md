# Threat model

A scanner that processes hostile binaries is itself an attack surface. Every APK
uploaded is attacker-controlled input, and the tool recovers secrets and
privacy-relevant behaviour from it — so the tool's own security is part of the
engineering, not a footnote.

This document is the companion to the controls summarised in
`ARCHITECTURE.md` §11. What makes it more than prose is that most rows map to a
test: the threat model is executable, so a regression in a control fails CI
rather than going unnoticed. Where a control is **not yet implemented**, this
document says so plainly rather than describing an intention as a fact.

## Assets

1. **Other users' scans and findings** — on a closed instance, one user's
   uploads and results must not be reachable by another.
2. **Recovered secrets** — the tool extracts credentials from APKs. The database
   of findings must not become the most attractive target in the estate.
3. **The analysis host** — the worker that unpacks and decompiles hostile
   archives must not be a path to code execution or to the network.
4. **The integrity of a report** — an audit document that silently disagrees
   with the analysis, or that an APK's own strings can rewrite, is worse than no
   report.

## Trust boundaries

- **The uploaded APK is never trusted.** It is inspected before extraction, never
  executed, never loaded, and no path or URL inside it is ever followed.
- **Decompiled code is attacker-controlled text.** It reaches the AI layer as
  data inside a delimiter, never as instructions (see §Prompt injection).
- **The analysis worker has no network route.** It lives on an internal Docker
  network with no path to the internet; the AI worker is the only one that
  reaches a provider, and it never touches archive bytes.

## Threats and controls

| # | Threat | Control | Test |
|---|---|---|---|
| T1 | Malicious archive: zip-slip, zip-bomb, symlink, hostile entry names | `safe_zip.py` inspects before extracting — rejects traversal, absolute paths, symlinks, non-NFC names, control characters, Windows device names; enforces entry-count, per-entry, total-size and compression-ratio budgets with a running counter | `tests/security/test_safe_zip.py` (zip-slip, CVE-2026-54684 absolute paths, symlinks, ratio bomb, running-budget, forged central directory) |
| T2 | Decompiler exploitation (JADX CVEs) | JADX pinned to 1.5.6 (fixes CVE-2026-42049); run in the isolated `analyzer` container — `network_mode: none`, read-only root, tmpfs scratch, non-root user, `cap_drop: ALL`, `pids_limit`, CPU/memory quotas; wall-clock timeout, `-Xmx` heap cap and output-size cap enforced by the wrapper | container topology in `docker-compose.yml`; wrapper limits in `jadx_runner.py` |
| T3 | Resource exhaustion (a crafted APK that never finishes) | Per-engine cooperative `Deadline` (over-budget engines report `TIMED_OUT` and keep partial findings); archive budgets; upload size limit; container CPU/memory/pids quotas | `tests/engines/test_deadline_and_cli.py` |
| T4 | Prompt injection via decompiled code | The response schema is **closed** (an injected instruction has no field to act through); APK-derived text is fenced and labelled untrusted, and cannot close its own fence; injection-shaped text is detected and reported on the finding, not obeyed | `tests/ai/test_guardrails.py`, `tests/ai/test_triage.py::test_an_injected_instruction_cannot_change_the_verdict` |
| T5 | IDOR between users | Owner-scoped managers (`for_user`); a foreign id resolves to **404, not 403**; object-level checks in the DRF viewsets and in the report-download and compare views | `tests/django/test_scan_api.py::test_other_users_scan_is_404_not_403`, `tests/django/test_secret_reveal.py::test_reveal_of_another_users_finding_is_404`, `tests/django/test_scan_diff.py::test_comparison_is_scoped_to_scans_the_user_can_see` |
| T6 | Secret leakage through the scanner | The database stores **no plaintext secret** — only a redacted preview, the value's SHA-256, and a locator; the real value is re-read from the archive through an audited reveal that re-verifies the digest; both success and failure are logged to `AuditEvent`; evidence snippets are masked by span position over the whole surface, so a context-window cut cannot leak a fragment | `tests/django/test_secret_reveal.py` (no-plaintext storage, audited reveal, stale-locator refusal), `tests/engines/test_secrets_engine.py::test_no_secret_fragment_survives_a_cut_context_window` |
| T7 | Secret leakage to a third party via the AI layer | The payload is narrow — one finding, its evidence, the package's SDK levels — never the APK, the file name, the uploader or the hash; long opaque literals (where key material lives) are characterised, not quoted; no recovered credential leaves the machine | `tests/ai/test_payload.py` (long literal masked, uploader/file not sent, detail allowlist) |
| T8 | Uploaded APK served back as content | Stored under `VAR_DIR`, outside anything URL-addressable (`MEDIA_URL` is empty by design); never served; downloads are reports only, streamed by an access-checked view | `config/settings/base.py` storage layout; report-file view in `apkaudit/scans/views.py` |
| T9 | SSRF | No network egress from the analysis worker; no URL found in an APK is ever fetched or validated against a live service | container network topology; E5 explicitly never validates a discovered credential |
| T10 | Stored XSS via app strings in a report | Two layers: (1) Django autoescaping on, with bytecode and string snippets escaped per token before any highlighting markup is added, so an APK's `const-string "<script>"` cannot smuggle HTML; (2) a nonce-based Content-Security-Policy (`apkaudit.security.ContentSecurityPolicyMiddleware`) — the app's own inline scripts carry a fresh per-response nonce and run, while any injected `<script>`, inline or external, is blocked because it cannot know the nonce. `object-src`, `base-uri` and `frame-ancestors` are `'none'` | `tests/django/test_interface.py::test_bytecode_filter_escapes_apk_controlled_strings`, `tests/django/test_csp.py` |
| T11 | Django misconfiguration in production | `DEBUG=False`, `SECURE_SSL_REDIRECT`, HSTS (1 year, subdomains, preload), secure+HttpOnly cookies, `SECURE_*` headers, secrets via environment; `check --deploy --fail-level ERROR` runs in CI | `config/settings/production.py`; CI `django` job |
| T12 | Supply-chain / dependency vulnerability | Pinned dependencies, `pip-audit -r requirements.txt --strict` in CI, and a tested licence boundary — no GPL-only package is importable from `apkaudit/` (APKiD/quark are subprocess-only) | CI `audit` job; `tests/engines/test_boundaries.py` |

## The AI suppression floor

The AI layer can hide a finding from the default view, which is itself a risk: a
confident wrong answer could bury a real issue. Three conditions, all required,
and all tested:

- the verdict is an unambiguous `FALSE_POSITIVE`,
- the model's confidence is at or above the threshold, **and**
- the finding is **not** `CRITICAL`.

A `CRITICAL` finding is never auto-suppressed, every suppression is listed in the
report appendix with its reasoning, and the evaluation harness reports how many
true positives a filter would wrongly hide — the metric exists precisely because
this is the layer's most dangerous failure mode. Tests:
`tests/ai/test_triage.py::test_a_critical_finding_is_never_suppressed`,
`tests/evaluation/test_evaluation.py::test_the_metric_catches_a_wrongly_suppressed_true_positive`.

## Open items (stated honestly)

- **CSP styles keep `'unsafe-inline'`.** The script policy is strict (nonce-based,
  T10), but the templates use `style="…"` attributes throughout and the style
  policy therefore allows inline styles. A nonce does not apply to style
  attributes, and an injected *style* is not script execution — it is a far
  weaker vector already covered by escaping — but removing inline styles would
  let `style-src` drop `'unsafe-inline'` too, and that refactor is not done.
- **Authenticated-instance hardening** (account lockout, password-reset flows)
  is out of scope while the default deployment is open; the login path exists but
  is not the primary mode.
- **The analysis container's hardening is declared in `docker-compose.yml`** and
  not yet asserted by an automated test, unlike the archive and engine controls.

## What static analysis cannot defend against

Stated so the threat model is not read as a guarantee: native code, dynamically
loaded code, reflection and heavy obfuscation all limit what the engines can see,
and every scan carries an explicit **Analysis Confidence Envelope** naming which
of these applied. A clean report on an obfuscated APK is a statement about
analysability, not a clean bill of health, and the SARIF export carries the
envelope so a CI gate can read it.
