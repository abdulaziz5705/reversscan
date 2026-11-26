# AMAS — Android Manifest & Application Security Auditor

**Full system architecture, v1.0 — 11 November 2026**

A Django-based static analysis platform that decompiles Android APK files, detects
unauthorised data collection and cryptographic weaknesses through a deterministic
rule and data-flow engine, uses an LLM strictly as an *evidence-constrained triage
and explanation layer*, and produces a reproducible security audit report mapped to
OWASP MASVS 2.1.0 / MASWE / CWE.

---

## 0. Scope, intent and honest limits

### 0.1 What this system is

A **defensive, authorised-use static application security testing (SAST) tool** for
Android packages. Intended for auditing one's own applications, academic research on
application security, and authorised third-party assessment.

### 0.2 Authorised-use control (a design requirement, not a disclaimer)

Every upload requires an explicit attestation that the user owns the APK or is
authorised to analyse it. The attestation is stored with the scan record
(`Scan.authorisation_attested_at`, `Scan.authorisation_basis`) and printed on the
report. Rationale: the tool recovers secrets and privacy-relevant behaviour from
binaries, so a defensible audit trail is part of the engineering.

### 0.3 What static analysis cannot do — stated up front

Naming these limits precisely is what separates an audit tool from a wrapper script.
The system emits an explicit **Analysis Confidence Envelope** per scan:

| Obstacle | Effect | System response |
|---|---|---|
| Native code (`.so`, JNI) | Logic invisible to DEX analysis | Flag `NATIVE_CODE_PRESENT`, list libs + exported symbols, degrade confidence |
| Dynamic code loading (`DexClassLoader`) | Code analysed ≠ code executed | Flag `DYNAMIC_LOADING`, cap all confidences at MEDIUM |
| Reflection (`Class.forName`, `Method.invoke`) | Call-graph edges missing | Flag `REFLECTION_USED`, record unresolved targets, mark paths `UNSOUND_EDGE` |
| Packers / obfuscators (DexGuard, RASP SDKs) | Identifiers and strings unreadable | APKiD plugin detects, sets `OBFUSCATED`, secrets engine switches to entropy-only |
| String encryption | Secrets and URLs not literal | Report entropy candidates; never claim a plaintext secret |
| Server-side behaviour | Endpoint semantics unknown | Report the *capability and the flow*; never "data was stolen" |

**A permission is not a finding.** `READ_CONTACTS` in the manifest proves nothing.
An unauthorised-collection finding is raised only when the system can show
(a) the permission is declared, (b) a permission-guarded source API is reachable
from an application entry point, and (c) a path exists from that source to an egress
sink. All three are reported as separate, inspectable evidence.

---

## 1. Research contribution

This is deliberately **not** a MobSF front-end. Four things are built rather than
wrapped, and each is measurable:

1. **Permission→Source→Sink Reachability Engine (PRE).** Two stages: call-graph
   reachability (intersection of forward-from-source and backward-from-sink sets),
   refined by intra-procedural register-level def-use taint tracking over Dalvik
   bytecode. The source/sink model follows FlowDroid and SuSi's API categorisation;
   the search direction follows DamFlow's observation that *sinks are more reliably
   identifiable than sources*, so the expensive direction runs backward from sinks.
   Precision is traded for tractability consciously, and the achieved precision
   level is reported per finding rather than hidden.

2. **Library attribution.** CryptoGuard's large-scale study found roughly 95% of
   cryptographic vulnerabilities originate in bundled libraries rather than
   first-party code. Every finding is attributed to `APP_CODE`, `THIRD_PARTY_SDK`
   (with SDK name) or `UNKNOWN`, and reports are separable on that axis. Cheap to
   implement, and it changes the interpretation of nearly every result.

3. **Confidence-tiered crypto misuse detection** via backward constant slicing,
   implementing a documented subset of CryptoGuard's rule set rather than regex
   matching on API names.

4. **Measured LLM triage with false-negative accounting.** The AI layer is evaluated
   as a *filter*, reporting not only false-positive reduction but **how many true
   positives it wrongly suppressed** — the metric the literature (ZeroFalse,
   SAST-Genius, "Sifting the Noise") identifies as decisive and that vendor claims
   usually omit.

### 1.1 Positioning against prior art

| System | Relationship |
|---|---|
| MobSF (GPL-3.0) | Baseline for comparison; isolated container, never linked |
| mobsfscan (LGPL-3.0) | Used as a *library* for the pattern layer — license permits it |
| Androguard 4.1.4 (Apache-2.0) | Core APK/DEX/call-graph substrate |
| JADX 1.5.6 (Apache-2.0) | Java source recovery for human-readable evidence |
| FlowDroid / SuSi | Conceptual source of the source/sink model (not code) |
| CryptoGuard | Conceptual source of the crypto rule set (not code) |
| mobileAudit (GPL-3.0) | Architectural reference for the Django+Celery scan model |
| Pithus/bazaar (AGPL-3.0) | Architectural reference for per-engine module decomposition |

---

## 2. Standards mapping

Every rule carries a mapping; reports pivot on any of these axes.

- **OWASP MASVS 2.1.0** — 8 categories: MASVS-STORAGE, -CRYPTO, -AUTH, -NETWORK,
  -PLATFORM, -CODE, -RESILIENCE, -PRIVACY. Verification *levels* L1/L2/R were
  removed in MASVS 2.0; profiles MAS-L1/L2/R/P now live in MASTG, so the tool uses
  profiles, not levels.
- **OWASP MASWE** — weakness identifiers, the modern bridge between MASVS controls
  and concrete tests.
- **CWE** — e.g. CWE-327 (broken crypto), CWE-798 (hardcoded credentials),
  CWE-330 (insufficient randomness), CWE-295 (improper certificate validation),
  CWE-200/359 (information exposure), CWE-926 (improper exported component).
- **MASTG test IDs** where a rule corresponds to a documented manual test, letting
  the report state "this automated check partially covers MASTG-TEST-xxxx".

Catalogues live as data (`apkaudit/standards/*.yaml`), so a standards revision is a
data change, not a code change.

---

## 3. System architecture

### 3.1 Layer model

```
┌──────────────────────────────────────────────────────────────────────┐
│ L5  PRESENTATION      Django templates + HTMX · DRF API · OpenAPI    │
├──────────────────────────────────────────────────────────────────────┤
│ L4  REPORTING         HTML · PDF (WeasyPrint) · SARIF 2.1.0 · JSON   │
├──────────────────────────────────────────────────────────────────────┤
│ L3  AI TRIAGE         provider-agnostic · schema-validated ·         │
│                       evidence-constrained · cached · never creates  │
│                       findings, only annotates them                  │
├──────────────────────────────────────────────────────────────────────┤
│ L2  DETECTION         E1 manifest  E2 pattern  E3 privacy-flow       │
│     ENGINES           E4 crypto    E5 secrets  E6 signature          │
│                       P1 apkid*    P2 quark*   (*subprocess plugins) │
├──────────────────────────────────────────────────────────────────────┤
│ L1  EXTRACTION        safe unzip · androguard · jadx (sandboxed)      │
│                       → AnalysisContext (built once, read-only)       │
├──────────────────────────────────────────────────────────────────────┤
│ L0  ORCHESTRATION     Celery canvas · Redis · PostgreSQL · artifacts │
└──────────────────────────────────────────────────────────────────────┘
```

**Hard rule: L2 does not import Django.** The engines are a pure Python package
operating on `AnalysisContext` and returning `Evidence` objects. They are unit
testable without a database, reusable as a CLI, and independently benchmarkable —
which the evaluation chapter depends on. Django persists engine output; it does not
participate in analysis.

### 3.2 Data flow

```
upload ──▶ validate ──▶ quarantine store ──▶ Celery chord
                                                  │
        ┌─────────────────────────────────────────┴──────────────┐
        │  build AnalysisContext (androguard + sandboxed jadx)   │
        └─────────────────────────────────────────┬──────────────┘
                                                  │
     ┌──────────┬──────────┬──────────┬───────────┼──────────┬──────────┐
     ▼          ▼          ▼          ▼           ▼          ▼          ▼
    E1         E2         E3         E4          E5         E6      plugins
 manifest   pattern   privacy-flow crypto     secrets   signature  apkid/quark
     └──────────┴──────────┴──────────┴───────────┴──────────┴──────────┘
                                   │
                        deduplicate + correlate
                                   │
                          persist Finding rows
                                   │
                     AI triage (per finding, cached)
                                   │
                    risk scoring + confidence envelope
                                   │
                      report artefacts (HTML/PDF/SARIF)
```

### 3.3 Task granularity — one task per scan, not a chord

This section originally specified a Celery chord fanning each engine out to its own
task. The implementation runs the engines sequentially inside a single task, and
the reason is worth recording rather than quietly diverging:

`AnalysisContext` holds live androguard objects — the `Analysis` graph, the DEX
objects, the parsed manifest. None of them is serialisable, so they cannot cross a
task boundary. A chord would have to rebuild the context in every worker, and
building it (safe unzip + full DEX parse + call graph) is the single most expensive
step in the scan. Fanning out would therefore multiply the dominant cost by the
number of engines to parallelise the cheap part.

Everything the chord was wanted for is provided without it:

| Wanted | How it is actually achieved |
|---|---|
| Per-engine failure isolation | `Engine.run` catches per engine; a crash degrades the report (`EngineRun.status = FAILED`) |
| Per-engine timeouts | `Deadline`, checked cooperatively inside each engine's loops; over-budget engines report `TIMED_OUT` and keep partial findings |
| Per-engine telemetry | `EngineRun` rows carry duration, finding count, stats and flags |
| Parallelism | Across scans, via worker concurrency — which is the axis that matters when several APKs are queued |

Two queues remain: `analysis` (CPU-bound, JVM present, no network) and `ai`
(IO-bound, reaches the provider). That split is real and is what `docker-compose.yml`
implements.

---

## 4. Extraction layer (L1)

### 4.1 `safe_zip.py` — hostile archive handling

An APK is attacker-controlled input. This module is a security boundary:

- **Path traversal / zip-slip**: reject entries whose resolved path escapes the
  destination; reject absolute paths and `..` segments. JADX itself was assigned
  CVE-2026-54684 for exactly this bug class via XAPK entries, so the reference
  implementation's mistake is in our test suite.
- **Zip bomb**: cap total uncompressed bytes, per-entry size, compression ratio and
  entry count; stream with a running budget instead of extracting then checking.
- **Entry-name sanitisation**: reject NUL bytes, control characters, Windows
  reserved device names, and names differing only by Unicode normalisation.
- **No symlink extraction**, ever.
- Nothing from the archive is executed or loaded, and no path inside it is trusted.

### 4.2 `apk_loader.py` — androguard substrate

Pinned to **androguard 4.1.4 from PyPI** (`from androguard.misc import AnalyzeAPK`
returning `(APK, [DalvikVMFormat], Analysis)`). The Androguard GitHub repository now
hosts an unreleased v5 with a different entry point (`androguard.Application`) whose
legacy third return value changed semantics, so the loader sits behind a single
adapter module and asserts the API shape at import time — failing loudly rather than
mis-analysing silently.

Extracted once into `AnalysisContext`: manifest tree, permissions (declared,
requested, custom, with protection levels), components and export status, SDK levels,
signing certificates and schemes, DEX list, `Analysis` object, call graph (networkx
`DiGraph`), string pool with cross-references, asset/resource inventory, native
library inventory, and file hashes.

### 4.3 `jadx_runner.py` — sandboxed decompilation

JADX requires a JVM (64-bit Java 11+; builds with JDK 17+), which is **not installed
on the development machine** — resolved by running it inside the dedicated `analyzer`
container.

Invocation: `jadx -d <out> -r -j <N> --log-level ERROR <apk>`
(`-r/--no-res` skips resource decoding, `-j/--threads-count` bounds CPU). JADX
exposes no timeout flag, so the wrapper enforces wall-clock timeout, `-Xmx` heap cap
and output-size cap itself, and treats partial output as valid — decompilers
routinely fail on individual classes, and a partial source tree is still useful
evidence.

Java source renders **human-readable evidence snippets only**; no detection decision
depends on it, so a JADX failure degrades readability, never correctness.

Container constraints: `network_mode: none`, read-only root filesystem, `tmpfs`
scratch, non-root user, `cap_drop: ALL`, `pids_limit`, memory and CPU quotas.

---

## 5. Detection engines (L2)

Common contract:

```python
class Engine(Protocol):
    id: str                      # "E3_PRIVACY_FLOW"
    requires_decompiled: bool
    def run(self, ctx: AnalysisContext, cfg: EngineConfig) -> EngineResult: ...

@dataclass(frozen=True)
class Evidence:
    kind: Literal["MANIFEST_NODE", "CODE_SITE", "CALL_PATH",
                  "STRING_REF", "CERT_FIELD", "FLOW_TRACE"]
    locator: str                 # "Lcom/x/A;->b()V @0x1a" | "AndroidManifest.xml:42"
    snippet: str | None          # rendered from JADX output when available
    detail: dict                 # engine-specific, JSON-serialisable

@dataclass(frozen=True)
class RawFinding:
    rule_id: str
    severity: Severity           # CRITICAL/HIGH/MEDIUM/LOW/INFO
    confidence: Confidence       # HIGH/MEDIUM/LOW
    attribution: Attribution     # APP_CODE/THIRD_PARTY_SDK/UNKNOWN
    sdk_name: str | None
    evidence: list[Evidence]
    fingerprint: str             # stable hash for dedup + diffing across versions
```

`fingerprint` is deliberately *not* position-dependent (it hashes rule id + class +
method signature + a normalised evidence key), so the same issue is recognised across
app versions. That enables regression tracking between two APKs — a feature MobSF
lacks and a good dissertation result.

### E1 — Manifest & configuration engine

Pure androguard, no decompilation needed. Checks:

- `android:debuggable="true"`, `android:allowBackup="true"` with no `fullBackupContent`
- `android:usesCleartextTraffic="true"`; absent or permissive `networkSecurityConfig`
  (`cleartextTrafficPermitted`, user-installed trust anchors, `debug-overrides`
  shipped in release)
- exported components (`activity`/`service`/`receiver`/`provider`) with no permission
  or a `protectionLevel="normal"` custom permission — CWE-926
- `ContentProvider` with `android:exported="true"`, `grantUriPermissions`, and
  FileProvider path misconfiguration
- `minSdkVersion` below the platform-hardening threshold; `targetSdkVersion` lag
- `android:sharedUserId` (deprecated, cross-app data exposure)
- `launchMode`/`taskAffinity` combinations enabling StrandHogg-style task hijacking
- deep-link and custom-scheme intent filters without verification (`autoVerify`)
- WebView configuration reachable from manifest-declared components
- dangerous-permission inventory with protection levels, cross-referenced by E3

### E2 — Code pattern engine

Two sources, one output schema:

1. **Native rule pack** — declarative YAML evaluated against androguard's method and
   string cross-references. The rule schema (`apkaudit/rules/schema.py`, pydantic)
   supports `method_call`, `string_match`, `class_implements`,
   `method_overrides_with_empty_body`, and boolean composition. Declarative rules
   mean the rule set is reviewable by a supervisor and extensible without touching
   engine code.
2. **mobsfscan bridge** — `from mobsfscan.mobsfscan import MobSFScan` over the JADX
   source tree, results normalised into `RawFinding`. LGPL-3.0 permits library use.
   Its `cwe`/`owasp-mobile`/`masvs` metadata maps straight into our schema. This
   deliberately avoids re-implementing hundreds of mature patterns, and the
   evaluation reports native-rule and bridged-rule contributions separately so the
   project's own contribution stays measurable.

### E3 — Privacy reachability engine (research core)

**Stage 0 — catalogues.** `sources.py` and `sinks.py` hold SuSi-derived API lists,
each entry tagged with a privacy category and the permission that guards it:

- *Sources*: `LocationManager.getLastKnownLocation/requestLocationUpdates`,
  `TelephonyManager.getDeviceId/getSubscriberId/getLine1Number`,
  `ContentResolver.query` on Contacts/SMS/CallLog/Calendar URIs,
  `AccountManager.getAccounts`, `ClipboardManager.getPrimaryClip`,
  `Settings$Secure.getString` (ANDROID_ID), `PackageManager.getInstalledPackages`,
  camera/microphone acquisition, `SensorManager`, `BluetoothAdapter`,
  `WifiManager.getScanResults`.
- *Sinks (egress)*: `HttpURLConnection`/OkHttp/Retrofit/Volley request construction,
  `Socket.getOutputStream`, `SmsManager.sendTextMessage`, `android.util.Log.*`,
  `FileOutputStream` on external storage, `SharedPreferences.Editor.putString`,
  `WebView.loadUrl/postUrl`, analytics SDK entry points.

**Stage 1 — permission exercise.** Intersect declared dangerous permissions with
sources actually present in the DEX and reachable from an application entry point
(component lifecycle methods, exported component handlers, `Application.onCreate`,
registered callbacks). Outputs two finding classes:
`PERMISSION_UNUSED` (over-privilege, MASVS-PRIVACY) and `PERMISSION_EXERCISED`
(informational, the precondition for the next stage).

**Stage 2 — call-graph reachability.** On androguard's call graph compute
`forward(sources)` and `backward(sinks)` over the reversed graph; candidate methods
are the intersection. Backward-from-sink is the primary direction per DamFlow, since
SuSi's source list is known to over-report. Paths are bounded by depth `K`
(configurable, default 12) with memoised BFS; a path exceeding `K` is recorded as
`PATH_TRUNCATED` rather than dropped.

**Stage 3 — intra-procedural refinement.** For each candidate method, a worklist
analysis over `MethodAnalysis.basic_blocks` tracks a taint set of Dalvik registers,
seeded at the source's `move-result`, propagating through `move*`, `aput/aget`,
`iput/iget`, `sput/sget`, `invoke` argument positions, and `StringBuilder.append`
chains, and reporting a hit when a tainted register reaches a sink invocation's
argument. One level of field propagation is modelled at class scope (a tainted
`iput` to field *F* taints *F*; `iget` of *F* yields taint).

**Stage 4 — confidence assignment.** Honest and explicit:

| Confidence | Condition |
|---|---|
| HIGH | Register-level flow source→sink proved inside one method, or across ≤2 calls with argument-position propagation |
| MEDIUM | Inter-procedural call-graph path ≤ *K* with field propagation, no register proof |
| LOW | Call-graph reachability only (source and sink co-reachable) |

Any `DYNAMIC_LOADING`, `REFLECTION_USED` or `OBFUSCATED` envelope flag caps
confidence at MEDIUM globally.

**Stage 5 — attribution.** `attribution.py` classifies the owning package of source
and sink against a bundled prefix catalogue (`com.google.android.gms`, `com.facebook`,
`com.appsflyer`, `io.branch`, `com.adjust`, `com.amplitude`, `com.mixpanel`,
`com.onesignal`, …), plus a heuristic: packages sharing the app's own
`package` prefix are `APP_CODE`. Findings carry the SDK name, and the report can be
read as "what the app does" versus "what its SDKs do".

**Known imprecision, stated in the report**: this is method-level reachability with
intra-procedural value-flow refinement, not a sound inter-procedural IFDS taint
analysis. It is neither sound nor complete, over-approximates at LOW confidence and
can miss flows through containers, callbacks, native code and reflection. The
evaluation quantifies exactly this.

### E4 — Cryptographic misuse engine

A documented subset of CryptoGuard's rules, implemented via **backward constant
slicing**: from the crypto API invocation, walk the register def-chain backwards to
find the constant (string literal, byte array, or `int`) that reaches the argument.

| Rule | Detects | CWE |
|---|---|---|
| C01 | `MessageDigest.getInstance("MD5"/"SHA-1")` | 327/328 |
| C02 | ECB mode — explicit `/ECB/` **and** the bare `Cipher.getInstance("AES")` default | 327 |
| C03 | Static/hardcoded IV reaching `IvParameterSpec` | 329/330 |
| C04 | Hardcoded key reaching `SecretKeySpec` | 798/321 |
| C05 | `java.util.Random`/`Math.random()` in a key or token path | 330/338 |
| C06 | `SecureRandom.setSeed(constant)` | 335 |
| C07 | `PBEKeySpec` iteration count below threshold, hardcoded or short salt | 916/760 |
| C08 | Trust-all `TrustManager` (`checkServerTrusted` with empty body) | 295 |
| C09 | Permissive `HostnameVerifier` (`verify(){return true}`, `ALLOW_ALL_*`) | 295/297 |
| C10 | Broken ciphers: DES, 3DES, RC2, RC4, Blowfish | 327 |
| C11 | RSA without OAEP padding; RSA key size < 2048 | 780/326 |
| C12 | Hardcoded KeyStore / keystore password | 798 |
| C13 | `SSLContext.getInstance("SSL")` and obsolete protocol selection | 757/327 |
| C14 | Advisory: key material handled without Android Keystore | — |

CryptoGuard's documented weak spot is instructive and is a planned test case: a naive
def-use analysis flags `getProperty("pass.key")` as a hardcoded key. The slicer must
distinguish a literal from a value loaded at runtime, and the test suite asserts it.

### E5 — Secrets & embedded-credential engine

Three filters in series, because any one alone is unusable:

1. **Pattern layer** — a curated regex catalogue (`patterns.json`, structured as in
   apkleaks, Apache-2.0, so adaptation is permitted): AWS keys, Google API keys,
   Firebase URLs, Slack/Stripe/Twilio tokens, JWTs, private-key PEM blocks,
   hardcoded Basic-Auth URLs.
2. **Entropy layer** — Shannon entropy over base64/hex alphabets with
   length-conditioned thresholds, catching keys no regex knows. Required because
   obfuscated apps defeat pattern matching.
3. **Context layer** — demote matches in test/sample/example/mock paths, in
   resource identifiers that look like public configuration, and in known-public
   values; promote matches reaching a network sink (reusing E3's machinery).

Searched surfaces: the manifest (`meta-data` values), `resources.arsc` string
resources, `assets/`, `res/raw/`, the DEX string pool, and native library string
tables. Image, font and media files are skipped by extension.

**The tool never validates a discovered credential against a live service.**
Validation would mean transmitting someone's secret to a third party; the right
engineering answer is to report and let the owner rotate it.

**The database stores no plaintext secret.** Each finding carries a redacted
preview, the SHA-256 of the value (which gives stable de-duplication and
version-over-version diffing for free) and a precise locator — file, byte offset,
length. The real value is recoverable only through an audited reveal action that
re-reads it from the archived artifact and re-verifies the digest before returning
it; a stale locator is reported rather than a value that might belong to something
else. Both the successful and the failed reveal are written to `AuditEvent`, and
the audit record holds the digest, never the value. The alternative — a findings
table holding thousands of plaintext credentials — turns the auditor into the most
attractive target in the estate.

*Implementation note, found while testing:* evidence snippets are masked **by span
position computed over the whole surface**, not by re-matching patterns inside the
snippet. Re-matching is unsafe because a context window can cut a secret in half,
and the surviving fragment no longer matches the pattern that would have masked it.
A database password leaked out of a neighbouring finding's snippet exactly this way;
`test_no_secret_fragment_survives_a_cut_context_window` pins the fix.

### E6 — Signature & integrity engine

v1-only signing (Janus, CVE-2017-13156), debug certificates in release builds,
RSA keys < 2048, SHA-1 signature algorithms, certificate validity windows, and
certificate-to-package consistency.

### Plugins P1/P2 — optional, license-isolated

APKiD (GPL-3.0 **or commercial**; YARA-based packer/obfuscator/RASP/tracker
identification) and quark-engine (GPL-3.0; behaviour-scoring malware signatures) are
invoked **as subprocesses over their JSON output** — never imported. This keeps a
clean license boundary, lets a missing plugin degrade gracefully, and is recorded in
the licensing section below. APKiD output drives the `OBFUSCATED` envelope flag,
which in turn changes E5's mode — a genuine cross-engine dependency worth describing
in the write-up.

---

## 6. AI triage layer (L3)

### 6.1 The contract

> **The AI never creates a finding, never changes a severity, and never sees the
> application's data. It receives rule-confirmed evidence and returns an assessment
> that is stored alongside — never instead of — that evidence.**

This is the design the literature supports and the only one defensible at a viva.
Rule output is the ground truth of the report; AI output is a labelled annotation
layer that can be switched off, and the report renders correctly without it.

### 6.2 Per-finding request

Input is deliberately narrow: rule id and its standards mapping, the code snippet
with bounded context, the evidence locators, the flow trace for E3, attribution, the
envelope flags, and the app's SDK levels. No raw APK, no full source tree, no user
data.

### 6.3 Strict response schema

```json
{
  "verdict": "TRUE_POSITIVE | LIKELY_TRUE | UNCERTAIN | LIKELY_FALSE | FALSE_POSITIVE",
  "verdict_confidence": 0.0,
  "reasoning": "why, referring only to the supplied evidence",
  "exploitability": "how an attacker would reach this, or why they cannot",
  "impact": "concrete consequence for users",
  "remediation": "specific fix",
  "remediation_code": "corrected snippet or null",
  "evidence_sufficient": true,
  "missing_evidence": ["what would settle it"]
}
```

Validated with pydantic. A schema violation is a retry, then a hard fallback to the
rule's static text — a malformed model response can never corrupt a report.

### 6.4 Guardrails

- **Prompt-injection resistance.** Decompiled code is attacker-controlled text and
  may contain instructions aimed at the model. Snippets are delimited and labelled
  as untrusted data; the system prompt states that content inside the snippet is
  never an instruction; and the response schema is closed, so an injected
  instruction has no field to act through. The test suite includes an APK with a
  comment telling the model to report no vulnerabilities — a legitimate and
  publishable security test of an AI-assisted analyser.
- **Suppression floor.** A `FALSE_POSITIVE` verdict hides a finding from the default
  view but never deletes it; CRITICAL findings are never auto-suppressed; every
  suppression is listed in an appendix with its reasoning.
- **Determinism.** `temperature=0`, pinned model id, prompt version recorded per
  finding, so a report is reproducible and the evaluation is meaningful.
- **Caching.** Keyed on `sha256(prompt_version + rule_id + normalised_snippet)` in
  PostgreSQL, so re-scanning costs nothing and benchmark runs are affordable.
- **Budget.** Per-scan token ceiling, batching of low-severity findings, and
  `max_findings_to_triage` ordered by severity.

### 6.5 Provider abstraction

`providers/base.py` defines one method, `assess(payload) -> TriageResponse`.

| Provider | Role |
|---|---|
| `anthropic_provider` | **Default.** Claude (`anthropic` 2.8.0), reasoning-capable, strongest triage quality |
| `openai_provider` | Alternative API backend (`openai` 3.49.0) |
| `ollama_provider` | Fully local, offline, no API key — the defence-day safety net |
| `null_provider` | Rules only; report renders with AI sections omitted |

Selected by `AI_PROVIDER` env var. On provider error the chain degrades
`configured → ollama → null` and records the degradation in the report. This is what
"the best option that actually works" means in practice: best quality when online,
never a dead system when not.

---

## 7. Data model (PostgreSQL 16)

```
User (django.contrib.auth)
 └── Project            1─n   optional grouping for version-over-version diffing
      └── Artifact      1─n   an uploaded APK: sha256 (unique), size, package name,
                              versionCode/Name, upload meta, authorisation attestation
           └── Scan     1─n   one analysis run: engine config snapshot, rule-pack
                              version, AI provider + model + prompt version, status,
                              timings, confidence envelope (JSONB)
                ├── EngineRun   1─n  per-engine status, duration, stderr tail, counts
                ├── Finding     1─n  rule_id, title, severity, confidence,
                │                    attribution, sdk_name, fingerprint,
                │                    masvs/maswe/cwe/mastg, triage state, evidence (JSONB)
                │     └── AITriage  1─1  verdict, confidence, reasoning, remediation,
                │                        model id, prompt version, token counts, cached
                ├── Report      1─n  format, file, generated_at, checksum
                └── AuditEvent  1─n  who revealed a secret, who changed a triage state
```

Design notes:

- `Artifact.sha256` unique → the same APK uploaded twice is one artifact with two
  scans, which makes rule-pack A/B comparison free.
- `Finding.fingerprint` + `Project` → `ScanDiff` across app versions (new / fixed /
  persisting findings).
- Evidence as `JSONB` with a GIN index: engine-specific shapes without schema churn,
  still queryable.
- `Scan` stores a full configuration snapshot, so any report is reproducible months
  later — a hard requirement for research results.
- Every query is scoped by owner at the manager level (`Finding.objects.for_user`),
  because IDOR is the realistic vulnerability in a multi-user scanner.

---

## 8. Project layout

```
revers/
├── compose/
│   ├── django/{Dockerfile,entrypoint.sh,start-web.sh,start-worker.sh}
│   ├── analyzer/{Dockerfile,install-jadx.sh}      # JRE 21 + JADX 1.5.6
│   └── postgres/{Dockerfile,maintenance/}
├── config/                                   # Django project package
│   ├── settings/{base.py,local.py,production.py,test.py}
│   ├── urls.py  asgi.py  wsgi.py  celery_app.py
├── apkaudit/
│   ├── users/                                # custom user, auth, API tokens
│   ├── projects/                             # Project, Artifact, upload + validation
│   ├── scans/
│   │   ├── models.py  tasks.py               # Celery orchestration (chord)
│   │   ├── services/{intake.py,orchestrator.py,correlate.py,scoring.py,diff.py}
│   │   ├── api/{serializers.py,views.py,urls.py}
│   │   └── views.py  forms.py  urls.py
│   ├── findings/                             # Finding, triage workflow, filters
│   ├── engines/                              # ◀ PURE PYTHON, NO DJANGO IMPORTS
│   │   ├── base.py  context.py  config.py  enums.py
│   │   ├── unpack/{safe_zip.py,apk_loader.py,jadx_runner.py,native.py}
│   │   ├── manifest/{engine.py,checks/,nsc.py}
│   │   ├── codepattern/{engine.py,native_rules.py,mobsfscan_bridge.py}
│   │   ├── privacyflow/
│   │   │   ├── engine.py  callgraph.py  sources.py  sinks.py
│   │   │   ├── reachability.py  intraproc.py  attribution.py  confidence.py
│   │   │   └── data/{susi_sources.yaml,sinks.yaml,sdk_prefixes.yaml}
│   │   ├── crypto/{engine.py,rules.py,slicing.py}
│   │   ├── secrets/{engine.py,patterns.json,entropy.py,context_filter.py}
│   │   ├── signature/{engine.py}
│   │   └── plugins/{apkid_plugin.py,quark_plugin.py,mobsf_baseline.py}
│   ├── rules/                                # declarative rule packs
│   │   ├── schema.py  loader.py
│   │   └── packs/{manifest/,code/,crypto/,secrets/}*.yaml
│   ├── ai/
│   │   ├── triage.py  schemas.py  cache.py  guardrails.py  budget.py
│   │   ├── providers/{base.py,anthropic_provider.py,openai_provider.py,
│   │   │              ollama_provider.py,null_provider.py}
│   │   └── prompts/{triage.v1.md,system.v1.md}
│   ├── reporting/
│   │   ├── html.py  pdf.py  sarif.py  json_export.py
│   │   └── templates/report/{base.html,executive.html,technical.html,appendix.html}
│   ├── standards/{masvs.yaml,maswe.yaml,cwe.yaml,mastg.yaml,loader.py}
│   └── evaluation/                           # ◀ the research harness
│       ├── corpus/{README.md,manifest.yaml}
│       ├── droidbench.py  ghera.py  crafted.py
│       ├── baseline_mobsf.py  baseline_mobsfscan.py
│       ├── metrics.py  ablation.py  report.py
│       └── results/
├── tests/{unit/,integration/,engines/,security/,fixtures/}
├── docs/{ARCHITECTURE.md,RULES.md,EVALUATION.md,THREAT_MODEL.md,API.md}
├── docker-compose.yml  docker-compose.prod.yml  .env.example
├── pyproject.toml  manage.py  README.md
```

The `engines/` boundary is the architectural decision that matters most. It is what
makes the detection logic testable, benchmarkable and defensible as original work,
independent of the web framework.

---

## 9. Orchestration, API, UI, reporting

**Celery.** One `run_scan` task per scan (see §3.3 for why not a chord): build the
context, run each engine under its `Deadline`, correlate, score, persist.
`acks_late=True` with `task_reject_on_worker_lost`; the task is idempotent — it
re-checks the scan's state on entry and deletes prior findings before inserting, so
a retry cannot double-insert. Two queues: `analysis` (CPU-bound, concurrency ≈ cores,
no network route) and `ai` (IO-bound, higher concurrency). `EngineRun` rows are
updated as each engine finishes, and the detail page polls `/scans/<id>/status/`, so
the UI shows real per-engine progress instead of a spinner.

**API.** DRF with token auth, OpenAPI 3.1 via drf-spectacular at `/api/schema/`,
Swagger UI at `/api/docs/`. `POST /api/v1/scans/` (multipart upload + attestation),
`GET /api/v1/scans/{id}/`, `.../findings/`, `.../report?format=pdf|html|sarif|json`,
`PATCH /api/v1/findings/{id}/` (triage state). SARIF output means the tool drops into
a CI pipeline, which is a credible "future work" claim backed by real output.

**UI.** Server-rendered Django templates + HTMX (no SPA build step — a deliberate
choice to keep the deliverable reproducible years later). Screens: upload with
attestation, scan progress with per-engine status, findings list with facets
(severity, confidence, MASVS category, attribution, AI verdict), finding detail with
code evidence and flow trace, scan comparison (diff view), and rule-pack browser.

**Reports.** Executive summary (risk posture, counts by severity and MASVS category,
app-code vs SDK split), technical findings (evidence-first: locator, snippet, flow
trace, then AI assessment clearly labelled as AI-generated), and appendices
(methodology, confidence envelope, suppressed findings with reasons, tool and
rule-pack versions, full configuration snapshot). HTML via Django templates, PDF via
WeasyPrint 70.0, plus SARIF 2.1.0 and raw JSON.

---

## 10. Evaluation methodology

This section is the scientific core of the independent work. Without it the project
is a tool; with it, it is a result.

| Corpus | Purpose | Metrics |
|---|---|---|
| **DroidBench** (ground-truthed taint flows) | E3 privacy-flow accuracy | precision, recall, F1 per flow category |
| **Ghera** (benign/vulnerable benchmark pairs) | E1/E2/E4 correctness — the benign twin measures false positives directly | TP/FP/TN/FN, per-category F1 |
| **Crafted APK** (built for this project, deliberately vulnerable) | End-to-end traceability of every rule | per-rule hit confirmation |
| **Real apps** (own + open-source, F-Droid) | Scalability and realism | runtime, memory, findings density, envelope-flag frequency |

**Baselines.** MobSF 4.x and mobsfscan on the identical corpus, compared on
agreement, unique findings in each direction, and runtime. Honest expectation: MobSF
wins on breadth of patterns; the thesis claim is on privacy-flow evidence quality,
attribution, and triage precision — and the comparison is reported either way.

**AI ablation** (four configurations, same corpus): rules-only; rules + Claude;
rules + local Ollama; rules + AI with suppression disabled. Reported per
configuration: false-positive reduction, **true positives wrongly suppressed**,
verdict agreement with manual labelling (Cohen's κ), tokens and cost per scan,
latency. The suppressed-true-positive figure is the headline honest metric.

**Reproducibility.** Corpus manifest with hashes, pinned versions, recorded
configuration snapshots, committed result JSON, and a single
`python -m apkaudit.evaluation.report` that regenerates every table and figure in the
dissertation from raw results.

---

## 11. Security of the tool itself

A scanner that processes hostile binaries is itself an attack surface. Threats and
controls:

| Threat | Control |
|---|---|
| Malicious archive (zip-slip, bomb, symlink) | `safe_zip.py`, enforced budgets, no symlinks (§4.1) |
| Decompiler exploitation (JADX CVEs) | Pinned 1.5.6 (fixes CVE-2026-42049), isolated `analyzer` container, no network, read-only FS, non-root, `cap_drop: ALL` |
| Resource exhaustion | Per-engine timeouts, `-Xmx` cap, output-size caps, `pids_limit`, memory/CPU quotas, upload size limit |
| Prompt injection via decompiled code | Untrusted-data delimiting, closed response schema, injection test case (§6.4) |
| IDOR between users | Owner-scoped managers, object-level DRF permissions, tested explicitly |
| Secret leakage through the scanner | Redacted by default, audited reveal, secrets never logged, excluded from error reporting |
| Uploaded APK served back as content | Stored outside web root, never served; downloads are reports only |
| SSRF | No network egress from analysis; no URL in an APK is ever fetched |
| Stored XSS via app strings in reports | Autoescaping on, snippets rendered as text, strict CSP on report views |
| Django misconfiguration | `DEBUG=False`, `SECURE_*` headers, HSTS, secrets via env, `check --deploy` in CI |

`tests/security/` holds a test per row, so the threat model is executable rather than
prose.

---

## 12. Docker Compose topology

| Service | Image / build | Role |
|---|---|---|
| `postgres` | `postgres:16-bookworm` | Findings, scans, AI cache |
| `redis` | `redis:8-alpine` | Celery broker + result backend |
| `web` | `compose/django` | Django 5.2 LTS + Gunicorn |
| `worker-analysis` | `compose/analyzer` | Celery `analysis` queue; JRE 21 + JADX; **no network** |
| `worker-ai` | `compose/django` | Celery `ai` queue; network only to the AI provider |
| *(no beat service)* | — | Retention runs as `manage.py prune_workspaces`, invoked from the host's scheduler. A Beat container is a second thing to keep alive for one periodic job; adding it is a one-line change if the job count grows. |
| `nginx` | `nginx:stable-alpine` | TLS, static files, upload size limit (prod) |
| `mobsf` | `opensecurity/mobile-security-framework-mobsf:4.x` | Evaluation baseline only, profile-gated |
| `ollama` | `ollama/ollama` | Optional local AI, profile-gated |

Compose profiles keep the default stack small: `default` runs the system,
`--profile evaluation` adds MobSF, `--profile local-ai` adds Ollama. One
`docker compose up` on any machine, which solves the missing JVM and Redis on the
development host and makes the defence demo a single command.

**Version decisions (verified 11 Nov 2026):** Django **5.2 LTS** — supported to
April 2028, so it still works at the defence; 6.1 is current but not LTS (extended
support ends Dec 2027). Python 3.12 (matches the existing venv; mobsfscan requires
3.10–3.14). Androguard pinned to **4.1.4**, the PyPI release — *not* the GitHub v5.
DRF 3.18.3, Celery 5.7.0, psycopg 3.3.8, WeasyPrint 70.0, drf-spectacular 0.30.0,
mobsfscan 1.1.0, anthropic 2.8.0.

---

## 13. Licensing

Our code: **AGPL-3.0** (compatible with every dependency below, and the honest choice
given the lineage).

| Dependency | License | Integration | Consequence |
|---|---|---|---|
| Androguard 4.1.4 | Apache-2.0 | Python library | None |
| JADX 1.5.6 | Apache-2.0 | External binary | None |
| mobsfscan 1.1.0 | LGPL-3.0 | Python library | Permitted; keep it an unmodified dependency |
| apkleaks patterns | Apache-2.0 | Patterns adapted, attributed | None |
| APKiD 3.2.0 | GPL-3.0 / commercial | **Subprocess only** | No linking; optional plugin |
| quark-engine | GPL-3.0 | **Subprocess only** | No linking; optional plugin |
| MobSF 4.x | GPL-3.0 | **Separate container, HTTP API** | Evaluation baseline only |

Enforced by `tests/test_license_boundary.py`, which asserts no GPL-only package is
importable from `apkaudit/`. A license boundary that is tested rather than promised is
worth a paragraph in the write-up.

---

## 14. Build plan and difficulty

Difficulty is rated for a student who can write Python and Django but has not built a
static analyser before. ★★★★★ means genuinely hard and where the research value is.

| # | Phase | Deliverable | Difficulty | Est. |
|---|---|---|---|---|
| P0 | Foundation | Compose stack, Django 5.2, custom user, upload + attestation, artifact storage, CI | ★★☆☆☆ | 8–12 h |
| P1 | Extraction | `safe_zip`, androguard adapter, `AnalysisContext`, sandboxed JADX in `analyzer` container | ★★★☆☆ | 10–14 h |
| P2 | E1 + E6 | Manifest/NSC checks, signature checks, first real findings end-to-end | ★★☆☆☆ | 8–10 h |
| P3 | Rule engine + E2 | YAML rule schema + loader, native pattern rules, mobsfscan bridge | ★★★☆☆ | 12–16 h |
| P4 | E5 secrets | Patterns + entropy + context filters, redaction and audited reveal | ★★☆☆☆ | 8–10 h |
| P5 | E4 crypto | 14 rules with backward constant slicing | ★★★★☆ | 16–22 h |
| P6 | **E3 privacy flow** | Call graph, source/sink catalogues, reachability, intra-procedural taint, attribution, confidence | ★★★★★ | 30–40 h |
| P7 | AI triage | Provider abstraction, schema, guardrails, cache, budget, degradation chain | ★★★☆☆ | 12–16 h |
| P8 | Reporting + UI | HTML/PDF/SARIF, findings UI with facets, diff view | ★★★☆☆ | 14–18 h |
| P9 | **Evaluation** | Corpus, DroidBench/Ghera harnesses, baselines, ablation, metrics, figures | ★★★★☆ | 20–28 h |
| P10 | Hardening + docs | Security tests, license boundary test, threat model, methodology chapter | ★★☆☆☆ | 10–14 h |

**Total ≈ 150–200 hours.** P0–P4 alone are already a complete, demonstrable tool —
so the project is defensible even if P6 or P9 run short. P6 and P9 are what make it
research rather than integration, and they are sequenced late deliberately: nothing
else depends on them.

**Vertical slice first.** P0–P2 are built as one thin end-to-end path (upload → scan →
one real finding → report) before any engine is deepened. That de-risks the whole
schedule: an integration problem surfaces in week one rather than week six.

---

## 14a. Implementation status

Recorded against the plan above so the gap between design and code stays visible.

| Phase | State | Notes |
|---|---|---|
| P0 Foundation | **Done** | Compose stack, Django 5.2 LTS, custom user, upload + attestation, owner-scoped API |
| P1 Extraction | **Done** | `safe_zip`, androguard adapter, `AnalysisContext`, JADX in the `analyzer` container |
| P2 E1 + E6 | **Done** | 16 manifest rules, 7 signing rules |
| P3 Rule engine + E2 | **Done** (native pack) | `apkaudit/rules/` — pydantic rule schema, YAML loader with content digest, and the E2 engine (`apkaudit/engines/codepattern/`) running 9 declarative rules across two packs (webview, platform). The mobsfscan bridge is still not wired; the native declarative pack is, and E2 is registered like any other engine |
| P4 E5 secrets | **Done** | 6 rules, 25 patterns, entropy + context layers, no-plaintext storage, audited reveal |
| P5 E4 crypto | **Done** | 15 rule ids (14 documented rules), backward constant slicing |
| P6 E3 privacy flow | **Done** | 29 sources, 37 sinks, register-level taint, backward-from-sink reachability, confidence tiers |
| P7 AI triage | **Done** | `apkaudit/ai/` (app label `ai_engine`): provider abstraction (anthropic/openai/ollama/null) with a degradation chain, closed pydantic response schema, prompt-injection guardrails, content-keyed response cache, per-scan token budget, suppression floor (confident FALSE_POSITIVE only, never CRITICAL), `AIFeedback` for the false-negative metric, Celery `triage_findings` task on the `ai` queue, and the UI + report surfaces |
| P8 Reporting + UI | **Done** | HTML report and findings UI; PDF (WeasyPrint, shared body template), SARIF 2.1.0 (suppressions + confidence envelope), raw JSON; `Report` rows with checksum and staleness rebuild; version-over-version `ScanDiff` with a compare page |
| P9 Evaluation | **Partial** | `apkaudit/evaluation/`: crafted corpus with exact ground truth, per-rule/engine/MASVS precision-recall-F1, and the AI ablation (false-positive reduction + true-positives-wrongly-suppressed). `python -m apkaudit.evaluation.report` regenerates `results/latest.json` and gates CI. DroidBench/Ghera (need building from old Gradle) and a real-app scalability run are not bundled; the crafted corpus and the ablation framework are |
| P10 Hardening | **Done** | Security tests (`tests/security`), licence-boundary test, engine budgets, CI workflow, retention command, a nonce-based Content-Security-Policy (`apkaudit.security`, tested in `tests/django/test_csp.py`), and the written threat model (`docs/THREAT_MODEL.md`), rule catalogue (`docs/RULES.md`, generated and CI-checked) and API doc (`docs/API.md`). One residual is stated in the threat model: the CSP style policy keeps `'unsafe-inline'` because the templates use inline `style=` attributes |

**Test suite:** engine and security tests run without a database; the full suite
needs PostgreSQL. Both run in CI, along with ruff, a missing-migrations check,
`check --deploy`, `pip-audit`, and a container build that asserts JADX is usable.
PostgreSQL (`config.settings.test`) is the canonical target and the one CI runs;
`config.settings.test_sqlite` exists only so the full suite can run on a machine
without a database or Docker, and because SQLite does not enforce `max_length` or
match PostgreSQL's constraint timing, it is a convenience, not a substitute —
anything about to be released is checked on PostgreSQL.

**Access and language (changed after the original design).** The site runs open:
no account or login, every analysis public (`OPEN_ACCESS = True`, see
`apkaudit/access.py`). Anonymous actions are attributed to a shared `public`
account so ownership and the audit log stay intact, and `OPEN_ACCESS = False`
restores per-user accounts without a migration. Revealing a plaintext secret stays
off for anonymous visitors (`ALLOW_PUBLIC_SECRET_REVEAL`). The interface is Uzbek
(Latin script): the engines still emit English — they run without Django and the
standards they cite are English — and `apkaudit/i18n/uz.py` translates by stable
identifier at render time, falling back to English for anything untranslated. The
API and CLI remain English.

**Deviations from this document, and why**, are recorded inline where they occur:
task granularity (§3.3), secret storage (§5, E5), and the absence of a Beat
container (§12).

## 15. Risks

| Risk | Mitigation |
|---|---|
| Androguard 4.1.4 call-graph performance on large APKs | Cache the graph on `AnalysisContext`, bound depth *K*, size-tier the corpus, measure and report scaling |
| Androguard v5 lands mid-project with a changed API | Single adapter module, pinned version, import-time API assertion |
| E3 precision disappoints on DroidBench | A measured negative result is a valid result; confidence tiers make it reportable; LOW-confidence findings are honestly labelled |
| LLM cost during benchmarking | Content-hash cache, severity-ordered budget, Ollama for bulk runs, API for the final run |
| Scope overrun | Phase gates; P0–P4 is the minimum viable deliverable; P6/P9 are additive |
| DroidBench/Ghera APKs need building (old Gradle) | Prefer prebuilt releases; fall back to a documented subset plus the crafted APK; record exactly which cases ran |
| Obfuscated real-world apps produce thin results | Expected and interesting: envelope flags turn this into a reportable finding about analysability itself |

---

## 16. Immediate next steps

1. `P0` — scaffold the Compose stack and Django project; confirm `docker compose up`
   serves the upload page and Celery consumes a trivial task.
2. `P1` — build `analyzer` image with JRE 21 + JADX 1.5.6; verify `AnalyzeAPK` returns
   the expected 3-tuple on androguard 4.1.4 and assert the API shape.
3. `P2` — ship the first genuine finding (`debuggable=true`) through the full path to
   an HTML report.

The vertical slice through P0–P2 is the first milestone worth reviewing.
