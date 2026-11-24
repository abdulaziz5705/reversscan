"""
E5 — Secrets & embedded-credential engine.

Three filters in series (pattern → entropy → context), because any one alone is
unusable: patterns miss unknown key formats, entropy alone reports every resource
hash, and neither can tell a live credential from a fixture.

Storage stance: a discovered secret is NEVER written to the database in plaintext.
Each finding carries a redacted preview, the SHA-256 of the value (for stable
de-duplication and version-over-version diffing) and a precise locator
(file + byte offset + length). The full value is retrievable only through the
audited reveal action, which re-reads it from the stored artifact. A findings
database that holds thousands of plaintext credentials is a breach waiting to
happen — so this one does not hold any.

Validation stance: the tool never contacts a service to check whether a
credential is live. That would transmit someone else's secret to a third party.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from ..attribution import classify_path
from ..base import Engine, EngineResult, Evidence, RuleMeta
from ..config import EngineConfig
from ..context import AnalysisContext
from ..enums import Attribution, Confidence, EnvelopeFlag, EvidenceKind, Severity
from .context_filter import Verdict, assess_entropy_candidate, assess_pattern_match, context_around
from .entropy import find_candidates
from .surfaces import iter_surfaces

log = logging.getLogger(__name__)

PATTERNS_PATH = Path(__file__).parent / "patterns.json"
MAX_FINDINGS_PER_PATTERN = 25
MAX_TOTAL_FINDINGS = 300

R = RuleMeta
RULES: dict[str, RuleMeta] = {
    "K01_HARDCODED_CREDENTIAL": R(
        "K01_HARDCODED_CREDENTIAL", "Hardcoded credential in the application package",
        "A credential matching a known provider format is embedded in the package. Anything shipped "
        "inside an APK is readable by anyone who downloads it: the package is not a secret store. "
        "The credential must be considered public from the moment the build was distributed.",
        "Revoke and rotate the credential, then move the operation that needs it behind an "
        "authenticated endpoint on your own backend. If a client-side key is unavoidable, restrict it "
        "by package name and signing certificate and scope it to the minimum API surface.",
        Severity.HIGH, masvs=("MASVS-STORAGE-1", "MASVS-CRYPTO-2"), maswe=("MASWE-0013",),
        cwe=(798, 321, 312), mastg=("MASTG-TEST-0203",),
    ),
    "K02_HIGH_ENTROPY_SECRET": R(
        "K02_HIGH_ENTROPY_SECRET", "High-entropy value in a credential context",
        "A high-entropy string appears next to credential-related wording but matches no known "
        "provider format. This is how keys for in-house services and obfuscated apps surface, where "
        "pattern matching alone finds nothing.",
        "Confirm whether the value is a live credential. If it is, rotate it and move it server-side; "
        "if it is not, the finding can be closed as a false positive and the reasoning is recorded.",
        Severity.LOW, masvs=("MASVS-STORAGE-1",), maswe=("MASWE-0013",), cwe=(798,),
    ),
    "K03_PRIVATE_KEY_MATERIAL": R(
        "K03_PRIVATE_KEY_MATERIAL", "Private key material shipped in the package",
        "A private key block is embedded in the package. Every installation carries the same key, so "
        "it provides no authenticity or confidentiality guarantee and must be treated as compromised.",
        "Revoke and re-issue the key. Keys used on device must be generated on device and held in the "
        "Android Keystore, which keeps them outside the app's readable storage and, where hardware "
        "backing exists, outside extractable memory.",
        Severity.CRITICAL, masvs=("MASVS-CRYPTO-2", "MASVS-STORAGE-1"), maswe=("MASWE-0018",),
        cwe=(798, 321), mastg=("MASTG-TEST-0203",),
    ),
    "K04_CREDENTIAL_IN_URL": R(
        "K04_CREDENTIAL_IN_URL", "Credential embedded in a URL",
        "A URL contains inline credentials. Such URLs are recorded by proxies, server access logs, "
        "crash reporters and analytics SDKs, so the credential leaks far beyond the app.",
        "Remove the inline credentials, rotate them, and authenticate with a header over TLS.",
        Severity.HIGH, masvs=("MASVS-NETWORK-1", "MASVS-STORAGE-1"), cwe=(798, 522),
    ),
    "K05_BACKEND_CREDENTIAL": R(
        "K05_BACKEND_CREDENTIAL", "Server-side credential in a mobile client",
        "A credential that belongs on a server — a database connection string, a cloud service-account "
        "key, or a messaging server key — is present in the client. These grant privileges far wider "
        "than any single user should hold, and the backing service is often reachable directly from "
        "any device on the internet.",
        "Rotate the credential immediately and audit the service for unauthorised access. Move every "
        "operation that requires it behind an authenticated API that enforces per-user authorisation.",
        Severity.CRITICAL, masvs=("MASVS-STORAGE-1", "MASVS-AUTH-1"), maswe=("MASWE-0013",),
        cwe=(798, 668),
    ),
    "K06_UNVERIFIED_ENDPOINT": R(
        "K06_UNVERIFIED_ENDPOINT", "Backend endpoint whose access control must be verified",
        "An endpoint whose security depends entirely on server-side rules was found in the package. "
        "Its presence is not a vulnerability, but an open configuration is a frequent breach cause and "
        "cannot be determined by static analysis of the client.",
        "Verify the service's access rules deny unauthenticated reads and writes, and test them from an "
        "unauthenticated client.",
        Severity.LOW, masvs=("MASVS-AUTH-1",), cwe=(284,),
    ),
}

# Which pattern maps to which rule. Patterns default to K01.
RULE_FOR_PATTERN = {
    "PRIVATE_KEY_BLOCK": "K03_PRIVATE_KEY_MATERIAL",
    "BASIC_AUTH_URL": "K04_CREDENTIAL_IN_URL",
    "JDBC_CREDENTIALS": "K05_BACKEND_CREDENTIAL",
    "AZURE_STORAGE_CONNECTION_STRING": "K05_BACKEND_CREDENTIAL",
    "GOOGLE_SERVICE_ACCOUNT": "K05_BACKEND_CREDENTIAL",
    "FIREBASE_CLOUD_MESSAGING_SERVER_KEY": "K05_BACKEND_CREDENTIAL",
    "AWS_SECRET_ACCESS_KEY": "K05_BACKEND_CREDENTIAL",
    "FIREBASE_DATABASE_URL": "K06_UNVERIFIED_ENDPOINT",
}

# Attribution uses the shared catalogue in apkaudit.engines.attribution, so E4 and
# E5 agree on what counts as a bundled SDK.


@dataclass(frozen=True)
class Pattern:
    id: str
    name: str
    regex: re.Pattern
    severity: Severity
    confidence: Confidence
    group: int
    rotate: str
    note: str | None = None
    entropy_min: float | None = None


@lru_cache(maxsize=1)
def load_patterns() -> tuple[Pattern, ...]:
    with open(PATTERNS_PATH, encoding="utf-8") as fh:
        data = json.load(fh)
    out = []
    for p in data["patterns"]:
        try:
            out.append(Pattern(
                id=p["id"], name=p["name"], regex=re.compile(p["regex"]),
                severity=Severity(p["severity"]), confidence=Confidence(p["confidence"]),
                group=int(p.get("group", 0)), rotate=p.get("rotate", ""),
                note=p.get("note"), entropy_min=p.get("entropy_min"),
            ))
        except re.error as exc:
            log.error("pattern %s has an invalid regex and was skipped: %s", p.get("id"), exc)
    return tuple(out)


@lru_cache(maxsize=1)
def pattern_catalogue_version() -> str:
    with open(PATTERNS_PATH, encoding="utf-8") as fh:
        return json.load(fh).get("version", "unknown")


def redact(value: str) -> str:
    """A preview that identifies the secret without disclosing it."""
    n = len(value)
    if n <= 6:
        return "*" * n
    if n <= 12:
        return f"{value[:2]}{'*' * (n - 2)} ({n} chars)"
    return f"{value[:4]}{'*' * 8}{value[-2:]} ({n} chars)"


def secret_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _attribute(path: str, surrounding: str, app_package: str = "") -> tuple[Attribution, str | None]:
    """
    Attribute a secret to app code or a bundled SDK by where it was found.

    Both the file path and the surrounding text are searched, because an SDK's
    key often sits in a shared config file under a key named after the SDK.
    """
    attribution, sdk = classify_path(path, app_package)
    if attribution is Attribution.THIRD_PARTY_SDK:
        return attribution, sdk
    return classify_path(surrounding[:400], app_package)


class SecretsEngine(Engine):
    engine_id = "E5_SECRETS"
    name = "Secrets & embedded credentials"
    requires_dex = False
    requires_decompiled = False
    rules = RULES

    def analyse(self, ctx: AnalysisContext, cfg: EngineConfig, out: EngineResult) -> None:
        patterns = load_patterns()
        self._package = ctx.metadata.package
        out.stats["pattern_catalogue"] = pattern_catalogue_version()
        out.stats["patterns_loaded"] = len(patterns)

        # An obfuscated/packed app defeats pattern and name-based matching, so the
        # engine says so rather than reporting a clean result it cannot support.
        entropy_only = EnvelopeFlag.OBFUSCATED in ctx.flags
        out.stats["mode"] = "entropy_only" if entropy_only else "full"

        per_pattern: dict[str, int] = {}
        seen: set[str] = set()          # (rule, digest, path) dedup key
        surfaces_scanned = 0
        bytes_scanned = 0
        dropped = 0

        for surface in iter_surfaces(ctx):
            if self.out_of_time(out):
                break
            surfaces_scanned += 1
            bytes_scanned += len(surface.text)
            if len(out.findings) >= MAX_TOTAL_FINDINGS:
                out.stats["truncated"] = True
                break

            # Computed once per surface and shared by both layers, so every
            # snippet masks every secret in the file regardless of which finding
            # it belongs to.
            spans = secret_spans(surface.text)

            if not entropy_only:
                dropped += self._scan_patterns(ctx, surface, patterns, out, per_pattern, seen, spans)
            dropped += self._scan_entropy(ctx, surface, out, seen, spans)

        out.stats.update({
            "surfaces_scanned": surfaces_scanned,
            "bytes_scanned": bytes_scanned,
            "candidates_dropped_by_context": dropped,
        })

    # ------------------------------------------------------------------ pattern layer
    def _scan_patterns(self, ctx, surface, patterns, out, per_pattern, seen, spans) -> int:
        dropped = 0
        for pat in patterns:
            if per_pattern.get(pat.id, 0) >= MAX_FINDINGS_PER_PATTERN:
                continue
            for m in pat.regex.finditer(surface.text):
                value = m.group(pat.group) if pat.group else m.group(0)
                if not value:
                    continue
                offset = m.start(pat.group) if pat.group else m.start(0)
                surrounding = context_around(surface.text, offset, len(value))

                # A pattern may demand an entropy floor (the name-based heuristic does).
                if pat.entropy_min is not None:
                    from .entropy import shannon_entropy
                    if shannon_entropy(value) < pat.entropy_min:
                        dropped += 1
                        continue

                verdict, reason = assess_pattern_match(value=value, path=surface.path, surrounding=surrounding)
                if verdict == Verdict.DROP:
                    dropped += 1
                    continue

                digest = secret_digest(value)
                key = f"{pat.id}:{digest}:{surface.path}"
                if key in seen:
                    continue
                seen.add(key)
                per_pattern[pat.id] = per_pattern.get(pat.id, 0) + 1

                rule_id = RULE_FOR_PATTERN.get(pat.id, "K01_HARDCODED_CREDENTIAL")
                severity = pat.severity
                confidence = pat.confidence
                if verdict == Verdict.DEMOTE:
                    severity = _downgrade(severity)
                    confidence = Confidence.LOW

                attribution, sdk = _attribute(surface.path, surrounding, self._package)
                self.emit(
                    out, rule_id,
                    [self._evidence(pat, surface, value, offset, digest, spans)],
                    severity=severity, confidence=confidence,
                    title=f"{pat.name} in {surface.path.rsplit('/', 1)[-1]}",
                    description=self._describe(pat, surface, verdict, reason),
                    attribution=attribution, sdk_name=sdk,
                    fingerprint_key=f"{pat.id}:{digest[:16]}",
                    pattern_id=pat.id, secret_sha256=digest, rotate=pat.rotate,
                    context_verdict=verdict, context_reason=reason,
                )
                if per_pattern[pat.id] >= MAX_FINDINGS_PER_PATTERN:
                    break
        return dropped

    # ------------------------------------------------------------------ entropy layer
    def _scan_entropy(self, ctx, surface, out, seen, spans) -> int:
        dropped = 0
        known = {f.extra.get("secret_sha256") for f in out.findings}
        for cand in find_candidates(surface.text, limit=60):
            digest = secret_digest(cand.value)
            if digest in known:
                continue                        # already reported by a pattern
            surrounding = context_around(surface.text, cand.offset, len(cand.value))
            verdict, reason = assess_entropy_candidate(
                value=cand.value, path=surface.path, surrounding=surrounding)
            if verdict == Verdict.DROP:
                dropped += 1
                continue
            key = f"K02:{digest}:{surface.path}"
            if key in seen:
                continue
            seen.add(key)

            attribution, sdk = _attribute(surface.path, surrounding, self._package)
            self.emit(
                out, "K02_HIGH_ENTROPY_SECRET",
                [Evidence(
                    kind=EvidenceKind.STRING_REF,
                    locator=f"{surface.path}@{cand.offset}",
                    summary=f"{cand.charset} value, {cand.entropy:.2f} bits/char: {redact(cand.value)}",
                    snippet=_window_snippet(surface.text, cand.offset, len(cand.value), spans),
                    detail={"surface": surface.kind, "file": surface.path, "offset": cand.offset,
                            "length": len(cand.value), "charset": cand.charset,
                            "entropy": cand.entropy, "secret_sha256": digest,
                            "redacted": redact(cand.value)},
                )],
                severity=Severity.LOW if verdict == Verdict.REPORT else Severity.INFO,
                confidence=Confidence.MEDIUM if verdict == Verdict.REPORT else Confidence.LOW,
                title=f"High-entropy value near credential wording in {surface.path.rsplit('/', 1)[-1]}",
                description=(
                    f"{RULES['K02_HIGH_ENTROPY_SECRET'].description} Detected by the entropy layer: a "
                    f"{len(cand.value)}-character {cand.charset} value with {cand.entropy:.2f} bits of "
                    f"entropy per character, in {surface.path}."
                    + (f" Context note: {reason}." if reason else "")
                ),
                attribution=attribution, sdk_name=sdk,
                fingerprint_key=f"ENTROPY:{digest[:16]}",
                secret_sha256=digest, entropy=cand.entropy, charset=cand.charset,
                context_verdict=verdict, context_reason=reason,
            )
        return dropped

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _evidence(pat, surface, value, offset, digest, spans) -> Evidence:
        return Evidence(
            kind=EvidenceKind.STRING_REF,
            locator=f"{surface.path}@{offset}",
            summary=f"{pat.name}: {redact(value)}",
            snippet=_window_snippet(surface.text, offset, len(value), spans),
            detail={
                "surface": surface.kind,
                "file": surface.path,
                "offset": offset,
                "length": len(value),
                "pattern_id": pat.id,
                "secret_sha256": digest,
                "redacted": redact(value),
                # Deliberately absent: the plaintext value. See the module docstring.
            },
        )

    @staticmethod
    def _describe(pat, surface, verdict, reason) -> str:
        base = RULES[RULE_FOR_PATTERN.get(pat.id, "K01_HARDCODED_CREDENTIAL")].description
        extra = f" Matched the {pat.name} format in {surface.path}."
        if pat.note:
            extra += f" {pat.note}"
        if verdict == Verdict.DEMOTE:
            extra += f" Severity was reduced because {reason}."
        return base + extra


def _downgrade(sev: Severity) -> Severity:
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    i = order.index(sev)
    return order[max(0, i - 2)]


def secret_spans(text: str) -> list[tuple[int, int]]:
    """
    Every (start, end) span in `text` that holds credential material, merged.

    Computed over the WHOLE surface, not over a snippet. Re-matching inside a
    snippet is unsafe: a context window can cut a secret in half, and the
    remaining fragment no longer matches the pattern that would have masked it —
    which is how a database password fragment leaked out of a neighbouring
    finding's snippet.
    """
    spans: list[tuple[int, int]] = []
    for pat in load_patterns():
        for m in pat.regex.finditer(text):
            idx = pat.group if pat.group else 0
            s, e = m.start(idx), m.end(idx)
            if e - s >= 8:
                spans.append((s, e))
    for cand in find_candidates(text, limit=400):
        spans.append((cand.offset, cand.offset + len(cand.value)))

    if not spans:
        return []
    spans.sort()
    merged = [spans[0]]
    for s, e in spans[1:]:
        if s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def _window_snippet(text: str, offset: int, length: int, spans: list[tuple[int, int]],
                    window: int = 80) -> str:
    """
    A context window around (offset, length) with every credential span masked.

    Spans are masked by position, so a secret clipped by the window edge is still
    masked; the label reports the full span's length, not the visible fragment's.
    """
    lo = max(0, offset - window)
    hi = min(len(text), offset + length + window)
    pieces: list[str] = []
    cursor = lo
    for s, e in spans:
        if e <= lo or s >= hi:
            continue
        if s > cursor:
            pieces.append(text[cursor:s])
        pieces.append(redact(text[s:e]))        # full span → honest length
        cursor = max(cursor, e)
    if cursor < hi:
        pieces.append(text[cursor:hi])
    safe = "".join(pieces)
    return safe.replace("\r", " ").strip()[:400]
