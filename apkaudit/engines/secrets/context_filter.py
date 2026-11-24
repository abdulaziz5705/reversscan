"""
Context layer for E5 — the filter that makes the other two layers usable.

Three jobs:
  * demote matches that live in test/sample/placeholder territory,
  * reject values that are self-evidently not credentials,
  * require a credential-ish context before reporting an entropy-only candidate.

Without this layer a secrets scanner reports hundreds of resource hashes and
example strings per APK, which is the usual reason such tools get ignored.
"""
from __future__ import annotations

import re

# NOTE: inline (?i) must appear at the start of a pattern in Python 3.11+, so these
# use the flag argument rather than embedded flags.
IGNORE_CASE = re.IGNORECASE

# Paths that normally carry fixtures rather than production credentials.
DEMOTE_PATH_RE = re.compile(
    r"(?:^|/)(?:test|tests|androidTest|sample|samples|example|examples|mock|mocks|fixture|fixtures|"
    r"demo|debug|doc|docs|licen[cs]e|third[_\-]?party)(?:/|$)"
    r"|\.(?:md|txt|html|license)$",
    IGNORE_CASE,
)

# Values that are obviously placeholders rather than live credentials.
PLACEHOLDER_RE = re.compile(
    r"(?:^|[_\-.])(?:your|my|the)[_\-]?(?:api|secret|key|token|password)"
    r"|\b(?:example|placeholder|changeme|change[_\-]?me|dummy|sample|insert|replace|redacted|"
    r"xxxx+|aaaa+|0000+|1234+|todo|fixme|null|none|undefined|lorem)\b"
    r"|^(?:test|demo|fake|invalid|deadbeef)",
    IGNORE_CASE,
)

# Known-public or non-sensitive value shapes.
#
# This deliberately does NOT contain a general "any plain URL" clause: the only
# patterns that match a bare URL are the endpoint rules (Firebase, Slack webhook),
# which exist precisely to report those URLs. A general clause demoted them all.
PUBLIC_VALUE_RE = re.compile(
    r"^(?:pk_(?:test|live)_|pk\.)",     # publishable keys have their own INFO rule
    IGNORE_CASE,
)

# A URL or connection string is not a placeholder just because its host is
# example.com — that is the reserved documentation domain and appears in real
# configuration. Placeholder-word matching is therefore skipped for these.
URL_LIKE_RE = re.compile(r"://")

# Test-mode credentials of the services we match. Reporting these as CRITICAL is
# the classic false positive that makes a scanner untrustworthy.
TEST_MODE_RE = re.compile(
    r"(?:sk|rk|pk)_test_|xoxb-test|SG\.test|-----BEGIN PRIVATE KEY-----\s*TEST",
    IGNORE_CASE,
)

# Nearby words that make an unlabelled high-entropy string worth reporting.
CREDENTIAL_CONTEXT_RE = re.compile(
    r"\b(?:api[_\-]?key|apikey|secret|token|password|passwd|pwd|credential|auth|bearer|"
    r"private[_\-]?key|signing|certificate|oauth|session|refresh[_\-]?token|access[_\-]?key|"
    r"client[_\-]?secret|encryption[_\-]?key|aes[_\-]?key|hmac|salt|seed)\b",
    IGNORE_CASE,
)

CONTEXT_WINDOW = 80


class Verdict:
    REPORT = "REPORT"
    DEMOTE = "DEMOTE"
    DROP = "DROP"


def context_around(text: str, offset: int, length: int, window: int = CONTEXT_WINDOW) -> str:
    lo = max(0, offset - window)
    hi = min(len(text), offset + length + window)
    return text[lo:hi]


def assess_pattern_match(*, value: str, path: str, surrounding: str) -> tuple[str, str]:
    """
    Decide what to do with a pattern match. Returns (verdict, reason).
    Only DROP values that cannot be credentials; prefer DEMOTE so nothing is silently lost.
    """
    # Order matters: what the VALUE is settles the question before what surrounds
    # it does. A placeholder is not a credential however suspicious its
    # neighbours look — checking the context first meant a key sitting next to an
    # unrelated `sk_test_` value was demoted instead of dropped.
    if not URL_LIKE_RE.search(value) and PLACEHOLDER_RE.search(value):
        return Verdict.DROP, "value is a placeholder, not a credential"
    if TEST_MODE_RE.search(value):
        return Verdict.DEMOTE, "value is a provider test-mode credential"
    if PUBLIC_VALUE_RE.match(value):
        return Verdict.DEMOTE, "value shape is designed to be public"
    if DEMOTE_PATH_RE.search(path):
        return Verdict.DEMOTE, f"found in non-production path {path!r}"
    if TEST_MODE_RE.search(surrounding):
        return Verdict.DEMOTE, "a provider test-mode credential appears alongside this value"
    return Verdict.REPORT, ""


def assess_entropy_candidate(*, value: str, path: str, surrounding: str) -> tuple[str, str]:
    """
    An entropy-only candidate is reported ONLY when its surroundings suggest a
    credential. Everything else is dropped rather than demoted: unlabelled
    high-entropy strings are overwhelmingly resource hashes and build ids.
    """
    if not URL_LIKE_RE.search(value) and PLACEHOLDER_RE.search(value):
        return Verdict.DROP, "placeholder value"
    if not CREDENTIAL_CONTEXT_RE.search(surrounding):
        return Verdict.DROP, "no credential-related context near the value"
    if TEST_MODE_RE.search(surrounding):
        return Verdict.DEMOTE, "a provider test-mode credential appears alongside this value"
    if DEMOTE_PATH_RE.search(path):
        return Verdict.DEMOTE, f"found in non-production path {path!r}"
    return Verdict.REPORT, ""
