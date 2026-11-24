"""
Entropy layer for E5.

Pattern matching cannot find a key it has no pattern for, and obfuscated apps
defeat name-based heuristics entirely. Shannon entropy over a constrained
character set catches the rest — but entropy alone is unusable noise, so every
entropy-only candidate must also pass the context filter before it is reported.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

B64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
B64URL_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")
HEX_CHARS = set("0123456789abcdefABCDEF")

# Candidate token shapes: long runs of credential-ish alphabets.
#
# '=' is deliberately NOT in the token body — only allowed as trailing base64
# padding. Including it let a token swallow its own assignment, so
# "encryption_key=<40 random chars>" was scored as one 55-character string and the
# real value was never isolated. '_' stays in the body because base64url uses it.
TOKEN_RE = re.compile(r"[A-Za-z0-9+/_\-]{20,200}={0,2}")

# Thresholds are charset-specific because the maximum achievable entropy differs:
# log2(64) = 6.0 for base64, log2(16) = 4.0 for hex.
THRESHOLDS = {
    "base64": 4.2,
    "base64url": 4.2,
    "hex": 3.4,
    "mixed": 4.0,
}
MIN_LENGTHS = {"base64": 24, "base64url": 24, "hex": 32, "mixed": 24}


@dataclass(frozen=True)
class EntropyCandidate:
    value: str
    entropy: float
    charset: str
    offset: int

    @property
    def bits(self) -> float:
        return self.entropy * len(self.value)


def shannon_entropy(s: str) -> float:
    """Bits of entropy per character."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def classify_charset(s: str) -> str:
    chars = set(s)
    if chars <= HEX_CHARS:
        return "hex"
    if chars <= B64_CHARS:
        return "base64"
    if chars <= B64URL_CHARS:
        return "base64url"
    return "mixed"


def _is_structurally_boring(s: str) -> bool:
    """
    Reject shapes that are long and varied but definitely not credentials:
    repeated runs, version-like strings, and sequences with too few distinct chars.
    """
    distinct = len(set(s))
    if distinct < 8:
        return True
    if distinct / len(s) < 0.18:            # e.g. "aaaabbbbccccaaaabbbb..."
        return True
    # A single repeating unit, e.g. "abcabcabc..."
    for unit in range(1, 7):
        if len(s) >= unit * 4 and s == (s[:unit] * (len(s) // unit + 1))[: len(s)]:
            return True
    return False


def find_candidates(text: str, *, limit: int = 200) -> list[EntropyCandidate]:
    """
    Extract high-entropy token candidates from `text`. Order is by descending
    entropy-bits so the strongest candidates survive truncation.
    """
    out: list[EntropyCandidate] = []
    seen: set[str] = set()
    for m in TOKEN_RE.finditer(text):
        value = m.group(0)
        if value in seen:
            continue
        charset = classify_charset(value)
        if len(value) < MIN_LENGTHS[charset]:
            continue
        if _is_structurally_boring(value):
            continue
        ent = shannon_entropy(value)
        if ent < THRESHOLDS[charset]:
            continue
        seen.add(value)
        out.append(EntropyCandidate(value=value, entropy=round(ent, 3), charset=charset, offset=m.start()))
    out.sort(key=lambda c: c.bits, reverse=True)
    return out[:limit]
