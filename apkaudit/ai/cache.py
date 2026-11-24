"""
The response cache, and the key it is built on.

The key covers everything that could change an answer: the prompt files' bytes,
the schema version, the provider and model, and the payload itself. Hashing the
prompt files rather than trusting `PROMPT_VERSION` to be bumped is deliberate —
an edited prompt with a stale version constant would otherwise serve answers from
the old one, and a silently stale report is worse than a cache miss.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path

from .guardrails import ResponseRejected, parse_response
from .schemas import PROMPT_VERSION, TriageResponse

PROMPTS = Path(__file__).parent / "prompts"


@lru_cache(maxsize=4)
def prompt_text(name: str) -> str:
    """One prompt file. Cached per process; the files are read-only at runtime."""
    path = (PROMPTS / name).resolve()
    if path.parent != PROMPTS.resolve():
        raise ValueError(f"prompt name escapes the prompts directory: {name!r}")
    return path.read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def prompt_digest() -> str:
    """A digest over every prompt file, so an edit invalidates the cache by itself."""
    h = hashlib.sha256()
    for path in sorted(PROMPTS.glob("*.md")):
        h.update(path.name.encode())
        h.update(path.read_bytes())
    return h.hexdigest()[:16]


def cache_key(payload: dict, *, provider: str, model: str) -> str:
    material = json.dumps(
        {"payload": payload, "provider": provider, "model": model,
         "prompt_version": PROMPT_VERSION, "prompts": prompt_digest()},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    )
    return hashlib.sha256(material.encode()).hexdigest()


def lookup(key: str) -> tuple[TriageResponse, dict] | None:
    """
    A cached answer, re-validated on the way out.

    Re-validating matters: a cache row written under an older schema must not
    bypass the current one. A row that no longer validates is treated as a miss
    and replaced.
    """
    from .models import AITriageCache

    row = AITriageCache.objects.filter(cache_key=key).first()
    if row is None:
        return None
    try:
        response = parse_response(json.dumps(row.response))
    except ResponseRejected:
        row.delete()
        return None
    AITriageCache.objects.filter(pk=row.pk).update(hits=row.hits + 1)
    return response, {
        "provider": row.provider, "model": row.model_id,
        "input_tokens": row.input_tokens, "output_tokens": row.output_tokens,
    }


def store(key: str, response: TriageResponse, *, rule_id: str, provider: str, model: str,
          input_tokens: int = 0, output_tokens: int = 0) -> None:
    from .models import AITriageCache

    AITriageCache.objects.update_or_create(
        cache_key=key,
        defaults={
            "rule_id": rule_id[:48], "prompt_version": PROMPT_VERSION,
            "provider": provider[:24], "model_id": model[:80],
            "response": response.to_row(),
            "input_tokens": max(0, int(input_tokens)), "output_tokens": max(0, int(output_tokens)),
        },
    )
