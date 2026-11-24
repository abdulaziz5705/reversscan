"""
Anthropic (Claude) provider — the default.

Two notes on determinism, because the original design said `temperature=0` and
that is no longer how this API works. Sampling parameters were removed from the
current Claude models: sending `temperature` returns 400. Reproducibility is
therefore carried by the three things that still exist — a pinned model id, a
pinned prompt version, and the response cache keyed on both — and every report
records all three. A re-run over a cached scan returns byte-identical triage; a
fresh call to the same model may word its reasoning differently, and the report
says so rather than claiming a determinism the API no longer offers.

Thinking is always on for these models and cannot be disabled; depth is set with
`output_config.effort`, which is also the cost lever. `low` is right here: the
judgement is over a handful of evidence lines, not a research problem.
"""
from __future__ import annotations

import os

from ..schemas import RESPONSE_JSON_SCHEMA
from .base import Provider, ProviderError, RawReply

DEFAULT_MODEL = "claude-opus-5-5"


class AnthropicProvider(Provider):
    provider_id = "anthropic"

    def __init__(self, *, model: str | None = None, api_key: str | None = None,
                 effort: str = "low", timeout: float = 90.0):
        self.model = model or os.environ.get("AI_MODEL") or DEFAULT_MODEL
        self._api_key = api_key or os.environ.get("ANTHROPIC_API_KEY") or ""
        self._effort = effort
        self._timeout = timeout
        self._client = None

    # -- availability ---------------------------------------------------------
    def available(self) -> tuple[bool, str]:
        if not self._api_key:
            return False, "ANTHROPIC_API_KEY is not set"
        try:
            import anthropic  # noqa: F401
        except ImportError:
            return False, "the anthropic package is not installed"
        return True, ""

    def _ensure_client(self):
        if self._client is not None:
            return self._client
        ok, why = self.available()
        if not ok:
            raise ProviderError(why)
        import anthropic

        self._client = anthropic.Anthropic(api_key=self._api_key, timeout=self._timeout, max_retries=2)
        return self._client

    # -- one request ----------------------------------------------------------
    def assess(self, system: str, user: str, *, max_tokens: int = 2000) -> RawReply:
        # The availability check comes first: an absent package or key must raise
        # ProviderError, which the chain handles, not ImportError, which it does not.
        client = self._ensure_client()
        import anthropic

        try:
            response = client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                # Schema-enforced output: the first text block is valid JSON of
                # this shape, so a prose answer can never reach the report.
                output_config={
                    "effort": self._effort,
                    "format": {"type": "json_schema", "schema": RESPONSE_JSON_SCHEMA},
                },
            )
        except anthropic.APIStatusError as exc:
            raise ProviderError(f"anthropic API error {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderError(f"anthropic unreachable: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 — a provider failure must degrade, never kill a scan
            raise ProviderError(f"anthropic call failed: {exc.__class__.__name__}: {exc}") from exc

        # A safety decline is not a verdict. Treated as a provider failure so the
        # finding keeps its rule text instead of gaining an empty assessment.
        if getattr(response, "stop_reason", None) == "refusal":
            raise ProviderError("the model declined to answer this request")

        text = next((b.text for b in response.content if getattr(b, "type", "") == "text"), "")
        usage = getattr(response, "usage", None)
        return RawReply(
            text=text,
            model=getattr(response, "model", self.model),
            input_tokens=int(getattr(usage, "input_tokens", 0) or 0),
            output_tokens=int(getattr(usage, "output_tokens", 0) or 0),
        )
