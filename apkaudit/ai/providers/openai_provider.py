"""OpenAI-compatible provider. An alternative backend, not the default."""
from __future__ import annotations

import os

from ..schemas import RESPONSE_JSON_SCHEMA
from .base import Provider, ProviderError, RawReply

DEFAULT_MODEL = "gpt-4.1"


class OpenAIProvider(Provider):
    provider_id = "openai"

    def __init__(self, *, model: str | None = None, api_key: str | None = None, timeout: float = 90.0):
        self.model = model or os.environ.get("AI_MODEL") or DEFAULT_MODEL
        self._api_key = api_key or os.environ.get("OPENAI_API_KEY") or ""
        self._timeout = timeout
        self._client = None

    def available(self) -> tuple[bool, str]:
        if not self._api_key:
            return False, "OPENAI_API_KEY is not set"
        try:
            import openai  # noqa: F401
        except ImportError:
            return False, "the openai package is not installed"
        return True, ""

    def _ensure_client(self):
        if self._client is not None:
            return self._client
        ok, why = self.available()
        if not ok:
            raise ProviderError(why)
        import openai

        self._client = openai.OpenAI(api_key=self._api_key, timeout=self._timeout)
        return self._client

    def assess(self, system: str, user: str, *, max_tokens: int = 2000) -> RawReply:
        # Availability first, so a missing package or key is a ProviderError the
        # chain can degrade on rather than an ImportError it cannot.
        client = self._ensure_client()
        try:
            response = client.chat.completions.create(
                model=self.model,
                max_completion_tokens=max_tokens,
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
                response_format={
                    "type": "json_schema",
                    "json_schema": {"name": "amas_triage", "strict": True, "schema": RESPONSE_JSON_SCHEMA},
                },
            )
        except Exception as exc:  # noqa: BLE001 — degrade, never kill a scan
            raise ProviderError(f"openai call failed: {exc.__class__.__name__}: {exc}") from exc

        choice = response.choices[0] if getattr(response, "choices", None) else None
        text = (choice.message.content if choice and choice.message else "") or ""
        usage = getattr(response, "usage", None)
        return RawReply(
            text=text,
            model=getattr(response, "model", self.model),
            input_tokens=int(getattr(usage, "prompt_tokens", 0) or 0),
            output_tokens=int(getattr(usage, "completion_tokens", 0) or 0),
        )
