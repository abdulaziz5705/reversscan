"""
Local Ollama provider: no API key, no internet, no cost.

It is the fallback in the degradation chain and the backend the benchmark runs
on, where a few thousand findings through a paid API would be the largest single
expense in the project. It speaks HTTP directly — the official client would be
one more dependency for one POST.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from ..schemas import RESPONSE_JSON_SCHEMA
from .base import Provider, ProviderError, RawReply

DEFAULT_MODEL = "llama3.1:8b"
DEFAULT_HOST = "http://localhost:11434"


class OllamaProvider(Provider):
    provider_id = "ollama"

    def __init__(self, *, model: str | None = None, host: str | None = None, timeout: float = 180.0):
        self.model = model or os.environ.get("OLLAMA_MODEL") or DEFAULT_MODEL
        self._host = (host or os.environ.get("OLLAMA_HOST") or DEFAULT_HOST).rstrip("/")
        self._timeout = timeout

    def available(self) -> tuple[bool, str]:
        if not self._host.startswith(("http://", "https://")):
            return False, f"refusing a non-HTTP ollama host {self._host!r}"
        try:
            with urllib.request.urlopen(f"{self._host}/api/tags", timeout=3) as fh:  # noqa: S310 — scheme checked
                if fh.status != 200:
                    return False, f"ollama at {self._host} returned HTTP {fh.status}"
                names = {m.get("name", "") for m in json.loads(fh.read() or b"{}").get("models", [])}
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return False, f"no ollama server at {self._host} ({exc})"
        if names and self.model not in names and f"{self.model}:latest" not in names:
            return False, f"ollama has no model {self.model!r} (pull it first)"
        return True, ""

    def assess(self, system: str, user: str, *, max_tokens: int = 2000) -> RawReply:
        if not self._host.startswith(("http://", "https://")):
            raise ProviderError(f"refusing a non-HTTP ollama host {self._host!r}")
        body = json.dumps({
            "model": self.model,
            "stream": False,
            "format": RESPONSE_JSON_SCHEMA,      # ollama constrains decoding to the schema
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            # The "sampling was removed" note in the Anthropic provider does not
            # apply to a local model: here temperature 0 exists and is correct.
            "options": {"temperature": 0, "num_predict": max_tokens},
        }).encode()
        req = urllib.request.Request(  # noqa: S310 — the http(s) scheme is checked above
            f"{self._host}/api/chat", data=body,
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as fh:  # noqa: S310 — scheme checked above
                payload = json.loads(fh.read() or b"{}")
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ProviderError(f"ollama call failed: {exc}") from exc

        return RawReply(
            text=(payload.get("message") or {}).get("content", "") or "",
            model=payload.get("model") or self.model,
            input_tokens=int(payload.get("prompt_eval_count") or 0),
            output_tokens=int(payload.get("eval_count") or 0),
        )
