"""
Google Gemini provider.

Speaks the Generative Language REST API directly — one POST, no SDK dependency,
the same shape as the Ollama provider. Gemini's free tier (gemini-2.0-flash)
needs only an API key and reaches the model over the public internet, which is
what makes it the one backend that works on a host where Ollama cannot run and a
paid key is not available.

Structured output is requested with `responseSchema` so the reply is JSON that
matches the triage schema; `guardrails.parse_response` still validates it, so a
drifting answer fails the same way it would from any other backend.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

from ..schemas import RESPONSE_JSON_SCHEMA
from .base import Provider, ProviderError, RawReply

# The lite alias is the reliable free-tier default: the full gemini-flash-latest
# alias points at the newest model and is often saturated (sustained 503s), while
# lite has spare capacity and is more than enough to check code against rules.
# Override with GEMINI_MODEL for a stronger model when capacity allows.
DEFAULT_MODEL = "gemini-flash-lite-latest"
DEFAULT_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta"

#: Free-tier Gemini returns 503 ("high demand") and 429 (rate limit) in bursts
#: that clear within seconds, and the odd connection reset. Retrying turns a
#: transient spike into a slightly slower scan rather than a failed one.
RETRY_STATUSES = {429, 503}
MAX_RETRIES = 6
RETRY_BACKOFF_S = 3.0


def _env_api_key() -> str:
    """
    The key, under whichever name it was set. GEMINI_API_KEY is canonical;
    GOOGLE_API_KEY and the bare API_KEY are accepted so a key already placed in
    the environment under a generic name still works.
    """
    for name in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "API_KEY"):
        value = os.environ.get(name)
        if value:
            return value
    return ""


def _to_gemini_schema(schema: dict) -> dict:
    """
    Translate the triage JSON Schema into the subset Gemini's responseSchema
    accepts: it rejects `additionalProperties` and the `["string","null"]` union,
    so those are stripped / collapsed to a nullable string.
    """
    out: dict = {}
    t = schema.get("type")
    if isinstance(t, list):
        non_null = [x for x in t if x != "null"]
        out["type"] = (non_null[0] if non_null else "string").upper()
        out["nullable"] = "null" in t
    elif isinstance(t, str):
        out["type"] = t.upper()
    for key in ("description", "enum", "maxItems", "minimum", "maximum", "maxLength"):
        if key in schema:
            out[key] = schema[key]
    if "properties" in schema:
        out["properties"] = {k: _to_gemini_schema(v) for k, v in schema["properties"].items()}
    if "required" in schema:
        out["required"] = list(schema["required"])
    if "items" in schema:
        out["items"] = _to_gemini_schema(schema["items"])
    return out


GEMINI_SCHEMA = _to_gemini_schema(RESPONSE_JSON_SCHEMA)


class GeminiProvider(Provider):
    provider_id = "gemini"

    def __init__(self, *, model: str | None = None, api_key: str | None = None,
                 endpoint: str | None = None, timeout: float = 120.0):
        self.model = model or os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL
        self._api_key = api_key or _env_api_key()
        self._endpoint = (endpoint or os.environ.get("GEMINI_ENDPOINT") or DEFAULT_ENDPOINT).rstrip("/")
        self._timeout = timeout

    def available(self) -> tuple[bool, str]:
        if not self._api_key:
            return False, "GEMINI_API_KEY is not set"
        if not self._endpoint.startswith("https://"):
            return False, f"refusing a non-HTTPS Gemini endpoint {self._endpoint!r}"
        return True, ""

    def _request(self, body: dict) -> dict:
        url = f"{self._endpoint}/models/{self.model}:generateContent"
        data = json.dumps(body).encode()
        last_error = ""
        for attempt in range(MAX_RETRIES + 1):
            req = urllib.request.Request(  # noqa: S310 — https scheme checked in available()
                url, data=data, method="POST",
                headers={"Content-Type": "application/json", "x-goog-api-key": self._api_key})
            try:
                with urllib.request.urlopen(req, timeout=self._timeout) as fh:  # noqa: S310
                    return json.loads(fh.read() or b"{}")
            except urllib.error.HTTPError as exc:
                detail = ""
                try:
                    detail = exc.read().decode("utf-8", "replace")[:300]
                except Exception:  # noqa: BLE001
                    pass
                last_error = f"gemini HTTP {exc.code}: {detail or exc.reason}"
                if exc.code in RETRY_STATUSES and attempt < MAX_RETRIES:
                    time.sleep(RETRY_BACKOFF_S * (attempt + 1))
                    continue
                raise ProviderError(last_error) from exc
            except ValueError as exc:
                # A malformed JSON body is not transient — fail immediately.
                raise ProviderError(f"gemini call failed: {exc}") from exc
            except (urllib.error.URLError, OSError) as exc:
                # Connection reset / DNS blip / remote disconnect: transient, retry.
                last_error = f"gemini connection failed: {exc}"
                if attempt < MAX_RETRIES:
                    time.sleep(RETRY_BACKOFF_S * (attempt + 1))
                    continue
                raise ProviderError(last_error) from exc
        raise ProviderError(last_error or "gemini request failed")

    def assess(self, system: str, user: str, *, max_tokens: int = 2000,
               response_schema: dict | None = None) -> RawReply:
        ok, why = self.available()
        if not ok:
            raise ProviderError(why)
        schema = _to_gemini_schema(response_schema) if response_schema else GEMINI_SCHEMA

        def body(with_schema: bool) -> dict:
            cfg = {"temperature": 0, "maxOutputTokens": max_tokens,
                   "responseMimeType": "application/json"}
            if with_schema:
                cfg["responseSchema"] = schema
            return {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": user}]}],
                "generationConfig": cfg,
            }

        try:
            payload = self._request(body(True))
        except ProviderError as exc:
            # A large/nested schema (the audit's array of findings) can exceed
            # Gemini's structured-decoding state limit with a 400. JSON mode with
            # no schema still returns JSON the pydantic guardrail then validates.
            msg = str(exc)
            if "400" in msg and ("too many states" in msg or "schema" in msg.lower()):
                payload = self._request(body(False))
            else:
                raise
        return RawReply(
            text=self._extract_text(payload),
            model=payload.get("modelVersion") or self.model,
            input_tokens=int((payload.get("usageMetadata") or {}).get("promptTokenCount") or 0),
            output_tokens=int((payload.get("usageMetadata") or {}).get("candidatesTokenCount") or 0),
        )

    @staticmethod
    def _extract_text(payload: dict) -> str:
        candidates = payload.get("candidates") or []
        if not candidates:
            return ""
        parts = (candidates[0].get("content") or {}).get("parts") or []
        return "".join(p.get("text", "") for p in parts)
