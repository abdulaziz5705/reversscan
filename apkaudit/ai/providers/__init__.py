"""
Provider selection and the degradation chain.

`AI_PROVIDER` picks the first choice. If it cannot be reached — no key, no
package, no server, an HTTP error — the chain falls back to a local Ollama and
then to the null provider, and the reason is recorded on the triage run so the
report can say the analysis ran without AI rather than pretend it did.
"""
from __future__ import annotations

import logging

from .base import Provider, ProviderError, RawReply
from .null import NullProvider

log = logging.getLogger(__name__)

__all__ = ["Provider", "ProviderError", "RawReply", "NullProvider", "build_provider", "provider_chain"]


def build_provider(name: str, **kwargs) -> Provider:
    """One provider by name. Raises ProviderError for an unknown name."""
    key = (name or "null").strip().lower()
    if key in {"null", "none", "off", "disabled", ""}:
        return NullProvider()
    if key == "anthropic":
        from .anthropic_provider import AnthropicProvider
        return AnthropicProvider(**kwargs)
    if key == "openai":
        from .openai_provider import OpenAIProvider
        return OpenAIProvider(**kwargs)
    if key == "ollama":
        from .ollama_provider import OllamaProvider
        return OllamaProvider(**kwargs)
    if key == "gemini":
        from .gemini_provider import GeminiProvider
        return GeminiProvider(**kwargs)
    raise ProviderError(f"unknown AI provider {name!r}")


def provider_chain(name: str, **kwargs) -> list[Provider]:
    """
    The providers to try in order: the configured one, a local Ollama, then null.

    Ollama is in the chain because it needs no API key and no internet, which is
    what makes a defence demo survive a dead network. Null is last so the chain
    always terminates in something that works.
    """
    chain: list[Provider] = []
    try:
        first = build_provider(name, **kwargs)
    except ProviderError as exc:
        log.warning("AI provider %r unavailable: %s", name, exc)
        first = None
    if first is not None:
        chain.append(first)
    if (name or "").strip().lower() not in {"ollama", "null", "none", "off", "disabled", ""}:
        try:
            chain.append(build_provider("ollama", **kwargs))
        except ProviderError:
            pass
    # Null terminates the chain — unless the configuration already is null, in
    # which case it is the chain and appending it again would just repeat it.
    if not chain or not chain[-1].is_null:
        chain.append(NullProvider())
    return chain
