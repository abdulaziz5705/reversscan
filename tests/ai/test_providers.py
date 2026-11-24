"""
The degradation chain.

"The best option that actually works" is only true if the fallback is tested:
configured provider → local Ollama → null, with the reason recorded. A missing
API key must produce a usable system, not a traceback.
"""
from __future__ import annotations

import pytest

from apkaudit.ai.providers import NullProvider, ProviderError, build_provider, provider_chain
from apkaudit.ai.providers.anthropic_provider import AnthropicProvider
from apkaudit.ai.providers.ollama_provider import OllamaProvider
from apkaudit.ai.triage import pick_provider


def test_an_unknown_provider_name_is_an_error_not_a_guess():
    with pytest.raises(ProviderError, match="unknown AI provider"):
        build_provider("gpt-but-local")


@pytest.mark.parametrize("name", ["null", "none", "off", "", "DISABLED"])
def test_off_switch_spellings_all_mean_null(name):
    assert isinstance(build_provider(name), NullProvider)


def test_the_chain_ends_in_null():
    chain = provider_chain("anthropic")
    assert [p.provider_id for p in chain] == ["anthropic", "ollama", "null"]


def test_a_null_configuration_does_not_reach_for_ollama():
    """Switching AI off must not then try a local model instead."""
    assert [p.provider_id for p in provider_chain("null")] == ["null"]


def test_anthropic_without_a_key_is_unavailable_with_a_readable_reason():
    ok, why = AnthropicProvider(api_key="").available()
    assert ok is False
    assert "ANTHROPIC_API_KEY" in why


def test_anthropic_without_a_key_never_calls_out():
    with pytest.raises(ProviderError, match="ANTHROPIC_API_KEY"):
        AnthropicProvider(api_key="").assess("system", "user")


def test_an_ollama_host_that_is_not_http_is_refused():
    """The host comes from the environment; a file:// or gopher:// host is not a server."""
    provider = OllamaProvider(host="file:///etc/passwd")
    ok, why = provider.available()
    assert ok is False and "non-HTTP" in why
    with pytest.raises(ProviderError):
        provider.assess("s", "u")


def test_a_dead_ollama_is_unavailable_rather_than_an_exception():
    ok, why = OllamaProvider(host="http://127.0.0.1:1").available()
    assert ok is False
    assert "ollama" in why


def test_pick_provider_falls_back_to_null_and_says_why(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:1")

    provider, reason = pick_provider("anthropic")

    assert provider.is_null
    assert "ANTHROPIC_API_KEY" in reason
    assert "ollama" in reason
