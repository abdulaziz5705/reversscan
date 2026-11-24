"""
The provider contract: one method, two prompts in, raw text out.

Validation is deliberately *not* here. Every provider returns the model's text
unparsed and `apkaudit.ai.guardrails.parse_response` validates it against the
schema, so a malformed answer fails the same way whichever backend produced it —
and a new provider cannot accidentally relax the schema.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


class ProviderError(RuntimeError):
    """The provider could not be used: no credentials, no package, no server, an API error."""


@dataclass(frozen=True)
class RawReply:
    text: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0


class Provider(ABC):
    provider_id: str = "base"
    #: Set by subclasses; recorded per finding so a report states which model judged it.
    model: str = ""
    #: True for the null provider, which is not an AI at all.
    is_null: bool = False

    @abstractmethod
    def available(self) -> tuple[bool, str]:
        """(usable, reason). Checked before a scan spends anything."""

    @abstractmethod
    def assess(self, system: str, user: str, *, max_tokens: int = 2000) -> RawReply:
        """Send one triage request. Raises ProviderError on any failure."""

    def __str__(self) -> str:
        return f"{self.provider_id}:{self.model}" if self.model else self.provider_id
