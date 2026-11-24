"""No AI. The report renders without the triage sections — that is the point."""
from __future__ import annotations

from .base import Provider, ProviderError, RawReply


class NullProvider(Provider):
    provider_id = "null"
    model = ""
    is_null = True

    def available(self) -> tuple[bool, str]:
        return False, "AI triage is switched off (AI_PROVIDER=null)"

    def assess(self, system: str, user: str, *, max_tokens: int = 2000) -> RawReply:
        raise ProviderError("the null provider never assesses anything")
