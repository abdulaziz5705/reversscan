"""Engine and rule registry — the one list the orchestrator, UI and reports consult."""
from __future__ import annotations

from .base import Engine, RuleMeta
from .crypto import CryptoEngine
from .manifest import ManifestEngine
from .privacyflow import PrivacyFlowEngine
from .secrets import SecretsEngine
from .signature import SignatureEngine

ENGINES: dict[str, type[Engine]] = {
    ManifestEngine.engine_id: ManifestEngine,
    SignatureEngine.engine_id: SignatureEngine,
    SecretsEngine.engine_id: SecretsEngine,
    CryptoEngine.engine_id: CryptoEngine,
    PrivacyFlowEngine.engine_id: PrivacyFlowEngine,
}

# Ordered for the UI; cheap engines first so progress is visible early, and the
# call-graph-heavy privacy engine last.
ENGINE_ORDER: list[str] = [
    ManifestEngine.engine_id,
    SignatureEngine.engine_id,
    SecretsEngine.engine_id,
    CryptoEngine.engine_id,
    PrivacyFlowEngine.engine_id,
]


def all_rules() -> dict[str, RuleMeta]:
    rules: dict[str, RuleMeta] = {}
    for eng in ENGINES.values():
        rules.update(eng.rules)
    return rules


def rule(rule_id: str) -> RuleMeta | None:
    return all_rules().get(rule_id)


def engine_for_rule(rule_id: str) -> str | None:
    for eid, eng in ENGINES.items():
        if rule_id in eng.rules:
            return eid
    return None
