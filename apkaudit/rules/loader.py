"""
Loading and validating the rule packs.

Two things worth stating. First, the packs are loaded once per process and
validated every time: an invalid pack raises at load, so a malformed rule can
never reach a scan as a rule that quietly matches nothing. Second, `pack_digest`
exists so a scan can record *which* rules produced it — a report that says
"rule pack 2026.11.1" is only reproducible if that version string is pinned to
the bytes it names.
"""
from __future__ import annotations

import hashlib
import logging
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import ValidationError

from ..engines.base import RuleMeta
from ..engines.enums import Severity
from .schema import Rule, RulePack

log = logging.getLogger(__name__)

PACKS_DIR = Path(__file__).parent / "packs"


class RulePackError(ValueError):
    """A pack did not load: bad YAML, or a rule that fails the schema."""


def _load_one(path: Path) -> RulePack:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise RulePackError(f"{path.name}: invalid YAML: {exc}") from exc
    except OSError as exc:
        raise RulePackError(f"{path.name}: cannot be read: {exc}") from exc
    if not isinstance(raw, dict):
        raise RulePackError(f"{path.name}: expected a mapping at the top level")
    try:
        return RulePack.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise RulePackError(f"{path.name}: {where}: {first['msg']}") from exc


@lru_cache(maxsize=1)
def load_packs(directory: str | None = None) -> tuple[RulePack, ...]:
    """Every pack in the packs directory, in a stable order."""
    base = Path(directory) if directory else PACKS_DIR
    packs = [_load_one(p) for p in sorted(base.glob("*.yaml"))]
    ids = {}
    for pack in packs:
        for rule in pack.rules:
            if rule.id in ids:
                raise RulePackError(
                    f"rule id {rule.id!r} appears in both {ids[rule.id]!r} and {pack.pack!r}")
            ids[rule.id] = pack.pack
    log.debug("loaded %d rule packs, %d rules", len(packs), len(ids))
    return tuple(packs)


@lru_cache(maxsize=1)
def all_pattern_rules() -> dict[str, Rule]:
    """Every declarative rule, by id."""
    return {rule.id: rule for pack in load_packs() for rule in pack.rules}


@lru_cache(maxsize=1)
def pack_digest() -> str:
    """
    A digest over the pack files.

    Recorded on the scan, so "rule pack 2026.11.1" means a specific set of bytes
    rather than a version string somebody forgot to bump.
    """
    h = hashlib.sha256()
    for path in sorted(PACKS_DIR.glob("*.yaml")):
        h.update(path.name.encode())
        h.update(path.read_bytes())
    return h.hexdigest()[:16]


def as_rule_meta(rule: Rule) -> RuleMeta:
    """
    A declarative rule in the shape every other engine uses.

    This is the whole point of the loader: downstream — correlation, the
    standards mapping, the report, the AI payload, the i18n catalogue — nothing
    knows or cares that this rule came from YAML rather than from Python.
    """
    return RuleMeta(
        rule_id=rule.id,
        title=rule.title,
        description=rule.description,
        remediation=rule.remediation,
        default_severity=Severity(rule.severity),
        masvs=tuple(rule.masvs),
        maswe=tuple(rule.maswe),
        cwe=tuple(rule.cwe),
        mastg=tuple(rule.mastg),
        references=tuple(rule.references),
    )


@lru_cache(maxsize=1)
def pattern_rule_meta() -> dict[str, RuleMeta]:
    return {rule_id: as_rule_meta(rule) for rule_id, rule in all_pattern_rules().items()}
