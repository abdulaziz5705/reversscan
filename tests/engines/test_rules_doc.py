"""
The generated rule catalogue must match the registry.

`docs/RULES.md` is generated from the engine registry. A security tool whose
documentation lists rules it does not run, or omits rules it does, is worse than
one with no catalogue — so adding or changing a rule without regenerating the
doc fails here rather than shipping a stale claim about what is checked.
"""
from pathlib import Path

from apkaudit.standards.rules_doc import DOC_PATH, render_rules_markdown


def test_rules_doc_is_in_sync_with_the_registry():
    assert DOC_PATH.exists(), "docs/RULES.md is missing — run python -m apkaudit.standards.rules_doc"
    current = DOC_PATH.read_text(encoding="utf-8")
    expected = render_rules_markdown()
    assert current == expected, (
        "docs/RULES.md is out of date with the engine registry. "
        "Regenerate it: python -m apkaudit.standards.rules_doc")


def test_every_engine_and_rule_appears_in_the_catalogue():
    from apkaudit.engines.registry import ENGINE_ORDER, all_rules

    doc = render_rules_markdown()
    for engine_id in ENGINE_ORDER:
        assert engine_id in doc, f"{engine_id} missing from the catalogue"
    for rule_id in all_rules():
        assert f"`{rule_id}`" in doc, f"{rule_id} missing from the catalogue"


def test_the_doc_path_is_the_repository_docs_file():
    assert DOC_PATH.name == "RULES.md"
    assert DOC_PATH.parent.name == "docs"
    assert Path(DOC_PATH).is_absolute()
