"""
Generate the rule catalogue document from the registry.

`docs/RULES.md` is generated, not hand-written, for one reason: a hand-written
catalogue drifts the moment a rule is added, and a security tool whose
documentation lies about what it checks is worse than one with none. The
generator reads the same `RuleMeta` objects the engines emit and the reports
render, so the document is the rules, by construction.

A test regenerates this and compares it against the committed file, so adding a
rule without updating the catalogue fails CI rather than shipping a stale doc.

Pure Python: the registry imports only the engines, never Django, so this runs
as `python -m apkaudit.standards.rules_doc`.
"""
from __future__ import annotations

import sys
from pathlib import Path

from apkaudit.engines.registry import ENGINE_ORDER, ENGINES

DOC_PATH = Path(__file__).resolve().parents[2] / "docs" / "RULES.md"

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _mastg_cell(meta) -> str:
    bits = []
    if meta.masvs:
        bits.append(" ".join(meta.masvs))
    if meta.maswe:
        bits.append(" ".join(meta.maswe))
    if meta.cwe:
        bits.append(" ".join(f"CWE-{c}" for c in meta.cwe))
    if meta.mastg:
        bits.append(" ".join(meta.mastg))
    return "; ".join(bits) or "—"


def render_rules_markdown() -> str:
    lines: list[str] = []
    rule_total = sum(len(ENGINES[e].rules) for e in ENGINE_ORDER)
    lines.append("# Rule catalogue")
    lines.append("")
    lines.append(
        f"**Generated** from the engine registry by `python -m apkaudit.standards.rules_doc`. "
        f"Do not edit by hand — `tests/engines/test_rules_doc.py` fails if this file drifts from "
        f"the registry. {rule_total} rules across {len(ENGINE_ORDER)} engines.")
    lines.append("")
    lines.append(
        "Every rule carries its standards mapping (OWASP MASVS 2.1.0 control, MASWE weakness, "
        "CWE, and the MASTG test it partially covers where one applies). Severity is the rule's "
        "default; a finding may carry a different severity when the evidence warrants it, and a "
        "separate confidence states how strong the static evidence is.")
    lines.append("")

    for engine_id in ENGINE_ORDER:
        engine = ENGINES[engine_id]
        rules = engine.rules
        lines.append(f"## {engine_id} — {engine.name}")
        lines.append("")
        decompiled = getattr(engine, "requires_decompiled", False)
        needs_dex = getattr(engine, "requires_dex", False)
        reqs = []
        if needs_dex:
            reqs.append("requires DEX")
        if decompiled:
            reqs.append("requires decompiled sources")
        if reqs:
            lines.append(f"*{', '.join(reqs)}.*")
            lines.append("")
        lines.append("| Rule | Title | Severity | Standards |")
        lines.append("|---|---|---|---|")
        for rid in sorted(rules, key=lambda r: (_SEVERITY_ORDER.get(rules[r].default_severity.value, 9), r)):
            meta = rules[rid]
            title = meta.title.replace("|", "\\|")
            lines.append(f"| `{rid}` | {title} | {meta.default_severity.value} | {_mastg_cell(meta)} |")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    content = render_rules_markdown()
    if "--check" in argv:
        current = DOC_PATH.read_text(encoding="utf-8") if DOC_PATH.exists() else ""
        if current != content:
            sys.stderr.write("docs/RULES.md is out of date; run python -m apkaudit.standards.rules_doc\n")
            return 1
        return 0
    DOC_PATH.parent.mkdir(parents=True, exist_ok=True)
    DOC_PATH.write_text(content, encoding="utf-8")
    sys.stdout.write(f"wrote {DOC_PATH}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
