"""
Standalone command-line runner for the detection engines.

    python -m apkaudit.engines.cli app.apk
    python -m apkaudit.engines.cli app.apk --json results.json
    python -m apkaudit.engines.cli app.apk --engine E4_CRYPTO --min-severity HIGH

This exists for three reasons, in order of importance:

1. It proves the architectural claim that the engines carry no Django dependency.
   The claim is asserted by a test; this makes it usable, which is a stronger
   form of the same guarantee.
2. It is the harness the evaluation phase runs against a benchmark corpus — the
   engines have to be drivable without a database and a web server before
   precision and recall can be measured over thousands of APKs.
3. It makes the analyser usable in CI, where a web UI is not.

Exit status: 0 when nothing at or above the threshold was found, 1 when something
was, 2 on an error. That is the convention a CI job expects.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
from pathlib import Path

from .config import EngineConfig
from .context import build_context
from .enums import EngineStatus, Severity
from .registry import ENGINE_ORDER, ENGINES, all_rules
from .unpack.apk_loader import LoaderError
from .unpack.safe_zip import UnsafeArchiveError

SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_COLOURS = {
    "CRITICAL": "\033[1;97;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[1;33m",
    "LOW": "\033[1;36m", "INFO": "\033[1;90m",
}
_RESET = "\033[0m"


def _severity_at_least(value: str, floor: str) -> bool:
    return SEVERITY_ORDER.index(value) >= SEVERITY_ORDER.index(floor)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apkaudit",
        description="Static security analysis of an Android package.",
    )
    p.add_argument("apk", type=Path, help="path to the .apk file")
    p.add_argument("--engine", action="append", metavar="ID",
                   help=f"run only these engines (repeatable). Known: {', '.join(ENGINE_ORDER)}")
    p.add_argument("--json", type=Path, metavar="FILE",
                   help="write the full result as JSON (use - for stdout)")
    p.add_argument("--min-severity", default="LOW", choices=SEVERITY_ORDER,
                   help="hide findings below this severity, and ignore them for the exit status")
    p.add_argument("--decompile", action="store_true",
                   help="run JADX for readable evidence snippets (needs a JVM; slower)")
    p.add_argument("--workspace", type=Path, metavar="DIR",
                   help="where to extract (default: a temporary directory that is removed)")
    p.add_argument("--list-rules", action="store_true", help="print the rule catalogue and exit")
    p.add_argument("-q", "--quiet", action="store_true", help="only print findings")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("--no-colour", action="store_true", help="disable ANSI colour")
    return p


def _print_rules() -> int:
    rules = all_rules()
    by_engine: dict[str, list] = {}
    for eid in ENGINE_ORDER:
        for rid in ENGINES[eid].rules:
            by_engine.setdefault(eid, []).append(rid)
    for eid in ENGINE_ORDER:
        print(f"\n{eid}  ({ENGINES[eid].name})")
        for rid in sorted(by_engine.get(eid, [])):
            meta = rules[rid]
            masvs = ", ".join(meta.masvs) or "-"
            cwe = ", ".join(f"CWE-{c}" for c in meta.cwe) or "-"
            print(f"  {meta.default_severity.value:<8} {rid:<34} {meta.title}")
            print(f"  {'':<8} {'':<34} {masvs} | {cwe}")
    print(f"\n{len(rules)} rules across {len(ENGINE_ORDER)} engines.")
    return 0


def _make_output_utf8_safe() -> None:
    """
    Findings carry characters a legacy console cannot encode — the arrow in
    "DEVICE_ID → NETWORK", for one. On a Windows cp1252 console that raises
    UnicodeEncodeError mid-report and takes the whole run down, so the stream is
    switched to UTF-8 with replacement rather than left to fail.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # already detached, or not a real stream
            pass


def run(argv: list[str] | None = None) -> int:
    _make_output_utf8_safe()
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else (logging.ERROR if args.quiet else logging.INFO),
        format="%(levelname)s %(name)s %(message)s",
    )
    # androguard logs every parsed attribute through loguru; quieten it unless asked.
    if not args.verbose:
        try:
            from loguru import logger as _loguru
            _loguru.remove()
        except Exception as exc:  # noqa: BLE001 — loguru is androguard's, not ours
            logging.getLogger(__name__).debug("could not quieten loguru: %s", exc)

    if args.list_rules:
        return _print_rules()

    if not args.apk.is_file():
        print(f"error: {args.apk} is not a file", file=sys.stderr)
        return 2

    colour = (not args.no_colour) and sys.stdout.isatty()
    engine_ids = args.engine or ENGINE_ORDER
    unknown = [e for e in engine_ids if e not in ENGINES]
    if unknown:
        print(f"error: unknown engine(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    cfg = EngineConfig.from_mapping({
        "ENGINE_TIME_LIMITS": {"E1_MANIFEST": 60, "E6_SIGNATURE": 60, "E5_SECRETS": 300,
                               "E4_CRYPTO": 300, "E3_PRIVACY_FLOW": 600},
    })

    tmp = None
    workspace = args.workspace
    if workspace is None:
        tmp = tempfile.TemporaryDirectory(prefix="apkaudit-")
        workspace = Path(tmp.name)

    try:
        try:
            ctx = build_context(args.apk, workspace, cfg, decompile=args.decompile)
        except UnsafeArchiveError as exc:
            print(f"rejected: [{exc.code}] {exc}" + (f" (entry: {exc.entry})" if exc.entry else ""),
                  file=sys.stderr)
            return 2
        except LoaderError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if not args.quiet:
            m = ctx.metadata
            print(f"{m.app_name or m.package}  {m.package}  versionCode {m.version_code}")
            print(f"sha256 {m.sha256}")
            print(f"minSdk {m.min_sdk}  targetSdk {m.target_sdk}  "
                  f"{m.size_bytes / 1e6:.1f} MB  {len(ctx.dex_names)} dex")
            if ctx.flags:
                print("envelope: " + ", ".join(sorted(f.value for f in ctx.flags)))
            print()

        results = []
        for eid in engine_ids:
            res = ENGINES[eid]().run(ctx, cfg)
            results.append(res)
            if not args.quiet:
                mark = {EngineStatus.SUCCEEDED: "ok", EngineStatus.FAILED: "FAILED",
                        EngineStatus.SKIPPED: "skipped",
                        EngineStatus.TIMED_OUT: "TIMED OUT"}.get(res.status, res.status.value)
                print(f"  {eid:<18} {mark:<10} {res.duration_s:6.2f}s  "
                      f"{len(res.findings):3} findings"
                      + (f"  ({res.error.splitlines()[0][:60]})" if res.error else ""))

        findings = [f for r in results for f in r.findings
                    if _severity_at_least(f.severity.value, args.min_severity)]
        findings.sort(key=lambda f: (-f.severity.rank, -f.confidence.rank, f.rule_id))

        if not args.quiet:
            print()
        for f in findings:
            sev = f.severity.value
            tag = f"{_COLOURS[sev]} {sev} {_RESET}" if colour else f"[{sev}]"
            attribution = f.sdk_name or f.attribution.value
            print(f"{tag} {f.rule_id}  ({f.confidence.value}, {attribution})")
            print(f"      {f.title}")
            for ev in f.evidence[:2]:
                print(f"      - {ev.locator}")
                if ev.summary:
                    print(f"        {ev.summary}")

        counts = {s: sum(1 for f in findings if f.severity.value == s) for s in SEVERITY_ORDER}
        if not args.quiet:
            print("\n" + "  ".join(f"{s}: {counts[s]}" for s in reversed(SEVERITY_ORDER)))

        if args.json:
            payload = {
                "apk": str(args.apk),
                "metadata": ctx.metadata.to_dict(),
                "envelope_flags": sorted(f.value for f in ctx.flags),
                "archive": {"entries": ctx.archive.entry_count,
                            "uncompressed_bytes": ctx.archive.total_uncompressed},
                "engines": [r.to_dict() for r in results],
                "summary": counts,
            }
            text = json.dumps(payload, indent=2, default=str)
            if str(args.json) == "-":
                print(text)
            else:
                args.json.write_text(text, encoding="utf-8")
                if not args.quiet:
                    print(f"\nJSON written to {args.json}")

        actionable = [f for f in findings if f.severity != Severity.INFO]
        return 1 if actionable else 0
    finally:
        if tmp is not None:
            tmp.cleanup()


if __name__ == "__main__":
    sys.exit(run())
