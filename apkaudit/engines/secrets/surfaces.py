"""
Where E5 looks for secrets, and how each surface becomes searchable text.

Budgets matter: an APK can carry hundreds of megabytes of assets, and this engine
must stay bounded regardless of input.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass

log = logging.getLogger(__name__)

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FILES = 3000
PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{8,}")

TEXTUAL_SUFFIXES = (
    ".json", ".xml", ".txt", ".properties", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".env",
    ".js", ".ts", ".html", ".htm", ".css", ".csv", ".md", ".sql", ".graphql", ".plist",
    ".pem", ".key", ".crt", ".cer", ".p12", ".jks", ".keystore", ".gradle", ".pro", ".cfg",
)
BINARY_STRING_SUFFIXES = (".so", ".bin", ".dat", ".db", ".sqlite", ".realm")
SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg", ".ttf", ".otf", ".woff",
    ".woff2", ".mp3", ".mp4", ".wav", ".ogg", ".aac", ".webm", ".zip", ".gz", ".jar", ".dex",
)


@dataclass
class Surface:
    """A named blob of text to search, with a stable locator for evidence."""
    kind: str          # "resource" | "asset" | "manifest" | "native" | "dex_strings" | "arsc"
    path: str          # locator inside the APK, or a synthetic name
    text: str

    @property
    def locator(self) -> str:
        return f"{self.path}"


def _decode(raw: bytes) -> str | None:
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            text = raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
        printable = sum(1 for c in text[:4000] if c.isprintable() or c in "\r\n\t")
        if printable / max(1, len(text[:4000])) > 0.85:
            return text
    return None


def _native_strings(raw: bytes, cap: int = 20000) -> str:
    runs = [m.group(0).decode("ascii", "ignore") for m in PRINTABLE_RUN_RE.finditer(raw)]
    return "\n".join(runs[:cap])


def iter_surfaces(ctx) -> Iterator[Surface]:
    """
    Yield every searchable surface of the APK, cheapest first, within budget.
    Never raises: a surface that cannot be read is logged and skipped, because a
    single malformed asset must not fail the engine.
    """
    yield from _manifest_surface(ctx)
    yield from _arsc_surface(ctx)
    yield from _file_surfaces(ctx)
    yield from _dex_string_surface(ctx)


def _manifest_surface(ctx) -> Iterator[Surface]:
    """meta-data values in the manifest are a classic hiding place for API keys."""
    try:
        from lxml import etree
        xml = etree.tostring(ctx.manifest, encoding="unicode")
    except Exception as exc:  # noqa: BLE001
        log.debug("manifest surface unavailable: %s", exc)
        return
    yield Surface(kind="manifest", path="AndroidManifest.xml", text=xml)


def _arsc_surface(ctx) -> Iterator[Surface]:
    """
    All string resources, via androguard's ARSC parser. This covers
    res/values/strings.xml after it has been compiled into resources.arsc, which
    is where most hardcoded Android keys actually live.
    """
    try:
        arsc = ctx.apk.get_android_resources()
        if arsc is None:
            return
        raw = arsc.get_strings_resources()
    except Exception as exc:  # noqa: BLE001
        log.debug("ARSC string resources unavailable: %s", exc)
        return
    text = _decode(raw) if isinstance(raw, bytes) else (raw if isinstance(raw, str) else None)
    if text:
        yield Surface(kind="arsc", path="resources.arsc (string resources)", text=text)


def _file_surfaces(ctx) -> Iterator[Surface]:
    total = 0
    files = 0
    for name in ctx.archive.names:
        if files >= MAX_FILES or total >= MAX_TOTAL_BYTES:
            log.info("E5 surface budget reached (%d files, %d bytes)", files, total)
            return
        lower = name.lower()
        if lower.endswith(SKIP_SUFFIXES):
            continue
        is_text = lower.endswith(TEXTUAL_SUFFIXES)
        is_binary = lower.endswith(BINARY_STRING_SUFFIXES)
        # Unknown-extension files under assets/ and res/raw/ are worth a look
        interesting_dir = lower.startswith(("assets/", "res/raw/"))
        if not (is_text or is_binary or interesting_dir):
            continue
        try:
            raw = ctx.apk.get_file(name)
        except Exception as exc:  # noqa: BLE001
            log.debug("cannot read %s: %s", name, exc)
            continue
        if raw is None or len(raw) > MAX_FILE_BYTES:
            continue
        total += len(raw)
        files += 1
        if is_binary:
            text = _native_strings(raw)
            kind = "native"
        else:
            text = _decode(raw)
            kind = "asset" if lower.startswith("assets/") else "resource"
            if text is None:
                text = _native_strings(raw)
                kind = "native"
        if text:
            yield Surface(kind=kind, path=name, text=text)


def _dex_string_surface(ctx) -> Iterator[Surface]:
    """
    The DEX string pool. Hardcoded credentials in Java/Kotlin source end up here,
    which makes this the highest-value surface on a real APK.
    """
    if not ctx.has_dex:
        return
    collected: list[str] = []
    try:
        for dex in ctx.dex:
            for s in dex.get_strings():
                value = s.decode("utf-8", "replace") if isinstance(s, (bytes, bytearray)) else str(s)
                if 8 <= len(value) <= 512:
                    collected.append(value)
                if len(collected) >= 200_000:
                    break
    except Exception as exc:  # noqa: BLE001
        log.debug("DEX string pool unavailable: %s", exc)
    if collected:
        yield Surface(kind="dex_strings", path="classes.dex (string pool)", text="\n".join(collected))
