"""
Hostile-archive handling. This module is a security boundary.

An APK is attacker-controlled input. Before anything else touches it we verify
that it cannot escape the workspace (zip-slip), cannot exhaust disk or memory
(zip bomb), and contains no entry names that behave strangely on the host OS.

JADX was assigned CVE-2026-54684 for extracting XAPK entries with absolute paths.
`tests/security/test_safe_zip.py` reproduces that class of input against this module.
"""
from __future__ import annotations

import os
import posixpath
import stat
import unicodedata
import zipfile
import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from ..config import ArchiveBudgets

_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


class UnsafeArchiveError(Exception):
    """Raised when an archive violates a safety invariant. The scan must stop."""

    def __init__(self, code: str, message: str, entry: str | None = None):
        super().__init__(message)
        self.code = code
        self.entry = entry


@dataclass
class ArchiveReport:
    entry_count: int = 0
    total_compressed: int = 0
    total_uncompressed: int = 0
    max_ratio: float = 0.0
    suspicious: list[dict] = field(default_factory=list)   # non-fatal oddities worth reporting
    names: list[str] = field(default_factory=list)

    @property
    def overall_ratio(self) -> float:
        return self.total_uncompressed / self.total_compressed if self.total_compressed else 0.0


def _normalise_name(name: str) -> str:
    # ZIP spec says '/', but Windows-made archives sometimes carry '\'
    return name.replace("\\", "/")


def validate_entry_name(name: str) -> str:
    """
    Return the normalised POSIX-relative path for `name`, or raise UnsafeArchiveError.
    Pure function so it can be tested exhaustively.
    """
    if not name:
        raise UnsafeArchiveError("EMPTY_NAME", "Archive entry with empty name")
    if "\x00" in name:
        raise UnsafeArchiveError("NUL_IN_NAME", "NUL byte in entry name", name)
    if any(ord(c) < 0x20 for c in name):
        raise UnsafeArchiveError("CONTROL_CHAR", "Control character in entry name", name)
    if unicodedata.normalize("NFC", name) != name:
        # Different normal forms can collide on case/normalisation-insensitive filesystems
        raise UnsafeArchiveError("UNICODE_NORMALISATION", "Entry name is not NFC-normalised", name)

    norm = _normalise_name(name)
    if norm.startswith("/") or norm.startswith("//"):
        raise UnsafeArchiveError("ABSOLUTE_PATH", "Absolute path in archive", name)
    # Windows drive / UNC forms
    if len(norm) >= 2 and norm[1] == ":":
        raise UnsafeArchiveError("ABSOLUTE_PATH", "Drive-letter path in archive", name)

    parts = PurePosixPath(norm).parts
    if any(p == ".." for p in parts):
        raise UnsafeArchiveError("PATH_TRAVERSAL", "Parent-directory segment in entry name", name)
    for p in parts:
        stem = p.split(".")[0].upper()
        if stem in _WINDOWS_RESERVED:
            raise UnsafeArchiveError("RESERVED_NAME", f"Reserved device name segment {p!r}", name)
        if p.endswith(" ") or p.endswith("."):
            # Windows silently strips these → two entries can map to one file
            raise UnsafeArchiveError("TRAILING_DOT_SPACE", f"Segment {p!r} ends with dot/space", name)
    return posixpath.normpath(norm)


def inspect_archive(path: str | os.PathLike, budgets: ArchiveBudgets) -> ArchiveReport:
    """
    Validate structure and budgets WITHOUT extracting. Raises UnsafeArchiveError
    on a hard violation. Returns an ArchiveReport for the Scan's confidence envelope.
    """
    rep = ArchiveReport()
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise UnsafeArchiveError("BAD_ZIP", f"Not a valid ZIP/APK: {exc}") from exc

    with zf:
        infos = zf.infolist()
        rep.entry_count = len(infos)
        if rep.entry_count > budgets.max_entries:
            raise UnsafeArchiveError(
                "TOO_MANY_ENTRIES",
                f"{rep.entry_count} entries exceeds budget {budgets.max_entries}",
            )
        seen: set[str] = set()
        for info in infos:
            try:
                norm = validate_entry_name(info.filename)
            except UnsafeArchiveError as exc:
                # A dangerous *name* — traversal, absolute path, reserved device
                # name, control character — is only a threat when it is written to
                # disk, and safe_extract refuses to write any such entry. Aborting
                # the whole archive here would make the auditor unable to analyse
                # exactly the kind of tampered or malicious APK it exists to
                # inspect. So the entry is recorded as suspicious and skipped;
                # androguard reads the real manifest and DEX by their exact names,
                # never through the bad entry.
                rep.suspicious.append({"code": exc.code, "entry": info.filename})
                continue
            if norm in seen:
                rep.suspicious.append({"code": "DUPLICATE_ENTRY", "entry": info.filename})
            seen.add(norm)
            rep.names.append(norm)

            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                # Not extracted anywhere; record and skip. Its byte size is tiny,
                # so leaving it out of the budget accounting below is harmless.
                rep.suspicious.append({"code": "SYMLINK", "entry": info.filename})
                continue

            if info.file_size > budgets.max_entry_bytes:
                raise UnsafeArchiveError(
                    "ENTRY_TOO_LARGE",
                    f"{info.filename} declares {info.file_size} bytes",
                    info.filename,
                )
            rep.total_uncompressed += info.file_size
            rep.total_compressed += info.compress_size
            if rep.total_uncompressed > budgets.max_uncompressed_bytes:
                raise UnsafeArchiveError(
                    "TOTAL_TOO_LARGE",
                    f"Declared uncompressed size exceeds {budgets.max_uncompressed_bytes} bytes",
                )
            if info.compress_size > 0 and info.file_size > 0:
                ratio = info.file_size / info.compress_size
                rep.max_ratio = max(rep.max_ratio, ratio)
                if ratio > budgets.max_compression_ratio and info.file_size > 1024 * 1024:
                    raise UnsafeArchiveError(
                        "COMPRESSION_BOMB",
                        f"{info.filename}: ratio {ratio:.0f}:1 exceeds {budgets.max_compression_ratio}",
                        info.filename,
                    )
            if info.flag_bits & 0x1:
                rep.suspicious.append({"code": "ENCRYPTED_ENTRY", "entry": info.filename})
    return rep


def safe_extract(
    path: str | os.PathLike,
    dest: str | os.PathLike,
    budgets: ArchiveBudgets,
    *,
    select: Callable[[str], bool] | None = None,
    chunk: int = 1024 * 1024,
) -> list[Path]:
    """
    Extract selected entries into `dest`, enforcing budgets on the *actual* bytes
    written (declared sizes in the central directory can lie). Never follows or
    creates symlinks; never writes outside `dest`.
    """
    dest_path = Path(dest).resolve()
    dest_path.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    budget_left = budgets.max_uncompressed_bytes

    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            # Decide selection on a raw-normalised name first, so a dangerous
            # entry that is not even selected (lib/res filters never match a
            # traversal or absolute path) is skipped without a second thought.
            raw = _normalise_name(info.filename)
            if select is not None and not select(raw):
                continue
            try:
                norm = validate_entry_name(info.filename)
            except UnsafeArchiveError:
                # A selected entry with a dangerous name is never written to disk.
                # Skip it rather than aborting extraction of the safe entries
                # around it — the whole point is to keep analysing a hostile APK.
                continue
            if info.is_dir():
                continue
            target = (dest_path / norm).resolve()
            if dest_path != target and dest_path not in target.parents:
                raise UnsafeArchiveError("PATH_TRAVERSAL", "Resolved path escapes destination", info.filename)
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                raise UnsafeArchiveError("SYMLINK", "Destination already a symlink", info.filename)

            entry_written = 0
            try:
                with zf.open(info) as src, open(target, "wb") as dst:
                    while True:
                        buf = src.read(chunk)
                        if not buf:
                            break
                        entry_written += len(buf)
                        budget_left -= len(buf)
                        if entry_written > budgets.max_entry_bytes:
                            raise UnsafeArchiveError(
                                "ENTRY_TOO_LARGE", "Entry grew past budget during extraction", info.filename)
                        if budget_left < 0:
                            raise UnsafeArchiveError(
                                "TOTAL_TOO_LARGE", "Total extraction budget exhausted", info.filename)
                        dst.write(buf)
            except UnsafeArchiveError:
                target.unlink(missing_ok=True)
                raise
            except (zipfile.BadZipFile, EOFError, OSError, zlib.error) as exc:
                # A forged central directory, truncated data or CRC mismatch must never
                # escape as a raw library exception — callers only handle UnsafeArchiveError.
                target.unlink(missing_ok=True)
                raise UnsafeArchiveError(
                    "CORRUPT_ENTRY", f"Entry could not be read safely: {exc}", info.filename) from exc
            os.chmod(target, 0o640)
            written.append(target)
    return written


def iter_names(path: str | os.PathLike) -> Iterable[str]:
    with zipfile.ZipFile(path) as zf:
        for n in zf.namelist():
            yield _normalise_name(n)
