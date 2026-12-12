"""
Hostile-archive tests. Each test is one row of the threat model in docs/ARCHITECTURE.md §11.
"""
import io
import struct
import zipfile

import pytest

from apkaudit.engines.config import ArchiveBudgets
from apkaudit.engines.unpack.safe_zip import (
    UnsafeArchiveError,
    inspect_archive,
    safe_extract,
    validate_entry_name,
)


def _zip(entries: dict[str, bytes], *, symlink: str | None = None, compresslevel=9) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=compresslevel) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.create_system = 3
            info.external_attr = (0o120777 << 16)          # S_IFLNK
            zf.writestr(info, b"/etc/passwd")
    return buf.getvalue()


@pytest.fixture
def budgets():
    return ArchiveBudgets(max_entries=100, max_uncompressed_bytes=10 * 1024 * 1024,
                          max_entry_bytes=5 * 1024 * 1024, max_compression_ratio=50)


# -- entry name validation ------------------------------------------------------

@pytest.mark.parametrize("name,code", [
    ("../../etc/passwd", "PATH_TRAVERSAL"),
    ("res/../../x", "PATH_TRAVERSAL"),
    ("/etc/passwd", "ABSOLUTE_PATH"),
    ("C:/Windows/system32/x", "ABSOLUTE_PATH"),
    ("res\\..\\..\\x", "PATH_TRAVERSAL"),            # backslash traversal (Windows-built archives)
    ("assets/CON", "RESERVED_NAME"),
    ("assets/nul.txt", "RESERVED_NAME"),
    ("assets/evil\x00.txt", "NUL_IN_NAME"),
    ("assets/evil\x07.txt", "CONTROL_CHAR"),
    ("assets/trailing. ", "TRAILING_DOT_SPACE"),
    ("", "EMPTY_NAME"),
])
def test_rejects_dangerous_entry_names(name, code):
    with pytest.raises(UnsafeArchiveError) as ei:
        validate_entry_name(name)
    assert ei.value.code == code


def test_rejects_non_nfc_names():
    name = "assets/caf\u0065\u0301.txt"   # 'e' + combining acute: NFD form
    with pytest.raises(UnsafeArchiveError) as ei:
        validate_entry_name(name)
    assert ei.value.code == "UNICODE_NORMALISATION"


@pytest.mark.parametrize("name", ["AndroidManifest.xml", "res/xml/nsc.xml", "lib/arm64-v8a/libfoo.so",
                                  "assets/data/ünïcödé.json", "META-INF/CERT.RSA"])
def test_accepts_normal_names(name):
    assert validate_entry_name(name)


# -- inspect_archive -----------------------------------------------------------
#
# A dangerous *name* (traversal, absolute path, symlink) no longer aborts the
# scan: it is recorded as suspicious and skipped, because such names are only a
# threat when written to disk — and safe_extract refuses to write them. Refusing
# the whole archive would stop the auditor analysing the tampered APKs it exists
# to inspect. Host-resource threats (zip bomb, entry count, total size) still
# hard-fail. See safe_zip.inspect_archive.

def _codes(rep):
    return {s["code"] for s in rep.suspicious}


def test_zip_slip_entry_is_noted_not_rejected(tmp_path, budgets):
    p = tmp_path / "slip.apk"
    p.write_bytes(_zip({"AndroidManifest.xml": b"x", "../../../tmp/pwned": b"evil"}))
    rep = inspect_archive(p, budgets)                      # does not raise
    assert "PATH_TRAVERSAL" in _codes(rep)
    assert "../../../tmp/pwned" not in rep.names           # not treated as a real entry
    assert "AndroidManifest.xml" in rep.names              # the real entry still readable


def test_absolute_path_like_cve_2026_54684_is_noted_not_rejected(tmp_path, budgets):
    p = tmp_path / "abs.apk"
    p.write_bytes(_zip({"AndroidManifest.xml": b"x", "/opt/jadx/plugins/evil.jar": b"evil"}))
    rep = inspect_archive(p, budgets)
    assert "ABSOLUTE_PATH" in _codes(rep)
    assert "AndroidManifest.xml" in rep.names


def test_real_world_disguised_entry_is_analysable(tmp_path, budgets):
    """
    The exact shape a real user hit: a leading-slash entry disguising a dex as a
    png. The archive must stay analysable, with the oddity recorded.
    """
    p = tmp_path / "weird.apk"
    p.write_bytes(_zip({"AndroidManifest.xml": b"m", "classes.dex": b"d",
                        "/AndroidManifest.xml/classes.dex.png": b"x"}))
    rep = inspect_archive(p, budgets)
    assert "ABSOLUTE_PATH" in _codes(rep)
    assert {"AndroidManifest.xml", "classes.dex"} <= set(rep.names)


def test_symlink_entry_is_noted_not_rejected(tmp_path, budgets):
    p = tmp_path / "link.apk"
    p.write_bytes(_zip({"AndroidManifest.xml": b"x"}, symlink="assets/link"))
    rep = inspect_archive(p, budgets)
    assert "SYMLINK" in _codes(rep)


def test_too_many_entries(tmp_path, budgets):
    p = tmp_path / "many.apk"
    p.write_bytes(_zip({f"assets/f{i}": b"x" for i in range(101)}))
    with pytest.raises(UnsafeArchiveError) as ei:
        inspect_archive(p, budgets)
    assert ei.value.code == "TOO_MANY_ENTRIES"


def test_compression_bomb_ratio(tmp_path, budgets):
    p = tmp_path / "bomb.apk"
    p.write_bytes(_zip({"AndroidManifest.xml": b"x", "assets/zeros": b"\x00" * (4 * 1024 * 1024)}))
    with pytest.raises(UnsafeArchiveError) as ei:
        inspect_archive(p, budgets)
    assert ei.value.code == "COMPRESSION_BOMB"


def test_declared_total_over_budget(tmp_path):
    tight = ArchiveBudgets(max_entries=100, max_uncompressed_bytes=1000, max_entry_bytes=1000, max_compression_ratio=1e9)
    p = tmp_path / "big.apk"
    p.write_bytes(_zip({"a": b"y" * 600, "b": b"y" * 600}, compresslevel=0))
    with pytest.raises(UnsafeArchiveError) as ei:
        inspect_archive(p, tight)
    assert ei.value.code == "TOTAL_TOO_LARGE"


def test_not_a_zip(tmp_path, budgets):
    p = tmp_path / "junk.apk"
    p.write_bytes(b"this is not a zip file at all")
    with pytest.raises(UnsafeArchiveError) as ei:
        inspect_archive(p, budgets)
    assert ei.value.code == "BAD_ZIP"


def test_clean_archive_reports_metrics(tmp_path, budgets):
    p = tmp_path / "ok.apk"
    p.write_bytes(_zip({"AndroidManifest.xml": b"m" * 100, "classes.dex": b"d" * 1000}))
    rep = inspect_archive(p, budgets)
    assert rep.entry_count == 2 and rep.total_uncompressed == 1100
    assert "AndroidManifest.xml" in rep.names and not rep.suspicious


# -- safe_extract --------------------------------------------------------------

def test_safe_extract_skips_a_dangerous_entry_without_aborting(tmp_path, budgets):
    """
    A selected entry with a traversal name is never written, and the safe entries
    around it still extract. The host is protected by not writing it, not by
    refusing the whole archive.
    """
    p = tmp_path / "mix.apk"
    p.write_bytes(_zip({"assets/good.txt": b"A", "assets/../../escape": b"evil",
                        "assets/also.txt": b"B"}))
    dest = tmp_path / "out"
    written = safe_extract(p, dest, budgets, select=lambda n: n.startswith("assets/"))
    rels = sorted(str(w.relative_to(dest)).replace("\\", "/") for w in written)
    assert rels == ["assets/also.txt", "assets/good.txt"]
    # nothing was written outside dest
    assert not (tmp_path / "escape").exists()


def test_safe_extract_writes_only_inside_dest(tmp_path, budgets):
    p = tmp_path / "ok.apk"
    p.write_bytes(_zip({"assets/a.txt": b"A", "res/raw/b.bin": b"B", "classes.dex": b"D"}))
    dest = tmp_path / "out"
    written = safe_extract(p, dest, budgets, select=lambda n: n.startswith("assets/") or n.startswith("res/"))
    rels = sorted(str(w.relative_to(dest)).replace("\\", "/") for w in written)
    assert rels == ["assets/a.txt", "res/raw/b.bin"]
    assert not (dest / "classes.dex").exists()


def test_forged_central_directory_raises_our_error_not_zipfiles(tmp_path):
    """
    A central directory that lies about an entry's size must surface as
    UnsafeArchiveError — callers only handle that type, so a raw zipfile.BadZipFile
    escaping here would crash a scan instead of rejecting the APK.
    """
    budgets = ArchiveBudgets(max_entries=10, max_uncompressed_bytes=1 << 20,
                             max_entry_bytes=1 << 20, max_compression_ratio=1e9)
    p = tmp_path / "lie.apk"
    raw = _zip({"assets/big": b"z" * 4096}, compresslevel=0)
    idx = raw.rfind(b"PK\x01\x02")
    raw = raw[:idx + 24] + struct.pack("<I", 10) + raw[idx + 28:]   # declare 10 bytes, store 4096
    p.write_bytes(raw)
    with pytest.raises(UnsafeArchiveError) as ei:
        safe_extract(p, tmp_path / "out", budgets)
    assert ei.value.code == "CORRUPT_ENTRY"
    assert not (tmp_path / "out" / "assets" / "big").exists()       # partial output cleaned up


def test_safe_extract_enforces_running_budget_on_real_bytes(tmp_path):
    """The budget is spent on bytes actually written, across entries."""
    budgets = ArchiveBudgets(max_entries=10, max_uncompressed_bytes=3000,
                             max_entry_bytes=4000, max_compression_ratio=1e9)
    p = tmp_path / "many.apk"
    p.write_bytes(_zip({f"assets/f{i}": b"q" * 1000 for i in range(5)}, compresslevel=0))
    with pytest.raises(UnsafeArchiveError) as ei:
        safe_extract(p, tmp_path / "out", budgets)
    assert ei.value.code == "TOTAL_TOO_LARGE"


def test_safe_extract_enforces_per_entry_budget(tmp_path):
    budgets = ArchiveBudgets(max_entries=10, max_uncompressed_bytes=1 << 20,
                             max_entry_bytes=1500, max_compression_ratio=1e9)
    p = tmp_path / "big.apk"
    p.write_bytes(_zip({"assets/one": b"q" * 4000}, compresslevel=0))
    with pytest.raises(UnsafeArchiveError) as ei:
        safe_extract(p, tmp_path / "out", budgets)
    assert ei.value.code == "ENTRY_TOO_LARGE"
    assert not (tmp_path / "out" / "assets" / "one").exists()
