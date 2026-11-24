"""
AnalysisContext — everything engines read. Built once per scan, then treated as
read-only. Expensive derived structures (call graph, decompiled snippets) are lazy.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

from .config import EngineConfig
from .enums import EnvelopeFlag
from .unpack.apk_loader import LoadedApk, load_apk
from .unpack.jadx_runner import JadxResult, run_jadx, source_path_for_class
from .unpack.safe_zip import ArchiveReport, inspect_archive

log = logging.getLogger(__name__)

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def axml_attr(elem, name: str, default: str | None = None) -> str | None:
    """Read an android: namespaced attribute, falling back to un-namespaced."""
    v = elem.get(f"{{{ANDROID_NS}}}{name}")
    if v is None:
        v = elem.get(name)
    return default if v is None else v


def as_bool(value: str | None) -> bool | None:
    if value is None:
        return None
    return str(value).strip().lower() in {"true", "1"}


@dataclass
class ApkMetadata:
    package: str = ""
    version_code: str | None = None
    version_name: str | None = None
    app_name: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    max_sdk: int | None = None
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    size_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def hash_file(path: Path) -> tuple[str, str, str]:
    h256, h1, hmd5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()  # noqa: S324 — identifiers, not security
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h256.update(chunk)
            h1.update(chunk)
            hmd5.update(chunk)
    return h256.hexdigest(), h1.hexdigest(), hmd5.hexdigest()


def _int_or_none(v) -> int | None:
    try:
        return int(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


@dataclass
class AnalysisContext:
    apk_path: Path
    workspace: Path
    cfg: EngineConfig
    loaded: LoadedApk
    archive: ArchiveReport
    metadata: ApkMetadata
    jadx: JadxResult | None = None
    flags: set[EnvelopeFlag] = field(default_factory=set)

    # ---- convenience accessors -------------------------------------------------
    @property
    def apk(self):
        return self.loaded.apk

    @property
    def analysis(self):
        return self.loaded.analysis

    @property
    def dex(self):
        return self.loaded.dex

    @property
    def has_dex(self) -> bool:
        return self.loaded.has_dex

    @property
    def jadx_dir(self) -> Path | None:
        return self.jadx.out_dir if (self.jadx and self.jadx.usable) else None

    @cached_property
    def manifest(self):
        return self.apk.get_android_manifest_xml()

    @cached_property
    def native_libs(self) -> list[str]:
        return [n for n in self.archive.names if n.startswith("lib/") and n.endswith(".so")]

    @cached_property
    def dex_names(self) -> list[str]:
        return [n for n in self.archive.names if re.fullmatch(r"classes\d*\.dex", n)]

    @cached_property
    def call_graph(self):
        """networkx DiGraph over MethodAnalysis nodes. Expensive; computed on demand."""
        return self.analysis.get_call_graph()

    def source_snippet(self, class_name: str, method_name: str | None = None, context: int = 6) -> str | None:
        """
        Best-effort human-readable Java for a class/method from the JADX output.
        Returns None when decompilation is unavailable — callers must cope.
        """
        if self.jadx_dir is None:
            return None
        path = source_path_for_class(self.jadx_dir, class_name)
        if path is None:
            return None
        try:
            text = path.read_text("utf-8", errors="replace")
        except OSError:
            return None
        if not method_name:
            return "\n".join(text.splitlines()[: context * 4])
        lines = text.splitlines()
        pat = re.compile(rf"\b{re.escape(method_name)}\s*\(")
        for i, line in enumerate(lines):
            if not pat.search(line):
                continue
            opens_block = "{" in line or (i + 1 < len(lines) and "{" in lines[i + 1])
            if opens_block:
                lo, hi = max(0, i - 1), min(len(lines), i + context * 3)
                return "\n".join(f"{n + 1:5d}  {lines[n]}" for n in range(lo, hi))
        return None


def build_context(
    apk_path: str | Path,
    workspace: str | Path,
    cfg: EngineConfig,
    *,
    decompile: bool = True,
) -> AnalysisContext:
    """
    The one place a scan turns bytes into an AnalysisContext.
    Order matters: archive safety first, then androguard, then (optionally) JADX.
    """
    apk_path = Path(apk_path)
    workspace = Path(workspace)
    workspace.mkdir(parents=True, exist_ok=True)

    archive = inspect_archive(apk_path, cfg.archive)          # raises UnsafeArchiveError
    loaded = load_apk(str(apk_path))                          # raises LoaderError

    sha256, sha1, md5 = hash_file(apk_path)
    apk = loaded.apk
    meta = ApkMetadata(
        package=apk.get_package() or "",
        version_code=apk.get_androidversion_code(),
        version_name=apk.get_androidversion_name(),
        app_name=_safe(apk.get_app_name),
        min_sdk=_int_or_none(apk.get_min_sdk_version()),
        target_sdk=_int_or_none(apk.get_target_sdk_version()),
        max_sdk=_int_or_none(apk.get_max_sdk_version()),
        sha256=sha256, sha1=sha1, md5=md5,
        size_bytes=apk_path.stat().st_size,
    )

    ctx = AnalysisContext(
        apk_path=apk_path, workspace=workspace, cfg=cfg,
        loaded=loaded, archive=archive, metadata=meta,
    )

    if not loaded.has_dex:
        ctx.flags.add(EnvelopeFlag.NO_DEX)
    elif len(ctx.dex_names) > 1:
        ctx.flags.add(EnvelopeFlag.MULTIDEX)
    if ctx.native_libs:
        ctx.flags.add(EnvelopeFlag.NATIVE_CODE_PRESENT)

    if decompile and loaded.has_dex:
        ctx.jadx = run_jadx(apk_path, workspace / "jadx", cfg)
        if ctx.jadx.status == "skipped":
            ctx.flags.add(EnvelopeFlag.DECOMPILATION_SKIPPED)
        elif ctx.jadx.status in {"failed", "timeout"}:
            ctx.flags.add(EnvelopeFlag.DECOMPILATION_FAILED)
        elif ctx.jadx.status == "partial":
            ctx.flags.add(EnvelopeFlag.DECOMPILATION_PARTIAL)
    elif decompile:
        ctx.flags.add(EnvelopeFlag.DECOMPILATION_SKIPPED)
    return ctx


def _safe(fn, default=None):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return default
