"""
Single adapter over androguard. Nothing else in the codebase imports androguard's
entry points directly, so a v5 migration touches this file only.

Pinned: androguard 4.1.4 (PyPI). The GitHub repository hosts an unreleased v5 whose
legacy `AnalyzeAPK` returns a different third value; we assert the shape at load time.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from androguard.core.analysis.analysis import Analysis
from androguard.core.apk import APK
from androguard.core.dex import DEX
from androguard.misc import AnalyzeAPK

log = logging.getLogger(__name__)


class LoaderError(Exception):
    pass


@dataclass
class LoadedApk:
    apk: APK
    dex: list[DEX]
    analysis: Analysis

    @property
    def has_dex(self) -> bool:
        return bool(self.dex)


def load_apk(path: str) -> LoadedApk:
    """
    Load an APK via androguard and assert the API shape we depend on.
    Raises LoaderError on any surprise so a silent mis-analysis is impossible.
    """
    try:
        result = AnalyzeAPK(path)
    except Exception as exc:  # noqa: BLE001
        raise LoaderError(f"androguard failed to parse APK: {exc.__class__.__name__}: {exc}") from exc

    if not (isinstance(result, tuple) and len(result) == 3):
        raise LoaderError(f"Unexpected AnalyzeAPK return shape: {type(result)!r}")
    apk, dex, analysis = result

    if not isinstance(apk, APK):
        raise LoaderError(f"AnalyzeAPK[0] is {type(apk)!r}, expected APK")
    if not isinstance(dex, list) or not all(isinstance(d, DEX) for d in dex):
        raise LoaderError("AnalyzeAPK[1] is not a list[DEX]")
    if not isinstance(analysis, Analysis):
        raise LoaderError(f"AnalyzeAPK[2] is {type(analysis)!r}, expected Analysis (androguard 4.x)")
    if not apk.is_valid_APK():
        raise LoaderError("androguard reports the file is not a valid APK")
    return LoadedApk(apk=apk, dex=dex, analysis=analysis)


def load_apk_manifest_only(path: str) -> APK:
    """Cheap load (no DEX parsing) for intake validation and metadata extraction."""
    try:
        apk = APK(path)
    except Exception as exc:  # noqa: BLE001
        raise LoaderError(f"androguard failed to parse APK: {exc.__class__.__name__}: {exc}") from exc
    if not apk.is_valid_APK():
        raise LoaderError("Not a valid APK (missing AndroidManifest.xml?)")
    return apk
