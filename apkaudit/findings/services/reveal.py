"""
Audited retrieval of a secret value.

E5 stores only a redacted preview, a SHA-256 and a locator, so the plaintext is
not in the database. When an analyst needs the real value — to rotate it, or to
decide whether it is live — it is read back from the stored artifact on demand and
the access is written to the audit log.

The digest is re-verified after extraction. If it does not match, the locator is
stale rather than the secret wrong, and that is reported instead of returning a
value that might belong to something else.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from django.conf import settings

from apkaudit.engines.config import EngineConfig
from apkaudit.engines.context import build_context
from apkaudit.engines.secrets import secret_digest
from apkaudit.engines.secrets.surfaces import iter_surfaces

log = logging.getLogger(__name__)


class RevealError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class RevealedSecret:
    value: str
    file: str
    offset: int
    length: int
    digest: str


def _locator(finding) -> dict:
    """The first evidence entry that carries a secret locator."""
    for ev in finding.evidence or []:
        d = ev.get("detail") or {}
        if {"file", "offset", "length", "secret_sha256"} <= d.keys():
            return d
    raise RevealError("NO_LOCATOR", "Bu topilmada maxfiy qiymat joylashuvi yoʻq.")


def reveal_secret(finding) -> RevealedSecret:
    """
    Re-read the secret from the artifact. Raises RevealError on any mismatch.
    Callers must write the AuditEvent — this function does not, so that the audit
    record is the caller's explicit responsibility rather than a side effect.
    """
    loc = _locator(finding)
    artifact = finding.scan.artifact
    path = artifact.path
    if not path.exists():
        raise RevealError("ARTIFACT_GONE", "Saqlangan APK fayli endi mavjud emas.")

    cfg = EngineConfig.from_mapping(settings.ANALYSIS)
    workspace = settings.WORKSPACE_ROOT / f"reveal-{finding.pk}"
    try:
        ctx = build_context(path, workspace, cfg, decompile=False)
    except Exception as exc:  # noqa: BLE001
        raise RevealError("REPARSE_FAILED", f"APK ni qayta ochib boʻlmadi: {exc}") from exc

    want_file, offset, length = loc["file"], int(loc["offset"]), int(loc["length"])
    for surface in iter_surfaces(ctx):
        if surface.path != want_file:
            continue
        value = surface.text[offset:offset + length]
        digest = secret_digest(value)
        if digest != loc["secret_sha256"]:
            raise RevealError(
                "DIGEST_MISMATCH",
                "Yozib olingan joydagi qiymat endi bu topilmaga mos kelmaydi (DIGEST_MISMATCH). "
                "Joylashuvlarni yangilash uchun tahlilni qayta ishga tushiring.",
            )
        return RevealedSecret(value=value, file=want_file, offset=offset, length=length, digest=digest)
    raise RevealError("SURFACE_GONE", f"{want_file} fayli endi paketda yoʻq.")
