"""
Upload intake: stream to disk, hash, validate as an APK, store under ARTIFACT_ROOT.

Validation order is deliberate: size cap → ZIP structure/budgets (safe_zip) →
androguard manifest-only parse. Anything failing is rejected before a Scan exists.
"""
from __future__ import annotations

import hashlib
import logging
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apkaudit.engines.config import EngineConfig
from apkaudit.engines.unpack.apk_loader import LoaderError, load_apk_manifest_only
from apkaudit.engines.unpack.safe_zip import UnsafeArchiveError, inspect_archive

from ..models import Artifact, AuthorisationBasis, Project

log = logging.getLogger(__name__)


class IntakeError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class IntakeResult:
    artifact: Artifact
    created: bool
    archive_report: dict


def _engine_cfg() -> EngineConfig:
    return EngineConfig.from_mapping(settings.ANALYSIS)


def ingest_upload(
    *,
    user,
    uploaded_file,
    authorisation_basis: str,
    authorisation_note: str = "",
    project: Project | None = None,
) -> IntakeResult:
    if authorisation_basis not in AuthorisationBasis.values:
        raise IntakeError("NO_AUTHORISATION", "An authorisation basis is required.")

    # Extension gate, enforced here so both the web form and the API reject a
    # non-APK with a clear message before anything is written to disk. The real
    # security check is still the content inspection below (ZIP magic + manifest)
    # — a PDF renamed to .apk gets past this line and is caught there — but a
    # user who picked the wrong file deserves "this is not an APK", not a generic
    # archive error.
    name = (getattr(uploaded_file, "name", "") or "").lower()
    if not name.endswith((".apk", ".apks", ".xapk")):
        raise IntakeError("NOT_APK", "Only Android packages (.apk) can be uploaded.")

    max_bytes = int(settings.MAX_UPLOAD_MB) * 1024 * 1024
    if uploaded_file.size > max_bytes:
        raise IntakeError("TOO_LARGE", f"File exceeds the {settings.MAX_UPLOAD_MB} MB limit.")

    root: Path = settings.ARTIFACT_ROOT
    tmp_dir = root / "incoming"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    sha256 = hashlib.sha256()
    written = 0
    fd, tmp_path = tempfile.mkstemp(prefix="upload-", suffix=".apk", dir=tmp_dir)
    try:
        with os.fdopen(fd, "wb") as out:
            for chunk in uploaded_file.chunks(1024 * 1024):
                written += len(chunk)
                if written > max_bytes:
                    raise IntakeError("TOO_LARGE", "Upload grew past the size limit.")
                sha256.update(chunk)
                out.write(chunk)
        digest = sha256.hexdigest()

        with open(tmp_path, "rb") as fh:
            if fh.read(4) not in (b"PK\x03\x04", b"PK\x05\x06"):
                raise IntakeError("NOT_ZIP", "File is not a ZIP/APK archive.")

        try:
            report = inspect_archive(tmp_path, _engine_cfg().archive)
        except UnsafeArchiveError as exc:
            raise IntakeError(f"UNSAFE_ARCHIVE_{exc.code}", f"Rejected archive: {exc} (entry: {exc.entry})") from exc

        if "AndroidManifest.xml" not in report.names:
            raise IntakeError("NO_MANIFEST", "Archive has no AndroidManifest.xml — not an APK.")

        try:
            apk = load_apk_manifest_only(tmp_path)
        except LoaderError as exc:
            raise IntakeError("UNPARSEABLE", str(exc)) from exc

        final_rel = Path(digest[:2]) / f"{digest}.apk"
        final_abs = root / final_rel
        final_abs.parent.mkdir(parents=True, exist_ok=True)
        if not final_abs.exists():
            os.replace(tmp_path, final_abs)
            os.chmod(final_abs, 0o640)
        else:
            os.unlink(tmp_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    meta = {
        "package_name": apk.get_package() or "",
        "version_code": str(apk.get_androidversion_code() or ""),
        "version_name": str(apk.get_androidversion_name() or ""),
        "app_name": _safe(apk.get_app_name) or "",
        "min_sdk": _int(apk.get_min_sdk_version()),
        "target_sdk": _int(apk.get_target_sdk_version()),
    }

    with transaction.atomic():
        artifact, created = Artifact.objects.get_or_create(
            owner=user, sha256=digest,
            defaults={
                "size_bytes": written,
                "original_filename": os.path.basename(uploaded_file.name)[:255],
                "stored_relpath": str(final_rel).replace("\\", "/"),
                "authorisation_basis": authorisation_basis,
                "authorisation_note": authorisation_note[:500],
                "authorisation_attested_at": timezone.now(),
                "project": project,
                **meta,
            },
        )
        if not created and project and artifact.project_id is None:
            artifact.project = project
            artifact.save(update_fields=["project"])

    return IntakeResult(artifact=artifact, created=created, archive_report={
        "entry_count": report.entry_count,
        "total_uncompressed": report.total_uncompressed,
        "max_ratio": round(report.max_ratio, 1),
        "suspicious": report.suspicious[:50],
    })


def _safe(fn):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return None


def _int(v):
    try:
        return int(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None
