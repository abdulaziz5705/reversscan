from functools import lru_cache
from pathlib import Path

from django.conf import settings

from apkaudit.access import open_access


@lru_cache(maxsize=1)
def _asset_version_cached(mtime: int) -> str:
    return str(mtime)


def _asset_version() -> str:
    """
    A cache-busting token for the stylesheet.

    In production the manifest storage already puts a content hash in the file
    name. In development it does not, and browsers cache a stylesheet served with
    only a Last-Modified header heuristically — so a redesigned page rendered with
    the previous CSS. The file's modification time changes whenever it is saved.
    """
    try:
        path = Path(settings.BASE_DIR) / "static" / "css" / "app.css"
        return _asset_version_cached(int(path.stat().st_mtime))
    except OSError:
        return "0"


def access(request):
    """Lets templates hide sign-in controls on an open instance."""
    return {"open_access": open_access(), "asset_version": _asset_version()}


def csp(request):
    """
    The per-response CSP nonce, for the app's own inline <script> tags.

    Set by ContentSecurityPolicyMiddleware in the request phase; empty if the
    middleware is not installed, so templates render without error either way.
    """
    return {"csp_nonce": getattr(request, "csp_nonce", "")}
