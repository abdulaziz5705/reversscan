import os

os.environ.setdefault("SECRET_KEY", "test-only-secret-key-not-for-anything-real-0123456789")

from .base import *  # noqa: E402,F401,F403
from .base import BASE_DIR  # noqa: E402

DEBUG = False
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
# The suite runs closed so the ownership and IDOR tests keep their meaning;
# tests/django/test_open_access.py overrides this to cover the open mode.
OPEN_ACCESS = False
ALLOW_PUBLIC_SECRET_REVEAL = False
# Disable throttling in the suite. The upload view applies its own UploadThrottle
# explicitly (not via the defaults), and its rate is cache-backed and accumulates
# across tests — so the suite's many uploads eventually trip a 429 unrelated to
# the test under way. The scopes must stay as keys (DRF KeyErrors on a missing
# scope); a None rate means "no throttle", which is what the suite wants.
REST_FRAMEWORK = {  # noqa: F405
    **REST_FRAMEWORK,  # noqa: F405
    "DEFAULT_THROTTLE_CLASSES": [],
    "DEFAULT_THROTTLE_RATES": {"anon": None, "user": None, "upload": None},
}
CELERY_TASK_ALWAYS_EAGER = True
CELERY_TASK_EAGER_PROPAGATES = True
VAR_DIR = BASE_DIR / "var" / "test"
ARTIFACT_ROOT = VAR_DIR / "artifacts"
WORKSPACE_ROOT = VAR_DIR / "workspaces"
REPORT_ROOT = VAR_DIR / "reports"
MEDIA_ROOT = REPORT_ROOT
STORAGES["staticfiles"] = {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}  # noqa: F405
