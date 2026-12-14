"""
Base settings shared by every environment.

Secrets and environment-specific values come from the environment (django-environ).
Nothing secret is defined here.
"""
from pathlib import Path

import environ

BASE_DIR = Path(__file__).resolve().parent.parent.parent

env = environ.Env(
    DEBUG=(bool, False),
    ALLOWED_HOSTS=(list, ["localhost", "127.0.0.1"]),
    MAX_UPLOAD_MB=(int, 20),
    JADX_TIMEOUT_SECONDS=(int, 600),
    JADX_HEAP_MB=(int, 2048),
    JADX_THREADS=(int, 2),
    AI_PROVIDER=(str, "null"),
)
environ.Env.read_env(BASE_DIR / ".env")

SECRET_KEY = env("SECRET_KEY")
DEBUG = env("DEBUG")
ALLOWED_HOSTS = env("ALLOWED_HOSTS")

# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------
DJANGO_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.humanize",
]
THIRD_PARTY_APPS = [
    "rest_framework",
    "rest_framework.authtoken",
    "drf_spectacular",
]
LOCAL_APPS = [
    "apkaudit.users",
    "apkaudit.projects",
    "apkaudit.scans",
    "apkaudit.findings",
    "apkaudit.ai",          # app label: ai_engine
    "apkaudit.reporting",
]
INSTALLED_APPS = DJANGO_APPS + THIRD_PARTY_APPS + LOCAL_APPS

AUTH_USER_MODEL = "users.User"

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Sets a per-response Content-Security-Policy with a nonce (apkaudit.security).
    "apkaudit.security.ContentSecurityPolicyMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "apkaudit.context_processors.access",
                "apkaudit.context_processors.csp",
            ],
        },
    },
]

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
# Railway and other PaaS hosts expose the database as a single DATABASE_URL.
# Compose stacks still use the discrete POSTGRES_* vars. Prefer the URL when set.
if env("DATABASE_URL", default=""):
    DATABASES = {"default": {**env.db_url("DATABASE_URL"), "CONN_MAX_AGE": 60}}
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": env("POSTGRES_DB", default="apkaudit"),
            "USER": env("POSTGRES_USER", default="apkaudit"),
            "PASSWORD": env("POSTGRES_PASSWORD", default=""),
            "HOST": env("POSTGRES_HOST", default="localhost"),
            "PORT": env("POSTGRES_PORT", default="5432"),
            "CONN_MAX_AGE": 60,
        }
    }
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "home"
LOGOUT_REDIRECT_URL = "home"

# Access policy — see apkaudit/access.py.
# Open by default: no account, no login; every analysis is public.
OPEN_ACCESS = env.bool("OPEN_ACCESS", default=True)
# Plaintext secret reveal stays off for anonymous visitors on an open site.
ALLOW_PUBLIC_SECRET_REVEAL = env.bool("ALLOW_PUBLIC_SECRET_REVEAL", default=False)

# ---------------------------------------------------------------------------
# I18N
# ---------------------------------------------------------------------------
# Uzbek, Latin script. Django ships compiled "uz" translations for its own text
# (dates, relative times, form errors, the admin), so nothing needs compiling.
# The interface's own words live in apkaudit/i18n/uz.py.
LANGUAGE_CODE = "uz"
LANGUAGES = [("uz", "Oʻzbekcha")]
TIME_ZONE = "Asia/Tashkent"
USE_I18N = True
USE_TZ = True

# ---------------------------------------------------------------------------
# Static / media
# ---------------------------------------------------------------------------
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

# Uploaded APKs live OUTSIDE anything that is served. They are never a MEDIA_URL
# resource; reports are the only downloadable artefacts.
VAR_DIR = Path(env("VAR_DIR", default=str(BASE_DIR / "var")))
ARTIFACT_ROOT = VAR_DIR / "artifacts"       # quarantined APKs, keyed by sha256
WORKSPACE_ROOT = VAR_DIR / "workspaces"     # per-scan extraction + jadx output
REPORT_ROOT = VAR_DIR / "reports"
MEDIA_ROOT = REPORT_ROOT
MEDIA_URL = ""  # intentionally empty: nothing under VAR_DIR is URL-addressable

MAX_UPLOAD_MB = env("MAX_UPLOAD_MB")
DATA_UPLOAD_MAX_MEMORY_SIZE = 2_621_440           # 2.5 MB of *form* data, APK streams to disk
FILE_UPLOAD_MAX_MEMORY_SIZE = 2_621_440
FILE_UPLOAD_PERMISSIONS = 0o640

# ---------------------------------------------------------------------------
# DRF / OpenAPI
# ---------------------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.TokenAuthentication",
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": ["apkaudit.access.OpenOrAuthenticated"],
    "DEFAULT_PAGINATION_CLASS": "apkaudit.scans.api.pagination.ScanPagination",
    "PAGE_SIZE": 50,
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    # Anonymous traffic is the normal case on an open instance, so it is
    # throttled per IP; signed-in users get their own bucket.
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {"anon": "300/hour", "user": "600/hour", "upload": "30/hour"},
}
SPECTACULAR_SETTINGS = {
    "TITLE": "AMAS — APK Security Auditor API",
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
}

# ---------------------------------------------------------------------------
# Celery
# ---------------------------------------------------------------------------
# Railway exposes Redis as REDIS_URL. Compose keeps the explicit broker/backend
# vars. Prefer REDIS_URL when it is set, and point broker and backend at the
# same server (two logical DBs on the same instance is a Compose quirk, not a
# requirement of Celery).
_redis_url = env("REDIS_URL", default="")
CELERY_BROKER_URL = env("CELERY_BROKER_URL", default=_redis_url or "redis://localhost:6379/0")
CELERY_RESULT_BACKEND = env("CELERY_RESULT_BACKEND", default=_redis_url or "redis://localhost:6379/1")
# Fallback: if no broker is reachable at all, run tasks in-process. The web
# request waits for the scan (~15 s on a small APK) instead of queueing it —
# fine for a demo, not fine for production.
CELERY_TASK_ALWAYS_EAGER = env.bool("CELERY_TASK_ALWAYS_EAGER", default=False)
CELERY_TASK_EAGER_PROPAGATES = CELERY_TASK_ALWAYS_EAGER
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TIMEZONE = TIME_ZONE
CELERY_TASK_ACKS_LATE = True
CELERY_TASK_REJECT_ON_WORKER_LOST = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_TRACK_STARTED = True
CELERY_RESULT_EXTENDED = True
CELERY_TASK_DEFAULT_QUEUE = "analysis"
CELERY_TASK_ROUTES = {
    "apkaudit.scans.tasks.triage_findings": {"queue": "ai"},
    "apkaudit.scans.tasks.ai_audit_scan": {"queue": "ai"},
}

# ---------------------------------------------------------------------------
# Analysis engine configuration (consumed by apkaudit.engines.config)
# ---------------------------------------------------------------------------
ANALYSIS = {
    "JADX_BIN": env("JADX_BIN", default="jadx"),
    "JADX_TIMEOUT_SECONDS": env("JADX_TIMEOUT_SECONDS"),
    "JADX_HEAP_MB": env("JADX_HEAP_MB"),
    "JADX_THREADS": env("JADX_THREADS"),
    # safe_zip budgets
    "MAX_ARCHIVE_ENTRIES": 50_000,
    "MAX_UNCOMPRESSED_MB": 2_048,
    "MAX_ENTRY_MB": 512,
    "MAX_COMPRESSION_RATIO": 200,
    # Per-engine wall-clock budgets in seconds, enforced cooperatively by
    # Engine.run. An engine over budget reports TIMED_OUT and keeps its partial
    # findings rather than hanging the scan. Scaled to each engine's real cost:
    # the manifest is parsed in milliseconds, the call graph is not.
    "ENGINE_TIME_LIMITS": {
        "E1_MANIFEST": 60,
        "E6_SIGNATURE": 60,
        "E5_SECRETS": 300,
        "E2_CODE_PATTERN": 300,
        "E4_CRYPTO": 300,
        "E3_PRIVACY_FLOW": 600,
    },
}
# ---------------------------------------------------------------------------
# AI triage (L3) — see apkaudit/ai/ and docs/ARCHITECTURE.md §6
# ---------------------------------------------------------------------------
# The provider the chain starts at. On failure it degrades anthropic|openai|
# gemini → ollama → null and records why; `null` means rules only, and the report
# renders complete without any AI section. Gemini (gemini-2.0-flash) needs only
# GEMINI_API_KEY and runs over the public internet, so it is the backend that
# works on a host where Ollama cannot run — read straight from os.environ by the
# provider: GEMINI_API_KEY, GEMINI_MODEL (default gemini-2.0-flash).
AI_PROVIDER = env("AI_PROVIDER")
AI_TRIAGE = {
    # Findings sent per scan, severity first and lowest rule-confidence first
    # within a severity: a HIGH the engine is unsure about is where a second
    # opinion is worth paying for.
    "MAX_FINDINGS": env.int("AI_MAX_FINDINGS", default=40),
    # Hard ceiling per scan. The run stops at it and reports PARTIAL rather than
    # quietly spending whatever a 400-finding APK happens to cost.
    "MAX_TOKENS": env.int("AI_MAX_TOKENS", default=120_000),
    "MAX_OUTPUT_TOKENS": env.int("AI_MAX_OUTPUT_TOKENS", default=1500),
    "MIN_SEVERITY": env("AI_MIN_SEVERITY", default="LOW"),
}

# ---------------------------------------------------------------------------
# Security headers (hardened further in production.py)
# ---------------------------------------------------------------------------
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "std": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"},
    },
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "std"}},
    "root": {"handlers": ["console"], "level": "INFO"},
    "loggers": {
        "apkaudit": {"level": "INFO"},
        "androguard": {"level": "WARNING"},
    },
}
