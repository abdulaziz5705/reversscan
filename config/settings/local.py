from .base import *  # noqa: F401,F403
from .base import env

DEBUG = env("DEBUG", default=True)
ALLOWED_HOSTS = ["*"]
INTERNAL_IPS = ["127.0.0.1"]

# Dev mail to console
EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"

# Development: serve static files straight from the source tree and tell the
# browser to revalidate every time, so a stylesheet edit shows on the next load.
WHITENOISE_USE_FINDERS = True
WHITENOISE_AUTOREFRESH = True
WHITENOISE_MAX_AGE = 0

# Relax cache-busting storage for runserver
STORAGES["staticfiles"] = {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}  # noqa: F405
