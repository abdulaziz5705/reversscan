from .base import *  # noqa: F401,F403
from .base import env

DEBUG = env.bool("DEBUG", default=False)
ALLOWED_HOSTS = env("ALLOWED_HOSTS")

# Railway and most managed hosts terminate TLS at the edge and forward plain
# HTTP inside the container network (including the healthcheck probe). Letting
# Django redirect to HTTPS here loops the probe into a 301, failing deploys.
# The env default is False so PaaS deploys work out of the box; set
# SECURE_SSL_REDIRECT=1 on self-hosted setups where TLS is on the Django host.
SECURE_SSL_REDIRECT = env.bool("SECURE_SSL_REDIRECT", default=False)
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_HSTS_SECONDS = 31_536_000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
# env("X", default=[]) returns the raw string on django-environ; env.list() is
# the one that actually splits on commas. Without this, Django iterates the
# origin string character-by-character and every POST fails the origin check.
CSRF_TRUSTED_ORIGINS = env.list("CSRF_TRUSTED_ORIGINS", default=[])
