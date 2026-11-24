"""
Access policy, in one place.

The site runs open by default: anyone can upload an APK and read every analysis,
with no account and no login. `OPEN_ACCESS = False` restores per-user accounts and
owner-scoped data without a code change — every view and the API consult this
module rather than deciding for themselves.

One feature stays closed in open mode by default: revealing a plaintext secret
recovered from an APK. Redacted findings are safe to publish, but a "show me the
credential" button on a public site hands a stranger the keys to whatever service
the uploader's app talks to. `ALLOW_PUBLIC_SECRET_REVEAL = True` turns it on.
"""
from __future__ import annotations

from functools import wraps

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from rest_framework.permissions import BasePermission

PUBLIC_USERNAME = "public"


def open_access() -> bool:
    return bool(getattr(settings, "OPEN_ACCESS", False))


def public_secret_reveal() -> bool:
    return bool(getattr(settings, "ALLOW_PUBLIC_SECRET_REVEAL", False))


def access_required(view):
    """
    `login_required` when the site is closed; a pass-through when it is open.

    The check happens per request, not at import time, so switching the setting
    (or overriding it in a test) takes effect without reloading the view module.
    """
    guarded = login_required(view)

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if open_access():
            return view(request, *args, **kwargs)
        return guarded(request, *args, **kwargs)

    return wrapper


def get_public_user():
    """
    The account anonymous activity is attributed to.

    Ownership columns stay non-null and the audit log keeps an actor, so turning
    accounts back on later needs no migration and loses no history.
    """
    User = get_user_model()
    user, created = User.objects.get_or_create(
        username=PUBLIC_USERNAME,
        defaults={"email": "public@localhost", "is_active": True},
    )
    if created:
        user.set_unusable_password()
        user.save(update_fields=["password"])
    return user


def acting_user(request):
    """The user an action is recorded against: the signed-in one, or the public account."""
    user = getattr(request, "user", None)
    if user is not None and user.is_authenticated:
        return user
    return get_public_user()


def can_reveal_secrets(request) -> bool:
    if not open_access():
        return bool(getattr(request, "user", None) and request.user.is_authenticated)
    if public_secret_reveal():
        return True
    # A signed-in staff member may still reveal on an open site.
    user = getattr(request, "user", None)
    return bool(user and user.is_authenticated and user.is_staff)


class OpenOrAuthenticated(BasePermission):
    """DRF counterpart of `access_required`."""

    message = "Sign in to use the API on this instance."

    def has_permission(self, request, view):
        if open_access():
            return True
        return bool(request.user and request.user.is_authenticated)
