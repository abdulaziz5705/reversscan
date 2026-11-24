from __future__ import annotations

from django.conf import settings
from django.db import models


class OwnedQuerySet(models.QuerySet):
    def for_user(self, user):
        """
        Rows `user` may see. On an open instance that is every row — the site is
        public by design. On a closed one it is the user's own, which is what
        keeps IDOR out: a foreign id resolves to 404, never to someone's data.
        """
        from apkaudit.access import open_access
        if open_access() or (user is not None and user.is_superuser):
            return self
        if user is None or not user.is_authenticated:
            return self.none()
        return self.filter(owner=user)


class Project(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="projects")
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = OwnedQuerySet.as_manager()

    class Meta:
        unique_together = [("owner", "name")]
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class AuthorisationBasis(models.TextChoices):
    OWNER = "OWNER", "Bu ilovaning egasi yoki dasturchisiman"
    CLIENT = "CLIENT", "Ilova egasining yozma ruxsati bor"
    RESEARCH = "RESEARCH", "Ommaviy tarqatilgan ilovani ilmiy tadqiq qilish (faqat tahlil)"
    OPEN_SOURCE = "OPEN_SOURCE", "Ochiq kodli ilova"


class Artifact(models.Model):
    """
    An uploaded APK. Stored under ARTIFACT_ROOT keyed by sha256, never under a URL.
    Unique per (owner, sha256): two users uploading the same APK get separate rows
    (and separate authorisation records) but share the stored bytes.
    """
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="artifacts")
    project = models.ForeignKey(Project, null=True, blank=True, on_delete=models.SET_NULL, related_name="artifacts")

    sha256 = models.CharField(max_length=64, db_index=True)
    sha1 = models.CharField(max_length=40, blank=True)
    md5 = models.CharField(max_length=32, blank=True)
    size_bytes = models.BigIntegerField()
    original_filename = models.CharField(max_length=255)
    stored_relpath = models.CharField(max_length=255)   # relative to ARTIFACT_ROOT

    package_name = models.CharField(max_length=255, blank=True, db_index=True)
    version_code = models.CharField(max_length=32, blank=True)
    version_name = models.CharField(max_length=64, blank=True)
    app_name = models.CharField(max_length=255, blank=True)
    min_sdk = models.PositiveSmallIntegerField(null=True, blank=True)
    target_sdk = models.PositiveSmallIntegerField(null=True, blank=True)

    authorisation_basis = models.CharField(max_length=16, choices=AuthorisationBasis.choices)
    authorisation_note = models.CharField(max_length=500, blank=True)
    authorisation_attested_at = models.DateTimeField()

    uploaded_at = models.DateTimeField(auto_now_add=True)

    objects = OwnedQuerySet.as_manager()

    class Meta:
        unique_together = [("owner", "sha256")]
        ordering = ["-uploaded_at"]
        indexes = [models.Index(fields=["owner", "package_name"])]

    def __str__(self) -> str:
        return f"{self.package_name or self.original_filename} ({self.sha256[:12]})"

    @property
    def path(self):
        return settings.ARTIFACT_ROOT / self.stored_relpath

    @property
    def label(self) -> str:
        base = self.app_name or self.package_name or self.original_filename
        return f"{base} {self.version_name}".strip() if self.version_name else base
