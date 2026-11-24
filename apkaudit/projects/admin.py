from django.contrib import admin

from .models import Artifact, Project


@admin.register(Project)
class ProjectAdmin(admin.ModelAdmin):
    list_display = ("name", "owner", "created_at")
    search_fields = ("name",)


@admin.register(Artifact)
class ArtifactAdmin(admin.ModelAdmin):
    list_display = ("package_name", "version_name", "owner", "size_bytes", "authorisation_basis", "uploaded_at")
    search_fields = ("package_name", "sha256", "original_filename")
    readonly_fields = ("sha256", "sha1", "md5", "stored_relpath", "authorisation_attested_at")
