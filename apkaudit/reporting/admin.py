from django.contrib import admin

from .models import Report


@admin.register(Report)
class ReportAdmin(admin.ModelAdmin):
    list_display = ("scan", "fmt", "size_bytes", "sha256", "generated_at", "generated_by")
    list_filter = ("fmt",)
    search_fields = ("scan__id", "sha256")
    readonly_fields = ("scan", "fmt", "relpath", "sha256", "size_bytes", "source_digest",
                       "generated_at", "generated_by")
