from django.contrib import admin

from .models import AuditEvent, EngineRun, Scan


class EngineRunInline(admin.TabularInline):
    model = EngineRun
    extra = 0
    readonly_fields = ("engine_id", "status", "duration_s", "finding_count", "error")
    can_delete = False


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = ("id", "artifact", "owner", "status", "risk_score", "risk_grade", "created_at", "finished_at")
    list_filter = ("status",)
    readonly_fields = ("config_snapshot", "tool_versions", "envelope_flags", "archive_report", "metadata", "summary")
    inlines = [EngineRunInline]


@admin.register(AuditEvent)
class AuditEventAdmin(admin.ModelAdmin):
    list_display = ("created_at", "actor", "action", "target_type", "target_id")
    list_filter = ("action",)
