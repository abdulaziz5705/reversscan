from django.contrib import admin

from .models import Finding


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("id", "scan", "rule_id", "severity", "confidence", "attribution", "triage_state")
    list_filter = ("severity", "engine_id", "triage_state", "attribution")
    search_fields = ("rule_id", "title", "fingerprint")
