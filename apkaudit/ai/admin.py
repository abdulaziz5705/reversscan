from django.contrib import admin

from .models import AIFeedback, AITriage, AITriageCache, AITriageRun


@admin.register(AITriageRun)
class AITriageRunAdmin(admin.ModelAdmin):
    list_display = ("scan", "status", "provider_used", "model_id", "assessed_count",
                    "cached_count", "suppressed_count", "total_tokens", "finished_at")
    list_filter = ("status", "provider_used")
    search_fields = ("scan__id", "model_id")
    readonly_fields = tuple(f.name for f in AITriageRun._meta.fields)


@admin.register(AITriage)
class AITriageAdmin(admin.ModelAdmin):
    list_display = ("finding", "verdict", "verdict_confidence", "suppressed",
                    "injection_suspected", "served_from_cache", "model_id")
    list_filter = ("verdict", "suppressed", "injection_suspected", "served_from_cache", "provider")
    search_fields = ("finding__rule_id", "cache_key")
    readonly_fields = tuple(f.name for f in AITriage._meta.fields)


@admin.register(AITriageCache)
class AITriageCacheAdmin(admin.ModelAdmin):
    list_display = ("rule_id", "cache_key", "provider", "model_id", "hits", "last_used_at")
    list_filter = ("provider", "prompt_version")
    search_fields = ("rule_id", "cache_key")
    readonly_fields = ("cache_key", "rule_id", "prompt_version", "provider", "model_id",
                       "response", "input_tokens", "output_tokens", "hits", "created_at", "last_used_at")


@admin.register(AIFeedback)
class AIFeedbackAdmin(admin.ModelAdmin):
    list_display = ("triage", "agreement", "human_verdict", "actor", "created_at")
    list_filter = ("agreement",)
