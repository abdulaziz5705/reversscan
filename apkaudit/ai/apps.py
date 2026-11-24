from django.apps import AppConfig


class AiConfig(AppConfig):
    # The package lives at apkaudit/ai/ (see docs/ARCHITECTURE.md §8) while the
    # Django app is called ai_engine, which is the name it carries in settings,
    # migrations and table names.
    name = "apkaudit.ai"
    label = "ai_engine"
    verbose_name = "AI triage engine"
