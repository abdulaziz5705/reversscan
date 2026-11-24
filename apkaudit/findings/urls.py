from django.urls import path

from . import views

app_name = "findings"
urlpatterns = [
    path("<int:pk>/", views.finding_detail, name="detail"),
    path("<int:pk>/triage/", views.finding_triage, name="triage"),
    path("<int:pk>/reveal/", views.finding_reveal, name="reveal"),
    path("<int:pk>/ai-feedback/", views.finding_ai_feedback, name="ai_feedback"),
]
