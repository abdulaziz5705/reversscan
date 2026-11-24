from django.urls import path

from . import views

app_name = "scans"
urlpatterns = [
    path("", views.scan_list, name="list"),
    path("<int:pk>/", views.scan_detail, name="detail"),
    path("<int:pk>/status/", views.scan_status, name="status"),
    path("<int:pk>/report/", views.scan_report, name="report"),
]
