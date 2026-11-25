from django.urls import path

from . import views

app_name = "scans"
urlpatterns = [
    path("", views.scan_list, name="list"),
    path("<int:pk>/", views.scan_detail, name="detail"),
    path("<int:pk>/status/", views.scan_status, name="status"),
    path("<int:pk>/report/", views.scan_report, name="report"),
    # One route per format, so a link in an email or a CI job is stable.
    path("<int:pk>/report/<slug:fmt>/", views.scan_report_file, name="report_file"),
    # Version-over-version comparison: base..head by finding fingerprint.
    path("<int:base_pk>/compare/<int:head_pk>/", views.scan_compare, name="compare"),
]
