from django.urls import path

from . import views

app_name = "projects"
urlpatterns = [
    # The upload form now lives on the home page; this name is kept so existing
    # links and the form's POST target keep working.
    path("upload/", views.home, name="upload"),
]
