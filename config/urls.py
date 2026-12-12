from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.http import HttpResponse
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView

from apkaudit.projects.views import home


def healthz(_request):
    """Liveness probe. Fast, dependency-free: Railway, k8s and Compose all poll it."""
    return HttpResponse("ok", content_type="text/plain")


urlpatterns = [
    path("", home, name="home"),
    path("healthz", healthz, name="healthz"),
    path("admin/", admin.site.urls),
    # Login routes stay available for a closed instance (OPEN_ACCESS = False);
    # on an open one nothing links to them.
    path("login/", auth_views.LoginView.as_view(template_name="registration/login.html"), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("projects/", include("apkaudit.projects.urls")),
    path("scans/", include("apkaudit.scans.urls")),
    path("findings/", include("apkaudit.findings.urls")),
    # API — versioned from the first endpoint
    path("api/v1/", include("apkaudit.scans.api.urls")),
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="swagger-ui"),
]
