from django.urls import path
from rest_framework.authtoken.views import obtain_auth_token
from rest_framework.routers import DefaultRouter

from .views import FindingViewSet, ScanViewSet

router = DefaultRouter()
router.register("scans", ScanViewSet, basename="scan")
router.register("findings", FindingViewSet, basename="finding")

urlpatterns = [
    path("auth-token/", obtain_auth_token, name="api-token"),
    *router.urls,
]
