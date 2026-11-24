import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient

from tests.fixtures.apk_builder import (
    build_apk,
    hardened_manifest,
    secrets_assets,
    secrets_manifest,
    vulnerable_manifest,
)


@pytest.fixture
def user(django_user_model):
    return django_user_model.objects.create_user(username="alice", email="alice@example.com", password="pw-alice-12345")


@pytest.fixture
def other_user(django_user_model):
    return django_user_model.objects.create_user(username="bob", email="bob@example.com", password="pw-bob-123456")


@pytest.fixture
def api(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def anon_api():
    return APIClient()


@pytest.fixture
def vulnerable_upload():
    return SimpleUploadedFile(
        "vulnerable.apk", build_apk(vulnerable_manifest()),
        content_type="application/vnd.android.package-archive")


@pytest.fixture
def hardened_upload():
    return SimpleUploadedFile(
        "hardened.apk", build_apk(hardened_manifest()),
        content_type="application/vnd.android.package-archive")


@pytest.fixture
def crypto_upload():
    """An APK carrying real DEX, so the bytecode engines actually run."""
    from tests.fixtures.apk_builder import activity, manifest
    from tests.fixtures.dex_fixtures import crypto_dex
    mf = manifest("com.example.vuln", components=[activity("com.example.vuln.MainActivity", main=True)])
    return SimpleUploadedFile(
        "crypto.apk",
        build_apk(mf, {"classes.dex": crypto_dex()}),
        content_type="application/vnd.android.package-archive",
    )


@pytest.fixture
def secrets_upload():
    return SimpleUploadedFile(
        "secrets.apk",
        build_apk(secrets_manifest(), secrets_assets()),
        content_type="application/vnd.android.package-archive",
    )


@pytest.fixture(autouse=True)
def _isolated_var_dirs(settings, tmp_path):
    settings.ARTIFACT_ROOT = tmp_path / "artifacts"
    settings.WORKSPACE_ROOT = tmp_path / "workspaces"
    settings.REPORT_ROOT = tmp_path / "reports"
