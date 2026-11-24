import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-not-for-anything-real-0123456789")

# androguard logs every AXML attribute at DEBUG through loguru, which buries test
# output. Silence it before importing anything that pulls androguard in.
try:
    from loguru import logger as _loguru

    _loguru.remove()
except Exception:  # noqa: BLE001 — loguru absent or already configured
    pass

from tests.fixtures.apk_builder import (  # noqa: E402
    build_apk,
    hardened_manifest,
    secrets_assets,
    secrets_manifest,
    vulnerable_manifest,
)


@pytest.fixture(scope="session")
def vulnerable_apk(tmp_path_factory) -> Path:
    p = tmp_path_factory.mktemp("apks") / "vulnerable.apk"
    p.write_bytes(build_apk(vulnerable_manifest()))
    return p


@pytest.fixture(scope="session")
def hardened_apk(tmp_path_factory) -> Path:
    p = tmp_path_factory.mktemp("apks") / "hardened.apk"
    p.write_bytes(build_apk(hardened_manifest()))
    return p


@pytest.fixture(scope="session")
def secrets_apk(tmp_path_factory) -> Path:
    p = tmp_path_factory.mktemp("apks") / "secrets.apk"
    p.write_bytes(build_apk(secrets_manifest(), secrets_assets()))
    return p


@pytest.fixture
def engine_cfg():
    from apkaudit.engines.config import EngineConfig
    return EngineConfig(jadx_bin="jadx-definitely-not-installed")
