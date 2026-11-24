"""The crafted-APK builder must produce archives androguard parses exactly as intended."""
from apkaudit.engines.unpack.apk_loader import load_apk, load_apk_manifest_only


def test_androguard_parses_crafted_manifest(vulnerable_apk):
    apk = load_apk_manifest_only(str(vulnerable_apk))
    assert apk.get_package() == "com.example.vulnerable"
    assert str(apk.get_min_sdk_version()) == "19"
    assert str(apk.get_target_sdk_version()) == "27"
    assert "android.permission.READ_CONTACTS" in apk.get_permissions()
    assert "com.example.vulnerable.MainActivity" in apk.get_activities()
    assert "com.example.vulnerable.SyncService" in apk.get_services()
    assert "com.example.vulnerable.DataProvider" in apk.get_providers()


def test_full_load_without_dex(vulnerable_apk):
    loaded = load_apk(str(vulnerable_apk))
    assert loaded.has_dex is False
    assert loaded.apk.get_package() == "com.example.vulnerable"


def test_boolean_attributes_round_trip(vulnerable_apk, hardened_apk):
    from apkaudit.engines.context import as_bool, axml_attr
    v = load_apk_manifest_only(str(vulnerable_apk)).get_android_manifest_xml().find("application")
    h = load_apk_manifest_only(str(hardened_apk)).get_android_manifest_xml().find("application")
    assert as_bool(axml_attr(v, "debuggable")) is True
    assert as_bool(axml_attr(h, "debuggable")) is False
    assert as_bool(axml_attr(h, "allowBackup")) is False
