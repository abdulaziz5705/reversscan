"""
Minimal APK builder for tests and the crafted evaluation corpus.

Encodes an AndroidManifest.xml into Android binary XML (ResXMLTree) and packs it
into an unsigned APK. No Android SDK or JVM required, so the test suite is fully
self-contained and every test has exact ground truth.

Format references: frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h
"""
from __future__ import annotations

import io
import json
import struct
import zipfile
from dataclasses import dataclass, field

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# android.R.attr ids for the attributes we emit. Order defines the resource-map prefix
# of the string pool (aapt convention: id-bearing attribute names come first).
ATTR_IDS: dict[str, int] = {
    "theme": 0x01010000, "label": 0x01010001, "icon": 0x01010002, "name": 0x01010003,
    "value": 0x01010024, "resource": 0x01010025,
    "permission": 0x01010006, "readPermission": 0x01010007, "writePermission": 0x01010008,
    "protectionLevel": 0x01010009, "sharedUserId": 0x0101000B, "debuggable": 0x0101000F,
    "exported": 0x01010010, "taskAffinity": 0x01010012, "authorities": 0x01010018,
    "grantUriPermissions": 0x0101001B, "launchMode": 0x0101001D, "scheme": 0x01010027,
    "host": 0x01010028, "minSdkVersion": 0x0101020C, "versionCode": 0x0101021B,
    "versionName": 0x0101021C, "targetSdkVersion": 0x01010270, "maxSdkVersion": 0x01010271,
    "allowBackup": 0x01010280, "fullBackupContent": 0x010104EB, "usesCleartextTraffic": 0x010104EC,
    "autoVerify": 0x010104EE, "networkSecurityConfig": 0x01010527,
}
BOOL_ATTRS = {"debuggable", "exported", "allowBackup", "usesCleartextTraffic", "autoVerify", "grantUriPermissions"}
INT_ATTRS = {"minSdkVersion", "targetSdkVersion", "maxSdkVersion", "versionCode"}
HEX_ATTRS = {"protectionLevel", "launchMode"}

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180

TYPE_REFERENCE, TYPE_STRING, TYPE_INT_DEC, TYPE_INT_HEX, TYPE_INT_BOOLEAN = 0x01, 0x03, 0x10, 0x11, 0x12


@dataclass
class El:
    tag: str
    attrs: dict[str, str | int | bool] = field(default_factory=dict)   # android: attrs unless key startswith "@"
    children: list[El] = field(default_factory=list)

    def add(self, child: El) -> El:
        self.children.append(child)
        return self


class _StringPool:
    def __init__(self) -> None:
        self.strings: list[str] = []
        self.index: dict[str, int] = {}

    def add(self, s: str) -> int:
        if s not in self.index:
            self.index[s] = len(self.strings)
            self.strings.append(s)
        return self.index[s]

    def encode(self) -> bytes:
        offsets, data = [], io.BytesIO()
        for s in self.strings:
            offsets.append(data.tell())
            enc = s.encode("utf-16-le")
            n = len(enc) // 2
            if n > 0x7FFF:
                data.write(struct.pack("<HH", 0x8000 | (n >> 16), n & 0xFFFF))
            else:
                data.write(struct.pack("<H", n))
            data.write(enc)
            data.write(b"\x00\x00")
        raw = data.getvalue()
        raw += b"\x00" * ((4 - len(raw) % 4) % 4)
        header_size = 28
        strings_start = header_size + 4 * len(offsets)
        chunk_size = strings_start + len(raw)
        out = struct.pack("<HHIIIIII", RES_STRING_POOL_TYPE, header_size, chunk_size,
                          len(self.strings), 0, 0, strings_start, 0)
        out += b"".join(struct.pack("<I", o) for o in offsets)
        return out + raw


def encode_axml(root: El) -> bytes:
    pool = _StringPool()
    # 1. collect attribute names that carry resource ids, in ATTR_IDS order
    used_attrs: set[str] = set()

    def walk(e: El):
        for k in e.attrs:
            if not k.startswith("@"):
                used_attrs.add(k)
        for c in e.children:
            walk(c)
    walk(root)
    id_attrs = [a for a in ATTR_IDS if a in used_attrs]
    for a in id_attrs:
        pool.add(a)
    res_map = [ATTR_IDS[a] for a in id_attrs]
    # 2. remaining strings
    pool.add(ANDROID_NS)
    pool.add("android")

    def collect(e: El):
        pool.add(e.tag)
        for k, v in e.attrs.items():
            name = k[1:] if k.startswith("@") else k
            pool.add(name)
            if isinstance(v, str) and name not in BOOL_ATTRS | INT_ATTRS | HEX_ATTRS:
                pool.add(v)
        for c in e.children:
            collect(c)
    collect(root)

    body = io.BytesIO()
    ns_idx, prefix_idx = pool.index[ANDROID_NS], pool.index["android"]
    body.write(struct.pack("<HHIIIII", RES_XML_START_NAMESPACE_TYPE, 16, 24, 1, 0xFFFFFFFF, prefix_idx, ns_idx))

    line = [2]

    def emit(e: El):
        attrs = []
        for k, v in e.attrs.items():
            namespaced = not k.startswith("@")
            name = k[1:] if k.startswith("@") else k
            name_idx = pool.index[name]
            a_ns = ns_idx if namespaced else 0xFFFFFFFF
            if name in BOOL_ATTRS or isinstance(v, bool):
                attrs.append((a_ns, name_idx, 0xFFFFFFFF, TYPE_INT_BOOLEAN, 0xFFFFFFFF if v in (True, "true") else 0))
            elif name in INT_ATTRS or (isinstance(v, int) and not isinstance(v, bool)):
                attrs.append((a_ns, name_idx, 0xFFFFFFFF, TYPE_INT_DEC, int(v) & 0xFFFFFFFF))
            elif name in HEX_ATTRS:
                attrs.append((a_ns, name_idx, 0xFFFFFFFF, TYPE_INT_HEX, int(v, 0) if isinstance(v, str) else int(v)))
            elif isinstance(v, str) and v.startswith("@0x"):
                attrs.append((a_ns, name_idx, 0xFFFFFFFF, TYPE_REFERENCE, int(v[1:], 16)))
            else:
                s_idx = pool.index[str(v)]
                attrs.append((a_ns, name_idx, s_idx, TYPE_STRING, s_idx))
        # aapt sorts android: attrs by resource id, then others; androguard does not care, but keep it tidy
        chunk_size = 16 + 20 + 20 * len(attrs)
        body.write(struct.pack("<HHIII", RES_XML_START_ELEMENT_TYPE, 16, chunk_size, line[0], 0xFFFFFFFF))
        body.write(struct.pack("<IIHHHHHH", 0xFFFFFFFF, pool.index[e.tag], 20, 20, len(attrs), 0, 0, 0))
        for a_ns, name_idx, raw, dtype, data in attrs:
            body.write(struct.pack("<IIIHBBI", a_ns, name_idx, raw, 8, 0, dtype, data))
        line[0] += 1
        for c in e.children:
            emit(c)
        body.write(struct.pack("<HHIIIII", RES_XML_END_ELEMENT_TYPE, 16, 24, line[0],
                               0xFFFFFFFF, 0xFFFFFFFF, pool.index[e.tag]))
        line[0] += 1

    emit(root)
    body.write(struct.pack("<HHIIIII", RES_XML_END_NAMESPACE_TYPE, 16, 24, line[0], 0xFFFFFFFF, prefix_idx, ns_idx))

    pool_bytes = pool.encode()
    map_bytes = (struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8 + 4 * len(res_map))
                 + b"".join(struct.pack("<I", r) for r in res_map))
    content = pool_bytes + map_bytes + body.getvalue()
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(content)) + content


# ---------------------------------------------------------------------------
# Convenience manifest builders
# ---------------------------------------------------------------------------

def manifest(
    package: str = "com.example.testapp",
    *,
    version_code: int = 1,
    version_name: str = "1.0",
    min_sdk: int = 21,
    target_sdk: int = 33,
    permissions: list[str] | None = None,
    application_attrs: dict | None = None,
    components: list[El] | None = None,
    custom_permissions: list[El] | None = None,
    manifest_attrs: dict | None = None,
    meta_data: dict[str, str] | None = None,
) -> El:
    m = El("manifest", {"@package": package, "versionCode": version_code, "versionName": version_name,
                        **(manifest_attrs or {})})
    m.add(El("uses-sdk", {"minSdkVersion": min_sdk, "targetSdkVersion": target_sdk}))
    for p in permissions or []:
        m.add(El("uses-permission", {"name": p}))
    for cp in custom_permissions or []:
        m.add(cp)
    app = El("application", {"label": "Test App", **(application_attrs or {})})
    for c in components or []:
        app.add(c)
    for key, val in (meta_data or {}).items():
        app.add(El("meta-data", {"name": key, "value": val}))
    m.add(app)
    return m


def activity(name: str, *, exported: bool | None = None, main: bool = False, permission: str | None = None,
             deep_link_host: str | None = None, auto_verify: bool = False, **attrs) -> El:
    a = El("activity", {"name": name, **attrs})
    if exported is not None:
        a.attrs["exported"] = exported
    if permission:
        a.attrs["permission"] = permission
    if main:
        a.add(El("intent-filter").add(El("action", {"name": "android.intent.action.MAIN"}))
              .add(El("category", {"name": "android.intent.category.LAUNCHER"})))
    if deep_link_host:
        f = El("intent-filter", {"autoVerify": True} if auto_verify else {})
        f.add(El("action", {"name": "android.intent.action.VIEW"}))
        f.add(El("category", {"name": "android.intent.category.BROWSABLE"}))
        f.add(El("data", {"scheme": "https", "host": deep_link_host}))
        a.add(f)
    return a


def component(tag: str, name: str, *, exported: bool | None = None, permission: str | None = None,
              intent_action: str | None = None, **attrs) -> El:
    c = El(tag, {"name": name, **attrs})
    if exported is not None:
        c.attrs["exported"] = exported
    if permission:
        c.attrs["permission"] = permission
    if intent_action:
        c.add(El("intent-filter").add(El("action", {"name": intent_action})))
    return c


def build_apk(root: El, extra_files: dict[str, bytes] | None = None) -> bytes:
    """Pack an unsigned APK: AndroidManifest.xml (+ optional extra entries)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", encode_axml(root))
        for name, data in (extra_files or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


# Ready-made corpora -----------------------------------------------------------

def vulnerable_manifest() -> El:
    """Every E1 rule should fire on this one. Ground truth for the unit tests."""
    return manifest(
        "com.example.vulnerable",
        min_sdk=19, target_sdk=27,
        permissions=["android.permission.INTERNET", "android.permission.READ_CONTACTS",
                     "android.permission.ACCESS_FINE_LOCATION", "android.permission.QUERY_ALL_PACKAGES"],
        manifest_attrs={"sharedUserId": "com.example.shared"},
        application_attrs={"debuggable": True, "allowBackup": True, "usesCleartextTraffic": True},
        custom_permissions=[El("permission", {"name": "com.example.vulnerable.INTERNAL", "protectionLevel": "0x0"})],
        components=[
            activity("com.example.vulnerable.MainActivity", main=True),
            activity("com.example.vulnerable.DeepLinkActivity", exported=True, deep_link_host="example.com",
                     taskAffinity="com.evil", launchMode="0x2"),
            component("service", "com.example.vulnerable.SyncService", exported=True),
            component("receiver", "com.example.vulnerable.BootReceiver",
                      intent_action="android.intent.action.BOOT_COMPLETED"),
            component("provider", "com.example.vulnerable.DataProvider", exported=True,
                      authorities="com.example.vulnerable.provider", grantUriPermissions=True),
        ],
    )


# ---------------------------------------------------------------------------
# Secrets corpus (E5). Ground truth is declared alongside the data so the tests
# assert against one source rather than restating expectations.
# ---------------------------------------------------------------------------

# Values are syntactically valid for their provider format but are NOT real
# credentials: every one is locally generated for this test corpus.
SECRET_FIXTURES = {
    "AWS_ACCESS_KEY_ID": "AKIA7TQ4W2MZXK9PLRV3",
    "GOOGLE_API_KEY": "AIzaSyB7qQ2mNfR4tLpXv8cJ1dKeW3sZyU6oH0a",
    "STRIPE_LIVE_SECRET_KEY": "sk_live_9fKqB2mZtRxW7nLpV4cJdHsY",
    "STRIPE_TEST_KEY": "sk_test_4eCqX8mBtVzW2nKpL7cJdRsY",
    "SLACK_TOKEN": "xoxb-2847193056284-7193056284719-mZqRtKpLvNcJdHsYwB4x",
    "GITHUB_TOKEN": "ghp_7qB2mZtRxW9nLpV4cJdHsYwK3uF6oG1aT5eN",
    "JDBC_CREDENTIALS": "postgresql://appuser:Tr0ub4dor-horse-battery@db.internal.example:5432/prod",
    "FIREBASE_DATABASE_URL": "https://amas-fixture-42.firebaseio.com",
    "PLACEHOLDER_KEY": "YOUR_API_KEY_HERE",
    "ENTROPY_SECRET": "Zk9pQr3LmXv7TbNc2WyHd8Fj4SgAeUoI1RzPt6Kq",
    # High entropy but no credential wording nearby → the context layer must drop it.
    "RESOURCE_HASH": "b7f3a9c2e8d14056bc937af28e1d5c04937bd6ea",
}

SECRETS_GROUND_TRUTH = {
    # pattern_id -> (rule_id, expected severity)
    "AWS_ACCESS_KEY_ID": ("K01_HARDCODED_CREDENTIAL", "HIGH"),
    "GOOGLE_API_KEY": ("K01_HARDCODED_CREDENTIAL", "MEDIUM"),
    "STRIPE_LIVE_SECRET_KEY": ("K01_HARDCODED_CREDENTIAL", "CRITICAL"),
    "SLACK_TOKEN": ("K01_HARDCODED_CREDENTIAL", "HIGH"),
    "GITHUB_TOKEN": ("K01_HARDCODED_CREDENTIAL", "CRITICAL"),
    "JDBC_CREDENTIALS": ("K05_BACKEND_CREDENTIAL", "CRITICAL"),
    "PRIVATE_KEY_BLOCK": ("K03_PRIVATE_KEY_MATERIAL", "CRITICAL"),
    "FIREBASE_DATABASE_URL": ("K06_UNVERIFIED_ENDPOINT", "LOW"),
}

_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
    "KUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQJAIJLixBy2qpFoS4DSmoEm\n"
    "o3qGy0t6z09AIJtH+5OeRV1be+N4cDYJKffGzDa88vQENZiRm0GRq6a+HPGQMd2k\n"
    "-----END RSA PRIVATE KEY-----\n"
)


def secrets_assets() -> dict[str, bytes]:
    """Files packed alongside the manifest to exercise every E5 surface."""
    s = SECRET_FIXTURES
    config = {
        "api_base": "https://api.example.com/v2",
        "aws_access_key_id": s["AWS_ACCESS_KEY_ID"],
        "stripe_secret": s["STRIPE_LIVE_SECRET_KEY"],
        "firebase_db": s["FIREBASE_DATABASE_URL"],
        "build_resource_digest": s["RESOURCE_HASH"],
    }
    properties = (
        "# production configuration\n"
        f"db.url={s['JDBC_CREDENTIALS']}\n"
        f"github.token={s['GITHUB_TOKEN']}\n"
        f"encryption_key={s['ENTROPY_SECRET']}\n"
        "cache.ttl=3600\n"
    )
    sample = json.dumps({
        "comment": "copy this file and fill in your own values",
        "api_key": s["PLACEHOLDER_KEY"],
        "stripe_secret": s["STRIPE_TEST_KEY"],
    }, indent=2)
    # A native library is just a blob with printable string runs for our purposes.
    native = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
        + b"AMAS fixture native library padding section\x00"
        + f"slack_bot_token={s['SLACK_TOKEN']}".encode() + b"\x00"
        + b"libnative.so built for testing only\x00"
    )
    return {
        "assets/config.json": json.dumps(config, indent=2).encode(),
        "res/raw/keys.properties": properties.encode(),
        "assets/signing/private.pem": _PEM.encode(),
        "assets/test/sample_config.json": sample.encode(),
        "lib/arm64-v8a/libnative.so": native,
        "assets/images/logo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,   # must be skipped
    }


def secrets_manifest() -> El:
    return manifest(
        "com.example.secrets",
        min_sdk=26, target_sdk=35,
        permissions=["android.permission.INTERNET"],
        application_attrs={"allowBackup": False, "usesCleartextTraffic": False},
        components=[activity("com.example.secrets.MainActivity", exported=True, main=True)],
        meta_data={
            "com.google.android.geo.API_KEY": SECRET_FIXTURES["GOOGLE_API_KEY"],
            "com.example.build.variant": "release",
        },
    )


def hardened_manifest() -> El:
    """A manifest that should produce no M01–M13 findings (M14 inventory and M16 may remain)."""
    return manifest(
        "com.example.hardened",
        min_sdk=26, target_sdk=35,
        permissions=["android.permission.INTERNET"],
        application_attrs={"debuggable": False, "allowBackup": False, "usesCleartextTraffic": False,
                           "networkSecurityConfig": "@0x7f100000",
                           "filterTouchesWhenObscured": True},
        components=[
            activity("com.example.hardened.MainActivity", exported=True, main=True),
            component("service", "com.example.hardened.WorkService", exported=False),
            component("receiver", "com.example.hardened.Receiver", exported=True,
                      permission="com.example.hardened.SIGNATURE_PERM",
                      intent_action="android.intent.action.BOOT_COMPLETED"),
        ],
        custom_permissions=[El("permission", {"name": "com.example.hardened.SIGNATURE_PERM", "protectionLevel": "0x2"})],
    )
