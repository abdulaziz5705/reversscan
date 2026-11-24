"""
Library attribution, shared by every code-level engine.

CryptoGuard's large-scale study found that roughly 95% of cryptographic
vulnerabilities in Android apps originate in bundled libraries rather than
first-party code. A report that cannot separate the two tells a developer to fix
something they do not control, so every finding carries an attribution and the
report is pivotable on that axis.
"""
from __future__ import annotations

from .enums import Attribution

# Package prefix (in Dalvik '/' form, without the leading 'L') -> SDK name.
# Ordered longest-first at lookup time so a more specific prefix wins.
SDK_PREFIXES: dict[str, str] = {
    "com/google/android/gms": "Google Play Services",
    "com/google/firebase": "Firebase",
    "com/google/android/material": "Material Components",
    "com/google/gson": "Gson",
    "com/google/protobuf": "Protocol Buffers",
    "com/google/common": "Guava",
    "com/android/billingclient": "Google Play Billing",
    "com/facebook": "Facebook SDK",
    "com/appsflyer": "AppsFlyer",
    "io/branch": "Branch",
    "com/adjust": "Adjust",
    "com/amplitude": "Amplitude",
    "com/mixpanel": "Mixpanel",
    "com/onesignal": "OneSignal",
    "com/crashlytics": "Crashlytics",
    "io/sentry": "Sentry",
    "com/bugsnag": "Bugsnag",
    "com/flurry": "Flurry",
    "com/braze": "Braze",
    "com/clevertap": "CleverTap",
    "com/segment": "Segment",
    "com/squareup/okhttp": "OkHttp",
    "okhttp3": "OkHttp",
    "retrofit2": "Retrofit",
    "com/squareup/picasso": "Picasso",
    "com/bumptech/glide": "Glide",
    "com/android/volley": "Volley",
    "io/reactivex": "RxJava",
    "org/apache/http": "Apache HttpClient",
    "org/bouncycastle": "Bouncy Castle",
    "org/spongycastle": "Spongy Castle",
    "com/unity3d": "Unity",
    "com/mopub": "MoPub",
    "com/applovin": "AppLovin",
    "com/ironsource": "ironSource",
    "com/vungle": "Vungle",
    "com/chartboost": "Chartboost",
    "com/inmobi": "InMobi",
    "com/tapjoy": "Tapjoy",
    "com/stripe": "Stripe",
    "com/braintreepayments": "Braintree",
    "com/paypal": "PayPal",
    "io/intercom": "Intercom",
    "zendesk": "Zendesk",
    "com/airbnb/lottie": "Lottie",
    "androidx": "AndroidX",
    "android/support": "Android Support Library",
    "kotlin": "Kotlin stdlib",
    "kotlinx": "Kotlin extensions",
    "dagger": "Dagger",
    "javax/inject": "javax.inject",
    "org/jetbrains": "JetBrains",
    "com/j256/ormlite": "ORMLite",
    "io/realm": "Realm",
    "net/sqlcipher": "SQLCipher",
}

_SORTED_PREFIXES = sorted(SDK_PREFIXES.items(), key=lambda kv: -len(kv[0]))


def normalise(class_name: str) -> str:
    """'Lcom/example/Foo$Bar;' -> 'com/example/Foo'."""
    name = class_name
    if name.startswith("L") and name.endswith(";"):
        name = name[1:-1]
    name = name.replace(".", "/")
    return name.split("$", 1)[0]


def app_prefix(package: str) -> str:
    """'com.example.app' -> 'com/example/app'."""
    return (package or "").replace(".", "/")


def classify(class_name: str, app_package: str = "") -> tuple[Attribution, str | None]:
    """
    Attribute a class to the application or to a bundled SDK.

    The application's own package prefix wins over the SDK catalogue, because an
    app legitimately named e.g. `com.google.something` is still app code.
    """
    path = normalise(class_name)
    prefix = app_prefix(app_package)
    if prefix and (path == prefix or path.startswith(prefix + "/")):
        return Attribution.APP_CODE, None
    for sdk_prefix, name in _SORTED_PREFIXES:
        if path == sdk_prefix or path.startswith(sdk_prefix + "/"):
            return Attribution.THIRD_PARTY_SDK, name
    # Platform and language classes are not findings about the app, but a class
    # outside both the app package and the catalogue cannot be placed with
    # confidence — say so rather than guessing.
    if path.startswith(("java/", "javax/", "android/", "dalvik/", "sun/", "org/w3c/", "org/xml/", "org/json/")):
        return Attribution.THIRD_PARTY_SDK, "Platform/JDK"
    return Attribution.UNKNOWN, None


def classify_path(file_path: str, app_package: str = "") -> tuple[Attribution, str | None]:
    """Attribution for a resource or asset path rather than a class name."""
    haystack = file_path.replace(".", "/")
    prefix = app_prefix(app_package)
    if prefix and prefix in haystack:
        return Attribution.APP_CODE, None
    for sdk_prefix, name in _SORTED_PREFIXES:
        if sdk_prefix in haystack:
            return Attribution.THIRD_PARTY_SDK, name
    return Attribution.APP_CODE, None
