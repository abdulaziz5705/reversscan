"""
The crafted corpus and its ground truth.

Each case is one APK with a declared set of rule ids it *should* produce. A
vulnerable case lists the rules it exercises; a benign case lists none, and names
the rules that may still appear without counting as a false positive — a
permission inventory (M14/M15) and "no network security config" (M16) describe
the app, they are not detections of a bug, so a benign app legitimately carries
them.

The ground truth is not duplicated here. It is read from where it is declared
next to the code that produces it — `CRYPTO_GROUND_TRUTH`, `PATTERN_GROUND_TRUTH`,
`SECRETS_GROUND_TRUTH`, and the manifest rule list — so the corpus and the test
suite can never disagree about what an APK contains.

Granularity, stated honestly: the crypto and pattern cases carry their benign
twin inside the same APK (a hardened class beside the vulnerable one), so false
positives are measured at whole-APK rule granularity — an *unexpected rule id* is
a false positive, but a correct rule firing a second time on the hardened class
would not be caught here. The manifest pair is a true benign/vulnerable split, so
it measures false positives directly. Both facts are reported, not hidden.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from tests.fixtures.apk_builder import (
    SECRETS_GROUND_TRUTH,
    activity,
    build_apk,
    hardened_manifest,
    manifest,
    secrets_assets,
    secrets_manifest,
    vulnerable_manifest,
)
from tests.fixtures.dex_fixtures import CRYPTO_GROUND_TRUTH, crypto_dex
from tests.fixtures.pattern_fixtures import (
    APP_PACKAGE,
    PATTERN_GROUND_TRUTH,
    pattern_dex,
)

# Manifest rules the vulnerable manifest exercises (kept in step with
# tests/engines/test_manifest_engine.py). M14/M15/M16 are inventory/config, not
# bug detections, so they are informational rather than expected detections.
MANIFEST_VULN_RULES = {
    "M01_DEBUGGABLE", "M02_ALLOW_BACKUP", "M03_CLEARTEXT_TRAFFIC", "M06_EXPORTED_COMPONENT",
    "M07_WEAK_CUSTOM_PERMISSION", "M08_LOW_MIN_SDK", "M09_STALE_TARGET_SDK", "M10_SHARED_USER_ID",
    "M11_TASK_HIJACK", "M12_PROVIDER_GRANT_URI", "M13_UNVERIFIED_DEEP_LINK",
}
# Findings that describe an app rather than detecting a defect: present on a
# benign APK too, and never counted as a false positive.
INFORMATIONAL_RULES = {"M14_DANGEROUS_PERMISSIONS", "M15_SENSITIVE_PERMISSIONS", "M16_NO_NSC",
                       "M17_TAPJACKING_ABSENT", "C14_NO_HARDWARE_KEYSTORE"}


@dataclass
class Case:
    """One corpus APK and the exact findings it should produce."""
    name: str
    apk_bytes: bytes
    expected: set[str]                       # rule ids that SHOULD fire
    engines: set[str]                        # the engine(s) this case is ground-truthed for
    benign: bool = False
    informational: set[str] = field(default_factory=lambda: set(INFORMATIONAL_RULES))
    note: str = ""

    def in_scope(self, rule_id: str, engine_of) -> bool:
        """
        Whether a detected rule belongs to this case's ground truth.

        A case targets specific engines: the crypto APK is ground-truthed for E4,
        not for the (correct, but incidental) M08/M16 its stub manifest also
        trips or the S01 every unsigned fixture trips. Those are true detections
        of other engines, so scoring them here would be measuring the wrong thing
        — they are counted in the cases built for *those* engines.
        """
        return engine_of(rule_id) in self.engines

    def is_false_positive(self, rule_id: str) -> bool:
        """A detected, in-scope rule that was neither expected nor merely informational."""
        return rule_id not in self.expected and rule_id not in self.informational


def _crypto_apk() -> bytes:
    mf = manifest("com.example.vuln", components=[activity("com.example.vuln.MainActivity", main=True)])
    return build_apk(mf, {"classes.dex": crypto_dex()})


def _pattern_apk() -> bytes:
    mf = manifest(APP_PACKAGE, components=[activity(f"{APP_PACKAGE}.BrowserActivity", main=True)])
    return build_apk(mf, {"classes.dex": pattern_dex()})


def _benign_manifest_apk() -> bytes:
    """A hardened manifest with a main activity, so nothing manifest-level fires."""
    return build_apk(hardened_manifest())


def build_corpus() -> list[Case]:
    """The crafted corpus, built in-process. No network, no Android SDK."""
    return [
        Case(
            name="manifest-vulnerable",
            apk_bytes=build_apk(vulnerable_manifest()),
            expected=set(MANIFEST_VULN_RULES),
            engines={"E1_MANIFEST"},
            note="Every manifest misconfiguration in one package.",
        ),
        Case(
            name="manifest-hardened",
            apk_bytes=_benign_manifest_apk(),
            expected=set(),
            engines={"E1_MANIFEST"},
            benign=True,
            note="The benign twin: same shape, safe configuration. Measures false positives directly.",
        ),
        Case(
            name="crypto",
            apk_bytes=_crypto_apk(),
            expected=set(CRYPTO_GROUND_TRUTH),
            engines={"E4_CRYPTO"},
            note="CryptoGuard-subset misuse beside a correct implementation of the same APIs.",
        ),
        Case(
            name="code-pattern",
            apk_bytes=_pattern_apk(),
            expected=set(PATTERN_GROUND_TRUTH),
            engines={"E2_CODE_PATTERN"},
            note="WebView/platform patterns beside their hardened twins.",
        ),
        Case(
            name="secrets",
            apk_bytes=build_apk(secrets_manifest(), secrets_assets()),
            # K02 (high-entropy secret) is a real planted detection the pattern-id
            # ground-truth map does not enumerate — the fixture ships an entropy
            # secret on purpose, so it belongs in the expected set.
            expected={rule_id for rule_id, _ in SECRETS_GROUND_TRUTH.values()} | {"K02_HIGH_ENTROPY_SECRET"},
            engines={"E5_SECRETS"},
            note="Embedded credentials across every searched surface.",
        ),
    ]
