"""
E6 — APK signing & integrity engine.

Checks signature schemes (v1-only → Janus, CVE-2017-13156), debug certificates,
weak key sizes, SHA-1 signature algorithms and validity windows.
"""
from __future__ import annotations

from datetime import UTC, datetime

from ..base import Engine, EngineResult, Evidence, RuleMeta
from ..config import EngineConfig
from ..context import AnalysisContext
from ..enums import Confidence, EvidenceKind, Severity

R = RuleMeta
RULES: dict[str, RuleMeta] = {
    "S01_UNSIGNED": R(
        "S01_UNSIGNED", "APK is not signed",
        "No signature was found. Unsigned packages cannot be installed on production devices; this is "
        "either a build artefact or a tampered package.",
        "Sign release builds with a release keystore using v2+ signing.",
        Severity.CRITICAL, masvs=("MASVS-RESILIENCE-2",), cwe=(347,),
    ),
    "S02_V1_ONLY": R(
        "S02_V1_ONLY", "APK signed with v1 (JAR) scheme only",
        "v1 signatures cover only ZIP entries, not the archive structure. On Android 5.0–8.0 this enables "
        "the Janus attack (CVE-2017-13156): a DEX prepended to the APK executes while the signature still "
        "verifies.",
        "Enable v2 and v3 signing (apksigner / Gradle v2SigningEnabled); keep v1 only for minSdk < 24.",
        Severity.HIGH, masvs=("MASVS-RESILIENCE-2",), maswe=("MASWE-0104",), cwe=(347,),
        mastg=("MASTG-TEST-0224",), references=("https://nvd.nist.gov/vuln/detail/CVE-2017-13156",),
    ),
    "S03_DEBUG_CERT": R(
        "S03_DEBUG_CERT", "APK signed with the Android debug certificate",
        "The signing certificate is the SDK's default debug key (CN=Android Debug). Anyone with the Android "
        "SDK can produce updates that the device accepts as coming from the same developer.",
        "Sign with a release key stored in a protected keystore; never distribute debug-signed builds.",
        Severity.CRITICAL, masvs=("MASVS-RESILIENCE-2",), cwe=(321,), mastg=("MASTG-TEST-0224",),
    ),
    "S04_WEAK_KEY": R(
        "S04_WEAK_KEY", "Signing key below recommended strength",
        "The signing certificate's public key is shorter than 2048 bits (RSA) or uses a weak curve, "
        "weakening the integrity guarantee of every update.",
        "Generate a new 4096-bit RSA or P-256 EC signing key and rotate via APK Signature Scheme v3 key rotation.",
        Severity.MEDIUM, masvs=("MASVS-CRYPTO-2",), cwe=(326,),
    ),
    "S05_SHA1_SIGNATURE": R(
        "S05_SHA1_SIGNATURE", "Certificate signed with SHA-1",
        "The signing certificate uses SHA-1 in its signature algorithm. SHA-1 is collision-broken.",
        "Re-issue the certificate with SHA-256 (sha256WithRSAEncryption / ecdsa-with-SHA256).",
        Severity.LOW, masvs=("MASVS-CRYPTO-1",), cwe=(327, 328),
    ),
    "S06_CERT_VALIDITY": R(
        "S06_CERT_VALIDITY", "Signing certificate validity problem",
        "The certificate is expired, not yet valid, or expires too soon for an application's lifetime. "
        "Android does not enforce expiry at install, but stores and update mechanisms do.",
        "Use a certificate valid for at least 25 years from publication.",
        Severity.MEDIUM, masvs=("MASVS-RESILIENCE-2",), cwe=(298,),
    ),
    "S07_SIGNER_INFO": R(
        "S07_SIGNER_INFO", "Signer certificate details (informational)",
        "Certificate fingerprints and signing schemes, recorded for provenance and version comparison.",
        "No action.",
        Severity.INFO, masvs=("MASVS-RESILIENCE-2",),
    ),
}


class SignatureEngine(Engine):
    engine_id = "E6_SIGNATURE"
    name = "Signing & integrity"
    rules = RULES

    def analyse(self, ctx: AnalysisContext, cfg: EngineConfig, out: EngineResult) -> None:
        apk = ctx.apk
        v1, v2, v3 = _safe(apk.is_signed_v1), _safe(apk.is_signed_v2), _safe(apk.is_signed_v3)
        schemes = [s for s, ok in (("v1", v1), ("v2", v2), ("v3", v3)) if ok]
        out.stats["schemes"] = schemes

        if not schemes:
            self.emit(out, "S01_UNSIGNED", [Evidence(EvidenceKind.CERT_FIELD, "META-INF/", "No signature block found")])
            return

        min_sdk = ctx.metadata.min_sdk or 0
        if v1 and not (v2 or v3):
            self.emit(out, "S02_V1_ONLY",
                      [Evidence(EvidenceKind.CERT_FIELD, "META-INF/*.RSA|*.DSA|*.EC", "Only v1 JAR signature present",
                                detail={"min_sdk": min_sdk})],
                      severity=Severity.HIGH if min_sdk < 26 else Severity.MEDIUM)

        certs = _safe(apk.get_certificates, default=[]) or []
        out.stats["certificates"] = len(certs)
        now = datetime.now(UTC)
        for idx, cert in enumerate(certs):
            info = _cert_info(cert)
            # The *_dt keys hold datetime objects used only for the comparisons
            # below; the JSON-safe isoformat strings live in not_before / not_after.
            # Everything written to Evidence.detail must round-trip through json.dumps,
            # so build a safe view of `info` once and pass that to every emit().
            nb, na = info.pop("not_before_dt", None), info.pop("not_after_dt", None)
            detail = info
            loc = f"signer[{idx}]:{info['sha256'][:16]}"
            self.emit(out, "S07_SIGNER_INFO",
                      [Evidence(EvidenceKind.CERT_FIELD, loc, info["subject"], detail=detail)],
                      fingerprint_key=info["sha256"], title=f"Signer: {info['subject'][:60]}")

            subj = info["subject"].lower()
            if "cn=android debug" in subj or ("android debug" in subj and "o=android" in subj):
                self.emit(out, "S03_DEBUG_CERT", [Evidence(EvidenceKind.CERT_FIELD, loc, info["subject"], detail=detail)],
                          fingerprint_key=info["sha256"])

            algo, bits = info["key_algorithm"], info["key_bits"]
            weak_key = (
                (algo == "rsa" and bits and bits < cfg.rsa_min_bits)
                or algo == "dsa"
                or (algo == "ec" and bits and bits < 256)
            )
            if weak_key:
                self.emit(out, "S04_WEAK_KEY",
                          [Evidence(EvidenceKind.CERT_FIELD, loc, f"{algo.upper()} {bits} bits", detail=detail)],
                          fingerprint_key=info["sha256"])

            if "sha1" in (info["signature_algorithm"] or "").lower() or "md5" in (info["signature_algorithm"] or "").lower():
                self.emit(out, "S05_SHA1_SIGNATURE",
                          [Evidence(EvidenceKind.CERT_FIELD, loc, info["signature_algorithm"], detail=detail)],
                          fingerprint_key=info["sha256"], confidence=Confidence.HIGH)

            if nb and na:
                if na < now:
                    self.emit(out, "S06_CERT_VALIDITY",
                              [Evidence(EvidenceKind.CERT_FIELD, loc,
                                        f"expired {na.date()}", detail=detail)],
                              severity=Severity.HIGH, fingerprint_key=info["sha256"])
                elif nb > now:
                    self.emit(out, "S06_CERT_VALIDITY",
                              [Evidence(EvidenceKind.CERT_FIELD, loc,
                                        f"not valid before {nb.date()}", detail=detail)],
                              fingerprint_key=info["sha256"])
                elif (na - now).days < 365 * 2:
                    self.emit(out, "S06_CERT_VALIDITY",
                              [Evidence(EvidenceKind.CERT_FIELD, loc,
                                        f"expires {na.date()} (< 2 years)", detail=detail)],
                              severity=Severity.LOW, fingerprint_key=info["sha256"])


def _cert_info(cert) -> dict:
    """Normalise an asn1crypto x509.Certificate into JSON-safe fields."""
    info = {
        "subject": "", "issuer": "", "serial": None, "sha256": "", "sha1": "",
        "key_algorithm": "", "key_bits": None, "signature_algorithm": "",
        "not_before": None, "not_after": None, "self_signed": None,
    }
    try:
        info["subject"] = cert.subject.human_friendly
        info["issuer"] = cert.issuer.human_friendly
        info["serial"] = str(cert.serial_number)
        info["sha256"] = cert.sha256.hex()
        info["sha1"] = cert.sha1.hex()
        info["key_algorithm"] = cert.public_key.algorithm
        info["key_bits"] = cert.public_key.bit_size
        info["signature_algorithm"] = cert["signature_algorithm"]["algorithm"].native
        nb = cert["tbs_certificate"]["validity"]["not_before"].native
        na = cert["tbs_certificate"]["validity"]["not_after"].native
        info["not_before"], info["not_after"] = nb.isoformat(), na.isoformat()
        info["not_before_dt"], info["not_after_dt"] = nb, na
        info["self_signed"] = cert.self_signed != "no"
    except Exception as exc:  # noqa: BLE001
        info["parse_error"] = f"{exc.__class__.__name__}: {exc}"
    return info


def _safe(fn, default=False):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return default
