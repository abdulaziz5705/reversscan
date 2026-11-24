"""
Rule definitions and algorithm classification for E4.

The rule set is a documented subset of CryptoGuard's 16 rules, chosen for the ones
a backward constant slice can decide on Android bytecode. Thresholds are stated as
named constants rather than magic numbers so the write-up can cite them.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..base import RuleMeta
from ..enums import Severity

# --- thresholds -------------------------------------------------------------
# OWASP's current PBKDF2 guidance is 600 000 iterations for HMAC-SHA256, but a
# finding at that level would flag almost every real app. Two tiers are used: the
# lower one is "broken", the upper one is "below current guidance".
PBKDF2_BROKEN_ITERATIONS = 10_000
PBKDF2_WEAK_ITERATIONS = 210_000
MIN_SALT_BYTES = 8
RSA_MIN_BITS = 2048

WEAK_HASH_ALGORITHMS = {"MD2", "MD4", "MD5", "SHA", "SHA-1", "SHA1", "RIPEMD128"}
WEAK_MAC_ALGORITHMS = {"HMACMD5", "HMACSHA1"}
BROKEN_CIPHERS = {"DES", "DESEDE", "TRIPLEDES", "3DES", "RC2", "RC4", "ARCFOUR", "BLOWFISH", "IDEA"}
# Block ciphers whose JCA default mode is ECB when no mode is given.
ECB_DEFAULTING_CIPHERS = {"AES", "DES", "DESEDE", "BLOWFISH", "RC2", "IDEA", "CAMELLIA", "SEED"}
OBSOLETE_PROTOCOLS = {
    "SSL": Severity.HIGH, "SSLV2": Severity.HIGH, "SSLV3": Severity.HIGH,
    "SSLV2HELLO": Severity.HIGH,
    "TLS": Severity.MEDIUM, "TLSV1": Severity.MEDIUM, "TLSV1.0": Severity.MEDIUM,
    "TLSV1.1": Severity.MEDIUM,
}
ANDROID_KEYSTORE_MARKERS = ("AndroidKeyStore", "AndroidKeyStoreProvider", "KeyGenParameterSpec")

R = RuleMeta
RULES: dict[str, RuleMeta] = {
    "C01_WEAK_HASH": R(
        "C01_WEAK_HASH", "Broken or weak hash algorithm",
        "The application requests a hash algorithm with practical collision attacks. MD5 and SHA-1 "
        "must not be used for signatures, integrity checks, password handling or any security decision. "
        "They remain acceptable only for non-security purposes such as cache keys.",
        "Use SHA-256 or SHA-3 for integrity, HMAC-SHA256 for authentication, and a dedicated password "
        "hash (Argon2id, scrypt or PBKDF2 with a high iteration count) for passwords.",
        Severity.HIGH, masvs=("MASVS-CRYPTO-1",), maswe=("MASWE-0020",), cwe=(327, 328),
        mastg=("MASTG-TEST-0209",),
    ),
    "C02_ECB_MODE": R(
        "C02_ECB_MODE", "Block cipher used in ECB mode",
        "ECB encrypts identical plaintext blocks to identical ciphertext blocks, so it leaks the "
        "structure of the plaintext and provides no semantic security. Patterns in encrypted data "
        "remain visible.",
        "Use an authenticated mode: AES/GCM/NoPadding with a unique 12-byte nonce per message, or "
        "AES/CBC/PKCS7Padding combined with a separate HMAC (encrypt-then-MAC).",
        Severity.HIGH, masvs=("MASVS-CRYPTO-1",), maswe=("MASWE-0022",), cwe=(327,),
        mastg=("MASTG-TEST-0210",),
    ),
    "C02_ECB_DEFAULT": R(
        "C02_ECB_DEFAULT", "Cipher requested without a mode, defaulting to ECB",
        "A transformation naming only the algorithm leaves the mode to the provider, and the JCA "
        "default for block ciphers is ECB. The code reads as if no mode choice were being made, while "
        "in effect it selects the weakest one.",
        "Always name the mode and padding explicitly, e.g. \"AES/GCM/NoPadding\".",
        Severity.HIGH, masvs=("MASVS-CRYPTO-1",), maswe=("MASWE-0022",), cwe=(327,),
        mastg=("MASTG-TEST-0210",),
    ),
    "C03_STATIC_IV": R(
        "C03_STATIC_IV", "Static or zero initialisation vector",
        "The IV reaching the cipher is a compile-time constant, frequently an all-zero array. A fixed "
        "IV makes CBC deterministic — identical plaintexts produce identical ciphertexts — and in GCM "
        "a repeated nonce under the same key is catastrophic: it allows forgery of arbitrary messages.",
        "Generate a fresh IV from SecureRandom for every encryption and transmit it alongside the "
        "ciphertext. An IV is not secret, but it must never repeat under one key.",
        Severity.MEDIUM, masvs=("MASVS-CRYPTO-1",), maswe=("MASWE-0023",), cwe=(329, 330),
    ),
    "C04_HARDCODED_KEY": R(
        "C04_HARDCODED_KEY", "Hardcoded cryptographic key",
        "Key material reaching SecretKeySpec comes from a literal in the package. Every installation "
        "shares the key and anyone can read it out of the APK, so the encryption provides no "
        "confidentiality against an attacker who has the app — which is everyone.",
        "Derive keys per user from a credential with a strong KDF, or generate them on device and "
        "store them in the Android Keystore. If a server must decrypt, keep the key on the server.",
        Severity.CRITICAL, masvs=("MASVS-CRYPTO-2", "MASVS-STORAGE-1"), maswe=("MASWE-0014",),
        cwe=(321, 798), mastg=("MASTG-TEST-0014",),
    ),
    "C05_INSECURE_RANDOM": R(
        "C05_INSECURE_RANDOM", "Non-cryptographic random number generator in a security context",
        "java.util.Random and Math.random() are linear congruential generators: their output is "
        "predictable from a small number of observations and their seed is guessable. Values derived "
        "from them cannot serve as keys, IVs, nonces, salts, tokens or session identifiers.",
        "Use java.security.SecureRandom with no explicit seed, which draws from the platform entropy "
        "source.",
        Severity.HIGH, masvs=("MASVS-CRYPTO-1",), maswe=("MASWE-0027",), cwe=(330, 338),
        mastg=("MASTG-TEST-0204",),
    ),
    "C06_SEEDED_SECURE_RANDOM": R(
        "C06_SEEDED_SECURE_RANDOM", "SecureRandom seeded with a constant",
        "Supplying a fixed seed makes SecureRandom's output reproducible, which removes the "
        "unpredictability it exists to provide. On Android, setSeed on a fresh instance replaces "
        "rather than supplements the system entropy.",
        "Never seed SecureRandom. The default constructor is already correctly seeded by the platform.",
        Severity.MEDIUM, masvs=("MASVS-CRYPTO-1",), maswe=("MASWE-0027",), cwe=(335, 336),
    ),
    "C07_WEAK_PBE": R(
        "C07_WEAK_PBE", "Weak password-based key derivation",
        "The derivation parameters are too weak to slow down an offline guessing attack: a low "
        "iteration count, or a hardcoded or short salt. A hardcoded salt also lets one precomputed "
        "table attack every installation at once.",
        f"Use at least {PBKDF2_WEAK_ITERATIONS:,} iterations for PBKDF2-HMAC-SHA256 (or move to "
        f"Argon2id/scrypt), with a random salt of at least {MIN_SALT_BYTES} bytes generated per user "
        "by SecureRandom and stored alongside the derived value.",
        Severity.HIGH, masvs=("MASVS-CRYPTO-1", "MASVS-AUTH-1"), maswe=("MASWE-0024",),
        cwe=(916, 760, 326),
    ),
    "C08_TRUST_ALL_MANAGER": R(
        "C08_TRUST_ALL_MANAGER", "TrustManager that accepts every certificate",
        "The class implements X509TrustManager with empty validation methods, so the app accepts any "
        "certificate from any issuer. TLS still encrypts, but it no longer authenticates: anyone on "
        "the network path can intercept and modify all traffic with a self-signed certificate.",
        "Delete the custom TrustManager and rely on the platform trust store. If a private CA is "
        "required, pin it through a Network Security Config rather than disabling validation.",
        Severity.CRITICAL, masvs=("MASVS-NETWORK-1", "MASVS-NETWORK-2"), maswe=("MASWE-0052",),
        cwe=(295, 297), mastg=("MASTG-TEST-0021",),
    ),
    "C09_PERMISSIVE_HOSTNAME_VERIFIER": R(
        "C09_PERMISSIVE_HOSTNAME_VERIFIER", "HostnameVerifier that accepts every hostname",
        "The verifier returns true unconditionally, so a certificate valid for any domain is accepted "
        "for this app's endpoints. An attacker with a legitimate certificate for a domain they own can "
        "impersonate the app's server.",
        "Remove the custom verifier; the default implementation checks the hostname against the "
        "certificate's subject and SANs.",
        Severity.CRITICAL, masvs=("MASVS-NETWORK-1",), maswe=("MASWE-0053",), cwe=(295, 297),
        mastg=("MASTG-TEST-0021",),
    ),
    "C10_BROKEN_CIPHER": R(
        "C10_BROKEN_CIPHER", "Broken or obsolete cipher algorithm",
        "The cipher is cryptographically broken or has an inadequate key size. Single DES has a "
        "56-bit key that is brute-forceable; RC4 has practical plaintext-recovery attacks; 3DES is "
        "limited by Sweet32 birthday bounds.",
        "Use AES-256 in GCM mode. For a stream cipher, use ChaCha20-Poly1305.",
        Severity.HIGH, masvs=("MASVS-CRYPTO-1",), maswe=("MASWE-0021",), cwe=(327, 326),
        mastg=("MASTG-TEST-0210",),
    ),
    "C11_WEAK_ASYMMETRIC": R(
        "C11_WEAK_ASYMMETRIC", "Weak asymmetric cryptography configuration",
        "RSA used with PKCS#1 v1.5 padding is vulnerable to padding-oracle attacks (Bleichenbacher), "
        f"and keys below {RSA_MIN_BITS} bits no longer provide adequate strength.",
        f"Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding with at least {RSA_MIN_BITS}-bit keys, or prefer "
        "elliptic-curve keys (P-256 or better) for new designs.",
        Severity.MEDIUM, masvs=("MASVS-CRYPTO-1",), maswe=("MASWE-0021",), cwe=(780, 326, 327),
    ),
    "C12_HARDCODED_KEYSTORE_PASSWORD": R(
        "C12_HARDCODED_KEYSTORE_PASSWORD", "Hardcoded keystore or key password",
        "A literal password protects a keystore shipped in the package, so the keystore's contents "
        "are readable by anyone who extracts the APK. CryptoGuard's study found this pattern comes "
        "almost entirely from bundled libraries rather than application code.",
        "Do not ship a password-protected keystore inside the app. Use the Android Keystore, which is "
        "protected by the platform rather than by a secret embedded next to the data it protects.",
        Severity.HIGH, masvs=("MASVS-CRYPTO-2", "MASVS-STORAGE-1"), maswe=("MASWE-0014",),
        cwe=(798, 259),
    ),
    "C13_OBSOLETE_TLS": R(
        "C13_OBSOLETE_TLS", "Obsolete TLS or SSL protocol version requested",
        "The requested protocol is deprecated or broken. SSLv2 and SSLv3 are fully broken (POODLE); "
        "TLS 1.0 and 1.1 are deprecated by RFC 8996 and rejected by major services. The generic "
        "\"TLS\" and \"SSL\" names leave the version to the provider.",
        "Request \"TLSv1.3\" (or \"TLSv1.2\" as a floor) explicitly, and set enabled protocols on the "
        "socket rather than relying on provider defaults.",
        Severity.MEDIUM, masvs=("MASVS-NETWORK-1",), maswe=("MASWE-0050",), cwe=(327, 757),
        mastg=("MASTG-TEST-0019",),
    ),
    "C14_NO_HARDWARE_KEYSTORE": R(
        "C14_NO_HARDWARE_KEYSTORE", "Key material handled outside the Android Keystore (advisory)",
        "The application constructs keys in application memory and no use of the Android Keystore was "
        "observed. Keys held this way can be recovered from a rooted device, from a memory dump or "
        "from a backup, whereas Keystore keys are non-exportable and can be hardware-backed.",
        "Generate and use keys through the Android Keystore with KeyGenParameterSpec, so the key "
        "material never enters the app's address space. Add setUserAuthenticationRequired for keys "
        "protecting sensitive data.",
        Severity.INFO, masvs=("MASVS-CRYPTO-2",), maswe=("MASWE-0017",), cwe=(522,),
    ),
}


@dataclass(frozen=True)
class Transformation:
    """A parsed JCA transformation string such as 'AES/GCM/NoPadding'."""
    raw: str
    algorithm: str
    mode: str | None
    padding: str | None

    @classmethod
    def parse(cls, raw: str) -> Transformation:
        parts = [p.strip() for p in str(raw).split("/")]
        algo = parts[0].upper().replace(" ", "")
        mode = parts[1].upper() if len(parts) > 1 and parts[1] else None
        padding = parts[2].upper() if len(parts) > 2 and parts[2] else None
        return cls(raw=str(raw), algorithm=algo, mode=mode, padding=padding)

    @property
    def is_broken_algorithm(self) -> bool:
        return self.algorithm in BROKEN_CIPHERS

    @property
    def is_explicit_ecb(self) -> bool:
        return self.mode == "ECB"

    @property
    def defaults_to_ecb(self) -> bool:
        return self.mode is None and self.algorithm in ECB_DEFAULTING_CIPHERS

    @property
    def is_rsa_without_oaep(self) -> bool:
        if self.algorithm != "RSA":
            return False
        return self.padding is None or "OAEP" not in self.padding


def normalise_algorithm(value: str) -> str:
    return str(value).strip().upper().replace(" ", "")
