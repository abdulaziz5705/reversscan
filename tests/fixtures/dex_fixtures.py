"""
Ground-truth DEX fixtures for the code-level engines.

Built as a benign/vulnerable pair, following Ghera's design: the hardened class
exercises the same APIs correctly, so it measures false positives directly rather
than only confirming that detections fire.

Every expectation is declared in CRYPTO_GROUND_TRUTH next to the code that
produces it, so the tests assert against one source.
"""
from __future__ import annotations

from .dex_builder import ACC_CONSTRUCTOR, ACC_PUBLIC, DexBuilder

# Common descriptors
STRING = "Ljava/lang/String;"
BYTE_ARR = "[B"
CHAR_ARR = "[C"
OBJECT = "Ljava/lang/Object;"
MSG_DIGEST = "Ljava/security/MessageDigest;"
CIPHER = "Ljavax/crypto/Cipher;"
SECRET_KEY_SPEC = "Ljavax/crypto/spec/SecretKeySpec;"
IV_PARAM_SPEC = "Ljavax/crypto/spec/IvParameterSpec;"
PBE_KEY_SPEC = "Ljavax/crypto/spec/PBEKeySpec;"
SECURE_RANDOM = "Ljava/security/SecureRandom;"
UTIL_RANDOM = "Ljava/util/Random;"
SSL_CONTEXT = "Ljavax/net/ssl/SSLContext;"
X509_TRUST_MANAGER = "Ljavax/net/ssl/X509TrustManager;"
HOSTNAME_VERIFIER = "Ljavax/net/ssl/HostnameVerifier;"
X509_CERT_ARR = "[Ljava/security/cert/X509Certificate;"
SSL_SESSION = "Ljavax/net/ssl/SSLSession;"

VULNERABLE_CLASS = "Lcom/example/vuln/WeakCrypto;"
HARDENED_CLASS = "Lcom/example/vuln/StrongCrypto;"
TRUST_ALL_CLASS = "Lcom/example/vuln/TrustAllManager;"
VERIFY_ALL_CLASS = "Lcom/example/vuln/AllowAllVerifier;"
SDK_CLASS = "Lcom/appsflyer/internal/AFCrypto;"

# rule_id -> (method or class where it lives, expected severity)
CRYPTO_GROUND_TRUTH = {
    "C01_WEAK_HASH": ("weakHashMd5", "HIGH"),
    "C02_ECB_MODE": ("ecbExplicit", "HIGH"),
    "C02_ECB_DEFAULT": ("ecbByDefault", "HIGH"),
    "C03_STATIC_IV": ("staticIv", "MEDIUM"),
    "C04_HARDCODED_KEY": ("hardcodedKey", "CRITICAL"),
    "C05_INSECURE_RANDOM": ("insecureRandomKey", "HIGH"),
    "C06_SEEDED_SECURE_RANDOM": ("seededSecureRandom", "MEDIUM"),
    "C07_WEAK_PBE": ("weakPbkdf2", "HIGH"),
    "C08_TRUST_ALL_MANAGER": (TRUST_ALL_CLASS, "CRITICAL"),
    "C09_PERMISSIVE_HOSTNAME_VERIFIER": (VERIFY_ALL_CLASS, "CRITICAL"),
    "C10_BROKEN_CIPHER": ("brokenCipherDes", "HIGH"),
    # SSL (as opposed to TLSv1.0/1.1) is fully broken, so it is reported HIGH.
    "C13_OBSOLETE_TLS": ("obsoleteSsl", "HIGH"),
}

# Strings the hardened class uses. A detector that keys on API presence rather
# than argument values will flag these and fail the benign half of the pair.
HARDENED_ALGORITHMS = ("SHA-256", "AES/GCM/NoPadding", "PBKDF2WithHmacSHA256", "TLSv1.3")


def _add_default_ctor(cls, descriptor: str) -> None:
    ctor = cls.add_method("<init>", "()V", access=ACC_PUBLIC | ACC_CONSTRUCTOR, locals_=0)
    ctor.invoke_direct(OBJECT, "<init>", "()V", [ctor.param_reg(0)])
    ctor.return_void()


def _weak_crypto(dex: DexBuilder) -> None:
    c = dex.add_class(VULNERABLE_CLASS, source_file="WeakCrypto.java")
    _add_default_ctor(c, VULNERABLE_CLASS)

    # C01 — MD5
    m = c.add_method("weakHashMd5", "()V")
    m.const_string(0, "MD5")
    m.invoke_static(MSG_DIGEST, "getInstance", f"({STRING}){MSG_DIGEST}", [0])
    m.move_result_object(1)
    m.return_void()

    # C01 — SHA-1 (second instance of the same rule)
    m = c.add_method("weakHashSha1", "()V")
    m.const_string(0, "SHA-1")
    m.invoke_static(MSG_DIGEST, "getInstance", f"({STRING}){MSG_DIGEST}", [0])
    m.move_result_object(1)
    m.return_void()

    # C02 — explicit ECB
    m = c.add_method("ecbExplicit", "()V")
    m.const_string(0, "AES/ECB/PKCS5Padding")
    m.invoke_static(CIPHER, "getInstance", f"({STRING}){CIPHER}", [0])
    m.move_result_object(1)
    m.return_void()

    # C02 — bare "AES", which the provider resolves to ECB
    m = c.add_method("ecbByDefault", "()V")
    m.const_string(0, "AES")
    m.invoke_static(CIPHER, "getInstance", f"({STRING}){CIPHER}", [0])
    m.move_result_object(1)
    m.return_void()

    # C10 — broken cipher family
    m = c.add_method("brokenCipherDes", "()V")
    m.const_string(0, "DES/CBC/PKCS5Padding")
    m.invoke_static(CIPHER, "getInstance", f"({STRING}){CIPHER}", [0])
    m.move_result_object(1)
    m.return_void()

    # C04 — key bytes from a string literal
    m = c.add_method("hardcodedKey", f"(){SECRET_KEY_SPEC}")
    m.const_string(0, "MySuperSecretAesKey2026!")
    m.invoke_virtual(STRING, "getBytes", f"(){BYTE_ARR}", [0])
    m.move_result_object(1)
    m.const_string(2, "AES")
    m.new_instance(3, SECRET_KEY_SPEC)
    m.invoke_direct(SECRET_KEY_SPEC, "<init>", f"({BYTE_ARR}{STRING})V", [3, 1, 2])
    m.return_object(3)

    # C03 — a zero IV built from constants
    m = c.add_method("staticIv", f"(){IV_PARAM_SPEC}")
    m.const4(0, 4)
    m.new_array(1, 0, BYTE_ARR)
    m.const4(2, 0)
    m.const4(3, 0)
    m.aput_byte(2, 1, 3)
    m.new_instance(4, IV_PARAM_SPEC)
    m.invoke_direct(IV_PARAM_SPEC, "<init>", f"({BYTE_ARR})V", [4, 1])
    m.return_object(4)

    # C05 — java.util.Random as a key source
    m = c.add_method("insecureRandomKey", f"(){BYTE_ARR}")
    m.new_instance(0, UTIL_RANDOM)
    m.invoke_direct(UTIL_RANDOM, "<init>", "()V", [0])
    m.const16(1, 16)
    m.new_array(2, 1, BYTE_ARR)
    m.invoke_virtual(UTIL_RANDOM, "nextBytes", f"({BYTE_ARR})V", [0, 2])
    m.return_object(2)

    # C06 — SecureRandom with a fixed seed
    m = c.add_method("seededSecureRandom", f"(){SECURE_RANDOM}")
    m.new_instance(0, SECURE_RANDOM)
    m.invoke_direct(SECURE_RANDOM, "<init>", "()V", [0])
    m.const_string(1, "fixed-seed-value")
    m.invoke_virtual(STRING, "getBytes", f"(){BYTE_ARR}", [1])
    m.move_result_object(2)
    m.invoke_virtual(SECURE_RANDOM, "setSeed", f"({BYTE_ARR})V", [0, 2])
    m.return_object(0)

    # C07 — PBKDF2 with a 1000-iteration count and a literal salt
    m = c.add_method("weakPbkdf2", f"(){PBE_KEY_SPEC}")
    m.const_string(0, "password123")
    m.invoke_virtual(STRING, "toCharArray", f"(){CHAR_ARR}", [0])
    m.move_result_object(1)
    m.const_string(2, "salt")
    m.invoke_virtual(STRING, "getBytes", f"(){BYTE_ARR}", [2])
    m.move_result_object(3)
    m.const16(4, 1000)
    m.const16(5, 128)
    m.new_instance(6, PBE_KEY_SPEC)
    m.invoke_direct(PBE_KEY_SPEC, "<init>", f"({CHAR_ARR}{BYTE_ARR}II)V", [6, 1, 3, 4, 5])
    m.return_object(6)

    # C13 — obsolete protocol
    m = c.add_method("obsoleteSsl", f"(){SSL_CONTEXT}")
    m.const_string(0, "SSL")
    m.invoke_static(SSL_CONTEXT, "getInstance", f"({STRING}){SSL_CONTEXT}", [0])
    m.move_result_object(1)
    m.return_object(1)


def _hardened_crypto(dex: DexBuilder) -> None:
    """Same APIs, used correctly. Any finding here is a false positive."""
    c = dex.add_class(HARDENED_CLASS, source_file="StrongCrypto.java")
    _add_default_ctor(c, HARDENED_CLASS)

    m = c.add_method("strongHash", "()V")
    m.const_string(0, "SHA-256")
    m.invoke_static(MSG_DIGEST, "getInstance", f"({STRING}){MSG_DIGEST}", [0])
    m.move_result_object(1)
    m.return_void()

    m = c.add_method("authenticatedCipher", "()V")
    m.const_string(0, "AES/GCM/NoPadding")
    m.invoke_static(CIPHER, "getInstance", f"({STRING}){CIPHER}", [0])
    m.move_result_object(1)
    m.return_void()

    # A random IV: bytes come from SecureRandom, not from constants.
    m = c.add_method("randomIv", f"(){IV_PARAM_SPEC}")
    m.new_instance(0, SECURE_RANDOM)
    m.invoke_direct(SECURE_RANDOM, "<init>", "()V", [0])
    m.const16(1, 12)
    m.new_array(2, 1, BYTE_ARR)
    m.invoke_virtual(SECURE_RANDOM, "nextBytes", f"({BYTE_ARR})V", [0, 2])
    m.new_instance(3, IV_PARAM_SPEC)
    m.invoke_direct(IV_PARAM_SPEC, "<init>", f"({BYTE_ARR})V", [3, 2])
    m.return_object(3)

    # Strong KDF: 210 000 iterations, salt from SecureRandom.
    m = c.add_method("strongPbkdf2", f"(){PBE_KEY_SPEC}")
    m.new_instance(0, SECURE_RANDOM)
    m.invoke_direct(SECURE_RANDOM, "<init>", "()V", [0])
    m.const16(1, 16)
    m.new_array(2, 1, BYTE_ARR)
    m.invoke_virtual(SECURE_RANDOM, "nextBytes", f"({BYTE_ARR})V", [0, 2])
    m.const_string(3, "PBKDF2WithHmacSHA256")
    m.const32(4, 210_000)                    # needs 31i: above const/16's signed range
    m.const16(5, 256)
    m.new_instance(6, PBE_KEY_SPEC)
    m.invoke_direct(PBE_KEY_SPEC, "<init>", f"({CHAR_ARR}{BYTE_ARR}II)V", [6, 2, 2, 4, 5])
    m.return_object(6)

    m = c.add_method("modernTls", f"(){SSL_CONTEXT}")
    m.const_string(0, "TLSv1.3")
    m.invoke_static(SSL_CONTEXT, "getInstance", f"({STRING}){SSL_CONTEXT}", [0])
    m.move_result_object(1)
    m.return_object(1)


def _trust_all(dex: DexBuilder) -> None:
    """X509TrustManager whose check methods have empty bodies — CryptoGuard rule."""
    c = dex.add_class(TRUST_ALL_CLASS, interfaces=[X509_TRUST_MANAGER], source_file="TrustAllManager.java")
    _add_default_ctor(c, TRUST_ALL_CLASS)
    for name in ("checkClientTrusted", "checkServerTrusted"):
        m = c.add_method(name, f"({X509_CERT_ARR}{STRING})V", access=ACC_PUBLIC, locals_=0)
        m.return_void()                      # accepts every certificate
    m = c.add_method("getAcceptedIssuers", f"(){X509_CERT_ARR}", access=ACC_PUBLIC, locals_=1)
    m.const4(0, 0)
    m.return_object(0)


def _verify_all(dex: DexBuilder) -> None:
    """HostnameVerifier.verify returning a constant true."""
    c = dex.add_class(VERIFY_ALL_CLASS, interfaces=[HOSTNAME_VERIFIER], source_file="AllowAllVerifier.java")
    _add_default_ctor(c, VERIFY_ALL_CLASS)
    m = c.add_method("verify", f"({STRING}{SSL_SESSION})Z", access=ACC_PUBLIC, locals_=1)
    m.const4(0, 1)
    m.return_value(0)                        # returns true for every hostname


def _sdk_class(dex: DexBuilder) -> None:
    """
    The same MD5 misuse inside a bundled third-party package, so library
    attribution can be tested. CryptoGuard found most crypto flaws live here.
    """
    c = dex.add_class(SDK_CLASS, source_file="AFCrypto.java")
    m = c.add_method("hash", "()V")
    m.const_string(0, "MD5")
    m.invoke_static(MSG_DIGEST, "getInstance", f"({STRING}){MSG_DIGEST}", [0])
    m.move_result_object(1)
    m.return_void()


def crypto_dex() -> bytes:
    dex = DexBuilder()
    _weak_crypto(dex)
    _hardened_crypto(dex)
    _trust_all(dex)
    _verify_all(dex)
    _sdk_class(dex)
    return dex.build()
