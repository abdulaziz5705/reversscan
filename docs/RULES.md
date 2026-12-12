# Rule catalogue

**Generated** from the engine registry by `python -m apkaudit.standards.rules_doc`. Do not edit by hand — `tests/engines/test_rules_doc.py` fails if this file drifts from the registry. 60 rules across 6 engines.

Every rule carries its standards mapping (OWASP MASVS 2.1.0 control, MASWE weakness, CWE, and the MASTG test it partially covers where one applies). Severity is the rule's default; a finding may carry a different severity when the evidence warrants it, and a separate confidence states how strong the static evidence is.

## E1_MANIFEST — Manifest & configuration

| Rule | Title | Severity | Standards |
|---|---|---|---|
| `M01_DEBUGGABLE` | Application is debuggable | HIGH | MASVS-RESILIENCE-4 MASVS-CODE-4; MASWE-0067; CWE-489; MASTG-TEST-0226 |
| `M03_CLEARTEXT_TRAFFIC` | Cleartext (HTTP) network traffic is permitted | HIGH | MASVS-NETWORK-1; MASWE-0050; CWE-319; MASTG-TEST-0024 |
| `M04_NSC_USER_TRUST_ANCHORS` | Network Security Config trusts user-installed certificates | HIGH | MASVS-NETWORK-1; MASWE-0052; CWE-295; MASTG-TEST-0021 |
| `M12_PROVIDER_GRANT_URI` | Exported ContentProvider grants URI permissions without a permission | HIGH | MASVS-PLATFORM-1; CWE-926 |
| `M02_ALLOW_BACKUP` | Application data can be backed up via ADB | MEDIUM | MASVS-STORAGE-1; MASWE-0004; CWE-530; MASTG-TEST-0262 |
| `M06_EXPORTED_COMPONENT` | Exported component without permission protection | MEDIUM | MASVS-PLATFORM-1; MASWE-0070; CWE-926; MASTG-TEST-0029 |
| `M07_WEAK_CUSTOM_PERMISSION` | Custom permission with weak protection level | MEDIUM | MASVS-PLATFORM-1; CWE-276 |
| `M09_STALE_TARGET_SDK` | targetSdkVersion lags current platform hardening | MEDIUM | MASVS-CODE-1; MASWE-0077; CWE-1104 |
| `M10_SHARED_USER_ID` | sharedUserId is set | MEDIUM | MASVS-STORAGE-1; CWE-250 |
| `M15_SENSITIVE_PERMISSIONS` | Highly sensitive capability permission requested | MEDIUM | MASVS-PRIVACY-1; CWE-250 |
| `M05_NSC_DEBUG_OVERRIDES` | Network Security Config ships debug overrides | LOW | MASVS-NETWORK-1; CWE-489 |
| `M08_LOW_MIN_SDK` | Low minSdkVersion permits installation on unsupported Android versions | LOW | MASVS-CODE-1; MASWE-0077; CWE-1104 |
| `M11_TASK_HIJACK` | Activity configuration susceptible to task hijacking (StrandHogg) | LOW | MASVS-PLATFORM-3; CWE-1021 |
| `M13_UNVERIFIED_DEEP_LINK` | HTTP(S) deep link without App Links verification | LOW | MASVS-PLATFORM-1; MASWE-0071; CWE-939; MASTG-TEST-0028 |
| `M16_NO_NSC` | No Network Security Config declared | LOW | MASVS-NETWORK-1; MASTG-TEST-0024 |
| `M14_DANGEROUS_PERMISSIONS` | Dangerous permissions requested (inventory) | INFO | MASVS-PRIVACY-1; MASWE-0117 |
| `M17_TAPJACKING_ABSENT` | No activity declares tapjacking protection | INFO | MASVS-PLATFORM-1; MASWE-0084; CWE-1021; MASTG-TEST-0032 |

## E6_SIGNATURE — Signing & integrity

| Rule | Title | Severity | Standards |
|---|---|---|---|
| `S01_UNSIGNED` | APK is not signed | CRITICAL | MASVS-RESILIENCE-2; CWE-347 |
| `S03_DEBUG_CERT` | APK signed with the Android debug certificate | CRITICAL | MASVS-RESILIENCE-2; CWE-321; MASTG-TEST-0224 |
| `S02_V1_ONLY` | APK signed with v1 (JAR) scheme only | HIGH | MASVS-RESILIENCE-2; MASWE-0104; CWE-347; MASTG-TEST-0224 |
| `S04_WEAK_KEY` | Signing key below recommended strength | MEDIUM | MASVS-CRYPTO-2; CWE-326 |
| `S06_CERT_VALIDITY` | Signing certificate validity problem | MEDIUM | MASVS-RESILIENCE-2; CWE-298 |
| `S05_SHA1_SIGNATURE` | Certificate signed with SHA-1 | LOW | MASVS-CRYPTO-1; CWE-327 CWE-328 |
| `S07_SIGNER_INFO` | Signer certificate details (informational) | INFO | MASVS-RESILIENCE-2 |

## E5_SECRETS — Secrets & embedded credentials

| Rule | Title | Severity | Standards |
|---|---|---|---|
| `K03_PRIVATE_KEY_MATERIAL` | Private key material shipped in the package | CRITICAL | MASVS-CRYPTO-2 MASVS-STORAGE-1; MASWE-0018; CWE-798 CWE-321; MASTG-TEST-0203 |
| `K05_BACKEND_CREDENTIAL` | Server-side credential in a mobile client | CRITICAL | MASVS-STORAGE-1 MASVS-AUTH-1; MASWE-0013; CWE-798 CWE-668 |
| `K01_HARDCODED_CREDENTIAL` | Hardcoded credential in the application package | HIGH | MASVS-STORAGE-1 MASVS-CRYPTO-2; MASWE-0013; CWE-798 CWE-321 CWE-312; MASTG-TEST-0203 |
| `K04_CREDENTIAL_IN_URL` | Credential embedded in a URL | HIGH | MASVS-NETWORK-1 MASVS-STORAGE-1; CWE-798 CWE-522 |
| `K02_HIGH_ENTROPY_SECRET` | High-entropy value in a credential context | LOW | MASVS-STORAGE-1; MASWE-0013; CWE-798 |
| `K06_UNVERIFIED_ENDPOINT` | Backend endpoint whose access control must be verified | LOW | MASVS-AUTH-1; CWE-284 |

## E2_CODE_PATTERN — Code pattern

*requires DEX.*

| Rule | Title | Severity | Standards |
|---|---|---|---|
| `P01_WORLD_READABLE_PREFS` | Shared preferences created in a world-readable or -writable mode | HIGH | MASVS-STORAGE-2 MASVS-PLATFORM-2; MASWE-0008; CWE-276; MASTG-TEST-0001 |
| `W01_JS_ENABLED_WITH_BRIDGE` | WebView exposes a JavaScript interface to loaded content | HIGH | MASVS-PLATFORM-2 MASVS-CODE-4; MASWE-0069; CWE-749; MASTG-TEST-0031 |
| `W03_IGNORE_SSL_ERRORS` | WebView proceeds past TLS certificate errors | HIGH | MASVS-NETWORK-1 MASVS-NETWORK-2; MASWE-0052; CWE-295; MASTG-TEST-0028 |
| `P02_DYNAMIC_CODE_LOADING` | Application loads code at runtime | MEDIUM | MASVS-CODE-4 MASVS-RESILIENCE-3; MASWE-0071; CWE-494; MASTG-TEST-0030 |
| `P03_RUNTIME_EXEC` | Application executes an external command | MEDIUM | MASVS-CODE-4; MASWE-0070; CWE-78 |
| `P06_SQL_IN_CONTENT_PROVIDER` | ContentProvider builds raw SQL that may be reachable from other apps | MEDIUM | MASVS-PLATFORM-2 MASVS-CODE-4; MASWE-0025; CWE-89; MASTG-TEST-0019 |
| `W02_FILE_ACCESS_WITH_JS` | WebView allows file-system access with JavaScript enabled | MEDIUM | MASVS-PLATFORM-2; MASWE-0070; CWE-200; MASTG-TEST-0033 |
| `P04_EXTERNAL_STORAGE_WRITE` | Application writes to shared external storage | LOW | MASVS-STORAGE-2; MASWE-0007; CWE-200 |
| `P05_INSTALL_PACKAGES_INTENT` | Application installs packages from an unverified source | LOW | MASVS-CODE-4; CWE-494 |
| `W04_DEBUG_WEBVIEW_ENABLED` | WebView contents debugging is enabled | LOW | MASVS-RESILIENCE-4; MASWE-0067; CWE-489 |

## E4_CRYPTO — Cryptographic misuse

*requires DEX.*

| Rule | Title | Severity | Standards |
|---|---|---|---|
| `C04_HARDCODED_KEY` | Hardcoded cryptographic key | CRITICAL | MASVS-CRYPTO-2 MASVS-STORAGE-1; MASWE-0014; CWE-321 CWE-798; MASTG-TEST-0014 |
| `C08_TRUST_ALL_MANAGER` | TrustManager that accepts every certificate | CRITICAL | MASVS-NETWORK-1 MASVS-NETWORK-2; MASWE-0052; CWE-295 CWE-297; MASTG-TEST-0021 |
| `C09_PERMISSIVE_HOSTNAME_VERIFIER` | HostnameVerifier that accepts every hostname | CRITICAL | MASVS-NETWORK-1; MASWE-0053; CWE-295 CWE-297; MASTG-TEST-0021 |
| `C01_WEAK_HASH` | Broken or weak hash algorithm | HIGH | MASVS-CRYPTO-1; MASWE-0020; CWE-327 CWE-328; MASTG-TEST-0209 |
| `C02_ECB_DEFAULT` | Cipher requested without a mode, defaulting to ECB | HIGH | MASVS-CRYPTO-1; MASWE-0022; CWE-327; MASTG-TEST-0210 |
| `C02_ECB_MODE` | Block cipher used in ECB mode | HIGH | MASVS-CRYPTO-1; MASWE-0022; CWE-327; MASTG-TEST-0210 |
| `C05_INSECURE_RANDOM` | Non-cryptographic random number generator in a security context | HIGH | MASVS-CRYPTO-1; MASWE-0027; CWE-330 CWE-338; MASTG-TEST-0204 |
| `C07_WEAK_PBE` | Weak password-based key derivation | HIGH | MASVS-CRYPTO-1 MASVS-AUTH-1; MASWE-0024; CWE-916 CWE-760 CWE-326 |
| `C10_BROKEN_CIPHER` | Broken or obsolete cipher algorithm | HIGH | MASVS-CRYPTO-1; MASWE-0021; CWE-327 CWE-326; MASTG-TEST-0210 |
| `C12_HARDCODED_KEYSTORE_PASSWORD` | Hardcoded keystore or key password | HIGH | MASVS-CRYPTO-2 MASVS-STORAGE-1; MASWE-0014; CWE-798 CWE-259 |
| `C03_STATIC_IV` | Static or zero initialisation vector | MEDIUM | MASVS-CRYPTO-1; MASWE-0023; CWE-329 CWE-330 |
| `C06_SEEDED_SECURE_RANDOM` | SecureRandom seeded with a constant | MEDIUM | MASVS-CRYPTO-1; MASWE-0027; CWE-335 CWE-336 |
| `C11_WEAK_ASYMMETRIC` | Weak asymmetric cryptography configuration | MEDIUM | MASVS-CRYPTO-1; MASWE-0021; CWE-780 CWE-326 CWE-327 |
| `C13_OBSOLETE_TLS` | Obsolete TLS or SSL protocol version requested | MEDIUM | MASVS-NETWORK-1; MASWE-0050; CWE-327 CWE-757; MASTG-TEST-0019 |
| `C14_NO_HARDWARE_KEYSTORE` | Key material handled outside the Android Keystore (advisory) | INFO | MASVS-CRYPTO-2; MASWE-0017; CWE-522 |

## E3_PRIVACY_FLOW — Privacy data-flow

*requires DEX.*

| Rule | Title | Severity | Standards |
|---|---|---|---|
| `P01_SENSITIVE_DATA_EGRESS` | Sensitive data reaches an egress channel | HIGH | MASVS-PRIVACY-1 MASVS-PRIVACY-3; MASWE-0108; CWE-200 CWE-359; MASTG-TEST-0206 |
| `P05_SDK_DATA_COLLECTION` | Sensitive data passed to a third-party analytics SDK | HIGH | MASVS-PRIVACY-1 MASVS-PRIVACY-3; MASWE-0108; CWE-200 CWE-359 |
| `P04_SENSITIVE_DATA_IN_LOG` | Sensitive data written to the system log | MEDIUM | MASVS-STORAGE-2 MASVS-PRIVACY-1; MASWE-0002; CWE-532 CWE-359; MASTG-TEST-0003 |
| `P02_PERMISSION_UNUSED` | Declared permission is never exercised in code | LOW | MASVS-PRIVACY-1; MASWE-0117; CWE-250 CWE-272 |
| `P03_SENSITIVE_API_NO_EGRESS` | Sensitive API used with no egress path found | INFO | MASVS-PRIVACY-1; CWE-359 |
