"""
E4 — Cryptographic misuse engine.

Driven by call sites rather than by API names: for every invocation of a crypto
API the engine slices backwards from the relevant argument register to find the
constant that reaches it, then applies the rule. A detector that fired on
`Cipher.getInstance` alone would flag correct code just as loudly as broken code,
which is why the benign half of the test fixture exists.

Two rules (C08, C09) are class-shape rules rather than call-site rules: they look
for an implementation of a validation interface whose body does no validation.
"""
from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass

from ..attribution import classify
from ..base import Engine, EngineResult, Evidence, RuleMeta
from ..config import EngineConfig
from ..context import AnalysisContext
from ..enums import Confidence, EnvelopeFlag, EvidenceKind, Severity
from .rules import (
    ANDROID_KEYSTORE_MARKERS,
    MIN_SALT_BYTES,
    OBSOLETE_PROTOCOLS,
    PBKDF2_BROKEN_ITERATIONS,
    PBKDF2_WEAK_ITERATIONS,
    RSA_MIN_BITS,
    RULES,
    WEAK_HASH_ALGORITHMS,
    WEAK_MAC_ALGORITHMS,
    Transformation,
    normalise_algorithm,
)
from .slicing import Instr, MethodBody, SliceKind, SliceValue, resolve_register

log = logging.getLogger(__name__)

MSG_DIGEST = "Ljava/security/MessageDigest;"
MAC = "Ljavax/crypto/Mac;"
CIPHER = "Ljavax/crypto/Cipher;"
SSL_CONTEXT = "Ljavax/net/ssl/SSLContext;"
# Not a credential: this is the JCA class descriptor the engine watches for.
SECRET_KEY_SPEC = "Ljavax/crypto/spec/SecretKeySpec;"  # noqa: S105
IV_PARAM_SPEC = "Ljavax/crypto/spec/IvParameterSpec;"
GCM_PARAM_SPEC = "Ljavax/crypto/spec/GCMParameterSpec;"
PBE_KEY_SPEC = "Ljavax/crypto/spec/PBEKeySpec;"
PBE_PARAM_SPEC = "Ljavax/crypto/spec/PBEParameterSpec;"
SECURE_RANDOM = "Ljava/security/SecureRandom;"
UTIL_RANDOM = "Ljava/util/Random;"
MATH = "Ljava/lang/Math;"
KEY_STORE = "Ljava/security/KeyStore;"
KEY_PAIR_GENERATOR = "Ljava/security/KeyPairGenerator;"
KEY_GENERATOR = "Ljavax/crypto/KeyGenerator;"
X509_TRUST_MANAGER = "Ljavax/net/ssl/X509TrustManager;"
HOSTNAME_VERIFIER = "Ljavax/net/ssl/HostnameVerifier;"
MAX_FINDINGS = 400


@dataclass
class CallSite:
    """One invocation of a watched API, decoded and located."""
    body: MethodBody
    instr: Instr
    target: str                 # the invoked method reference

    @property
    def locator(self) -> str:
        return f"{self.body.locator} @{self.instr.offset:#06x}"

    def arg(self, n: int) -> int | None:
        args = self.instr.call_args
        return args[n] if n < len(args) else None

    def slice_arg(self, n: int) -> SliceValue:
        reg = self.arg(n)
        if reg is None:
            return SliceValue(SliceKind.UNKNOWN, detail=f"argument {n} not present")
        return resolve_register(self.body, self.instr.index, reg)


class CryptoEngine(Engine):
    engine_id = "E4_CRYPTO"
    name = "Cryptographic misuse"
    requires_dex = True
    rules = RULES

    def analyse(self, ctx: AnalysisContext, cfg: EngineConfig, out: EngineResult) -> None:
        self._package = ctx.metadata.package
        self._bodies: dict[str, MethodBody] = {}
        degraded = bool(ctx.flags & {EnvelopeFlag.OBFUSCATED, EnvelopeFlag.DYNAMIC_LOADING,
                                     EnvelopeFlag.REFLECTION_USED})
        self._cap = Confidence.MEDIUM if degraded else Confidence.HIGH
        out.stats["confidence_cap"] = self._cap.value

        handlers = (
            ((MSG_DIGEST, "getInstance"), self._digest),
            ((MAC, "getInstance"), self._mac),
            ((CIPHER, "getInstance"), self._cipher),
            ((SSL_CONTEXT, "getInstance"), self._ssl_context),
            ((SECRET_KEY_SPEC, "<init>"), self._secret_key_spec),
            ((IV_PARAM_SPEC, "<init>"), self._iv_param_spec),
            ((GCM_PARAM_SPEC, "<init>"), self._gcm_param_spec),
            ((PBE_KEY_SPEC, "<init>"), self._pbe_key_spec),
            ((PBE_PARAM_SPEC, "<init>"), self._pbe_param_spec),
            ((SECURE_RANDOM, "setSeed"), self._secure_random_seed),
            ((SECURE_RANDOM, "<init>"), self._secure_random_ctor),
            ((UTIL_RANDOM, "<init>"), self._weak_random),
            ((MATH, "random"), self._weak_random),
            ((KEY_STORE, "load"), self._keystore_load),
            ((KEY_PAIR_GENERATOR, "initialize"), self._keypair_initialize),
            ((KEY_GENERATOR, "init"), self._keygen_init),
        )

        call_sites = 0
        for (cls, meth), handler in handlers:
            if self.out_of_time(out):
                break
            for site in self._call_sites(ctx, cls, meth):
                call_sites += 1
                if len(out.findings) >= MAX_FINDINGS:
                    out.stats["truncated"] = True
                    break
                try:
                    handler(site, out)
                except Exception:  # noqa: BLE001 — one bad site must not kill the engine
                    log.exception("crypto handler failed at %s", site.locator)

        out.stats["call_sites_examined"] = call_sites
        self._check_validation_interfaces(ctx, out)
        self._keystore_advisory(ctx, out)

    # ------------------------------------------------------------------ discovery
    def _body_of(self, method_analysis) -> MethodBody | None:
        """
        Decode the body of a MethodAnalysis, cached per method.

        `get_xref_from()` yields MethodAnalysis objects, so the EncodedMethod that
        actually carries the bytecode has to be fetched with `get_method()`.
        """
        class_name = str(method_analysis.class_name)
        key = f"{class_name}->{method_analysis.name}{method_analysis.descriptor}"
        if key not in self._bodies:
            try:
                encoded = method_analysis.get_method()
            except Exception:  # noqa: BLE001
                self._bodies[key] = None
                return None
            if encoded is None or not hasattr(encoded, "get_instructions"):
                self._bodies[key] = None
                return None
            self._bodies[key] = MethodBody.from_encoded(class_name, encoded)
        return self._bodies[key]

    def _call_sites(self, ctx: AnalysisContext, cls: str, meth: str) -> Iterator[CallSite]:
        """
        Every invocation of `cls->meth` anywhere in the DEX.

        find_methods takes regular expressions, so results are filtered on exact
        equality afterwards rather than trusting the pattern to be anchored.
        """
        try:
            matches = list(ctx.analysis.find_methods(classname=cls, methodname=meth))
        except Exception as exc:  # noqa: BLE001
            log.debug("find_methods(%s, %s) failed: %s", cls, meth, exc)
            return
        for ma in matches:
            if str(ma.class_name) != cls or str(ma.name) != meth:
                continue
            try:
                xrefs = list(ma.get_xref_from())
            except Exception as exc:  # noqa: BLE001 — one unreadable xref set, not a scan failure
                log.debug("xrefs unavailable for %s->%s: %s", cls, meth, exc)
                continue
            for _caller_cls, caller, offset in xrefs:
                body = self._body_of(caller)
                if body is None:
                    continue
                instr = body.at(int(offset))
                if instr is None or not instr.is_invoke:
                    continue
                yield CallSite(body=body, instr=instr, target=instr.ref or f"{cls}->{meth}")

    # ------------------------------------------------------------------ emit helper
    def _report(self, out: EngineResult, rule_id: str, site: CallSite, *,
                summary: str, sliced: SliceValue | None = None,
                severity: Severity | None = None,
                confidence: Confidence = Confidence.HIGH,
                description_suffix: str = "", **extra) -> None:
        attribution, sdk = classify(site.body.class_name, self._package)
        conf = confidence if confidence.rank <= self._cap.rank else self._cap
        provenance = list(sliced.provenance) if sliced else []
        meta: RuleMeta = RULES[rule_id]
        detail = {
            "class": site.body.class_name,
            "method": site.body.method_name,
            "descriptor": site.body.descriptor,
            "offset": site.instr.offset,
            "target": site.target,
            "slice_kind": sliced.kind.value if sliced else None,
            "slice_value": _jsonable(sliced.value) if sliced else None,
            "slice_detail": sliced.detail if sliced else None,
            "provenance": provenance,
        }
        self.emit(
            out, rule_id,
            [Evidence(
                kind=EvidenceKind.CODE_SITE,
                locator=site.locator,
                summary=summary,
                snippet=site.body.window(site.instr.index),
                detail=detail,
            )],
            severity=severity, confidence=conf,
            title=f"{meta.title}: {summary}"[:200],
            description=meta.description + (f" {description_suffix}" if description_suffix else ""),
            attribution=attribution, sdk_name=sdk,
            fingerprint_key=f"{site.body.class_name}->{site.body.method_name}:{rule_id}:{summary[:40]}",
            **extra,
        )

    # ------------------------------------------------------------------ C01 / C10 / C02 / C11
    def _digest(self, site: CallSite, out: EngineResult) -> None:
        v = site.slice_arg(0)
        if v.kind != SliceKind.STRING:
            return
        algo = normalise_algorithm(v.value)
        if algo in WEAK_HASH_ALGORITHMS:
            self._report(out, "C01_WEAK_HASH", site, sliced=v,
                         summary=f'MessageDigest.getInstance("{v.value}")',
                         description_suffix=f"The requested algorithm is {algo}.",
                         algorithm=algo)

    def _mac(self, site: CallSite, out: EngineResult) -> None:
        v = site.slice_arg(0)
        if v.kind != SliceKind.STRING:
            return
        algo = normalise_algorithm(v.value)
        if algo in WEAK_MAC_ALGORITHMS:
            self._report(out, "C01_WEAK_HASH", site, sliced=v, severity=Severity.MEDIUM,
                         summary=f'Mac.getInstance("{v.value}")',
                         description_suffix=f"HMAC built on {algo} is weaker than HMAC-SHA256.",
                         algorithm=algo)

    def _cipher(self, site: CallSite, out: EngineResult) -> None:
        v = site.slice_arg(0)
        if v.kind != SliceKind.STRING:
            return
        t = Transformation.parse(str(v.value))
        if t.is_broken_algorithm:
            self._report(out, "C10_BROKEN_CIPHER", site, sliced=v,
                         summary=f'Cipher.getInstance("{t.raw}")',
                         description_suffix=f"The cipher algorithm is {t.algorithm}.",
                         algorithm=t.algorithm, mode=t.mode, padding=t.padding)
        if t.is_explicit_ecb:
            self._report(out, "C02_ECB_MODE", site, sliced=v,
                         summary=f'Cipher.getInstance("{t.raw}")',
                         description_suffix=f"{t.algorithm} is used in ECB mode.",
                         algorithm=t.algorithm, mode=t.mode)
        elif t.defaults_to_ecb:
            self._report(out, "C02_ECB_DEFAULT", site, sliced=v,
                         summary=f'Cipher.getInstance("{t.raw}") with no mode',
                         description_suffix=f"{t.algorithm} with no mode resolves to ECB.",
                         algorithm=t.algorithm)
        if t.is_rsa_without_oaep:
            self._report(out, "C11_WEAK_ASYMMETRIC", site, sliced=v,
                         summary=f'Cipher.getInstance("{t.raw}") without OAEP padding',
                         description_suffix=f"Padding is {t.padding or 'unspecified (PKCS#1 v1.5)'}.",
                         algorithm=t.algorithm, padding=t.padding)

    def _ssl_context(self, site: CallSite, out: EngineResult) -> None:
        v = site.slice_arg(0)
        if v.kind != SliceKind.STRING:
            return
        proto = normalise_algorithm(v.value)
        severity = OBSOLETE_PROTOCOLS.get(proto)
        if severity is not None:
            self._report(out, "C13_OBSOLETE_TLS", site, sliced=v, severity=severity,
                         summary=f'SSLContext.getInstance("{v.value}")',
                         description_suffix=f"The requested protocol is {v.value}.",
                         protocol=proto)

    # ------------------------------------------------------------------ C04 / C03
    def _secret_key_spec(self, site: CallSite, out: EngineResult) -> None:
        key = site.slice_arg(0)
        algo = site.slice_arg(1)
        algo_text = str(algo.value) if algo.kind == SliceKind.STRING else "unknown"
        if key.is_constant:
            self._report(out, "C04_HARDCODED_KEY", site, sliced=key,
                         summary=f"SecretKeySpec built from a constant ({algo_text})",
                         description_suffix=f"Key material: {key.text()}.",
                         algorithm=algo_text)
        elif key.kind == SliceKind.FROM_WEAK_RANDOM:
            self._report(out, "C05_INSECURE_RANDOM", site, sliced=key,
                         summary=f"SecretKeySpec built from java.util.Random ({algo_text})",
                         description_suffix="The key bytes come from a predictable generator.",
                         algorithm=algo_text)

    def _iv_param_spec(self, site: CallSite, out: EngineResult) -> None:
        iv = site.slice_arg(0)
        if iv.is_constant:
            self._report(out, "C03_STATIC_IV", site, sliced=iv,
                         summary="IvParameterSpec built from a constant",
                         description_suffix=(iv.detail or "") + ".")
        elif iv.kind == SliceKind.FROM_WEAK_RANDOM:
            self._report(out, "C05_INSECURE_RANDOM", site, sliced=iv, severity=Severity.MEDIUM,
                         summary="IV generated with java.util.Random",
                         description_suffix="IV bytes come from a predictable generator.")

    def _gcm_param_spec(self, site: CallSite, out: EngineResult) -> None:
        # GCMParameterSpec(int tLen, byte[] src)
        iv = site.slice_arg(1)
        if iv.is_constant:
            self._report(out, "C03_STATIC_IV", site, sliced=iv, severity=Severity.HIGH,
                         summary="GCM nonce built from a constant",
                         description_suffix="A repeated GCM nonce under one key permits message forgery.")

    # ------------------------------------------------------------------ C07
    def _pbe_key_spec(self, site: CallSite, out: EngineResult) -> None:
        # PBEKeySpec(char[] password, byte[] salt, int iterationCount[, int keyLength])
        if len(site.instr.call_args) < 3:
            return
        salt = site.slice_arg(1)
        iterations = site.slice_arg(2)
        problems: list[str] = []
        severity = Severity.MEDIUM

        if iterations.kind == SliceKind.INT and isinstance(iterations.value, int):
            n = iterations.value
            if n < PBKDF2_BROKEN_ITERATIONS:
                problems.append(f"iteration count {n:,} is far below any safe level")
                severity = Severity.HIGH
            elif n < PBKDF2_WEAK_ITERATIONS:
                problems.append(f"iteration count {n:,} is below current guidance "
                                f"({PBKDF2_WEAK_ITERATIONS:,})")
        if salt.is_constant:
            problems.append("the salt is a compile-time constant")
            severity = Severity.HIGH
        elif salt.kind == SliceKind.CONST_ARRAY:
            problems.append("the salt array holds constant bytes")
            severity = Severity.HIGH
        if (salt.kind == SliceKind.CONST_ARRAY and isinstance(salt.value, list)
                and len(salt.value) < MIN_SALT_BYTES):
            problems.append(f"the salt is only {len(salt.value)} bytes")

        if problems:
            self._report(out, "C07_WEAK_PBE", site, sliced=iterations, severity=severity,
                         summary="PBEKeySpec with weak parameters",
                         description_suffix="Detected: " + "; ".join(problems) + ".",
                         problems=problems,
                         iterations=iterations.value if iterations.kind == SliceKind.INT else None)

    def _pbe_param_spec(self, site: CallSite, out: EngineResult) -> None:
        # PBEParameterSpec(byte[] salt, int iterationCount)
        salt = site.slice_arg(0)
        iterations = site.slice_arg(1)
        if salt.is_constant or (iterations.kind == SliceKind.INT
                                and isinstance(iterations.value, int)
                                and iterations.value < PBKDF2_BROKEN_ITERATIONS):
            self._report(out, "C07_WEAK_PBE", site, sliced=salt,
                         summary="PBEParameterSpec with a constant salt or low iteration count")

    # ------------------------------------------------------------------ C05 / C06
    def _secure_random_seed(self, site: CallSite, out: EngineResult) -> None:
        seed = site.slice_arg(0)
        if seed.is_constant:
            self._report(out, "C06_SEEDED_SECURE_RANDOM", site, sliced=seed,
                         summary="SecureRandom.setSeed with a constant",
                         description_suffix=f"Seed: {seed.text()}.")

    def _secure_random_ctor(self, site: CallSite, out: EngineResult) -> None:
        if not site.instr.call_args:
            return                       # the no-argument constructor is correct usage
        seed = site.slice_arg(0)
        if seed.is_constant:
            self._report(out, "C06_SEEDED_SECURE_RANDOM", site, sliced=seed,
                         summary="SecureRandom constructed with a constant seed",
                         description_suffix=f"Seed: {seed.text()}.")

    def _weak_random(self, site: CallSite, out: EngineResult) -> None:
        """
        java.util.Random is only a finding in a security context, so the method
        must also touch a crypto or token API. Reporting every use would bury the
        real ones under game logic and UI animation.
        """
        if not self._is_security_context(site.body):
            return
        self._report(out, "C05_INSECURE_RANDOM", site,
                     summary=f"{site.target.split('(')[0]} used in a method that performs cryptography",
                     confidence=Confidence.MEDIUM,
                     description_suffix="The enclosing method also calls a cryptographic API.")

    _CRYPTO_MARKERS = ("Ljavax/crypto/", "Ljava/security/", "Ljavax/net/ssl/")

    def _is_security_context(self, body: MethodBody) -> bool:
        for ins in body.instrs:
            if ins.is_invoke and ins.ref and ins.ref.startswith(self._CRYPTO_MARKERS):
                if not ins.ref.startswith(UTIL_RANDOM):
                    return True
        name = body.method_name.lower()
        return any(w in name for w in ("key", "token", "secret", "crypt", "nonce", "iv", "salt", "session"))

    # ------------------------------------------------------------------ C12 / C11
    def _keystore_load(self, site: CallSite, out: EngineResult) -> None:
        # KeyStore.load(InputStream stream, char[] password)
        pw = site.slice_arg(1)
        if pw.is_constant:
            self._report(out, "C12_HARDCODED_KEYSTORE_PASSWORD", site, sliced=pw,
                         summary="KeyStore.load with a literal password",
                         description_suffix=f"Password: {pw.text()}.")

    def _keypair_initialize(self, site: CallSite, out: EngineResult) -> None:
        size = site.slice_arg(0)
        if size.kind == SliceKind.INT and isinstance(size.value, int) and 0 < size.value < RSA_MIN_BITS:
            self._report(out, "C11_WEAK_ASYMMETRIC", site, sliced=size, severity=Severity.HIGH,
                         summary=f"KeyPairGenerator.initialize({size.value})",
                         description_suffix=f"The key size is {size.value} bits.",
                         key_bits=size.value)

    def _keygen_init(self, site: CallSite, out: EngineResult) -> None:
        size = site.slice_arg(0)
        if size.kind == SliceKind.INT and isinstance(size.value, int) and 0 < size.value < 128:
            self._report(out, "C10_BROKEN_CIPHER", site, sliced=size, severity=Severity.HIGH,
                         summary=f"KeyGenerator.init({size.value}) — key too short",
                         description_suffix=f"A {size.value}-bit symmetric key is inadequate.",
                         key_bits=size.value)

    # ------------------------------------------------------------------ C08 / C09
    def _check_validation_interfaces(self, ctx: AnalysisContext, out: EngineResult) -> None:
        """
        A TrustManager or HostnameVerifier that performs no validation. These are
        class-shape rules: the finding is the absence of logic, not a bad argument.
        """
        checked = 0
        for cls in _safe_classes(ctx):
            try:
                if cls.is_external():
                    continue
                implements = set(cls.implements or ())
            except Exception as exc:  # noqa: BLE001 — skip a class we cannot introspect
                log.debug("could not read interfaces of a class: %s", exc)
                continue
            name = str(cls.name)

            if X509_TRUST_MANAGER in implements:
                checked += 1
                for encoded in _safe_methods(cls):
                    mname = encoded.get_name()
                    if mname not in ("checkServerTrusted", "checkClientTrusted"):
                        continue
                    body = MethodBody.from_encoded(name, encoded)
                    if body is None or not _is_empty_body(body):
                        continue
                    which = "server" if mname == "checkServerTrusted" else "client"
                    self._report_class(
                        out, "C08_TRUST_ALL_MANAGER", name, body,
                        summary=f"{name.strip('L;').replace('/', '.')}.{mname} has an empty body",
                        description_suffix=f"Certificate validation for the {which} is a no-op.",
                    )

            if HOSTNAME_VERIFIER in implements:
                checked += 1
                for encoded in _safe_methods(cls):
                    if encoded.get_name() != "verify":
                        continue
                    body = MethodBody.from_encoded(name, encoded)
                    if body is None or not _returns_constant_true(body):
                        continue
                    self._report_class(
                        out, "C09_PERMISSIVE_HOSTNAME_VERIFIER", name, body,
                        summary=f"{name.strip('L;').replace('/', '.')}.verify always returns true",
                        description_suffix="Hostname checking is unconditionally bypassed.",
                    )
        out.stats["validation_classes_checked"] = checked

    def _report_class(self, out: EngineResult, rule_id: str, class_name: str,
                      body: MethodBody, *, summary: str, description_suffix: str) -> None:
        attribution, sdk = classify(class_name, self._package)
        meta: RuleMeta = RULES[rule_id]
        conf = Confidence.HIGH if self._cap == Confidence.HIGH else self._cap
        self.emit(
            out, rule_id,
            [Evidence(
                kind=EvidenceKind.CODE_SITE,
                locator=body.locator,
                summary=summary,
                snippet=body.window(0, before=0, after=len(body.instrs)),
                detail={"class": class_name, "method": body.method_name,
                        "descriptor": body.descriptor,
                        "body": [i.disasm() for i in body.instrs]},
            )],
            confidence=conf,
            title=f"{meta.title}: {class_name.strip('L;').rsplit('/', 1)[-1]}",
            description=meta.description + " " + description_suffix,
            attribution=attribution, sdk_name=sdk,
            fingerprint_key=f"{class_name}:{body.method_name}:{rule_id}",
        )

    # ------------------------------------------------------------------ C14
    def _keystore_advisory(self, ctx: AnalysisContext, out: EngineResult) -> None:
        """Advisory: keys are built in memory and the Android Keystore is never used."""
        builds_keys = any(f.rule_id in ("C04_HARDCODED_KEY",) for f in out.findings)
        saw_spec = builds_keys or any(
            True for _ in self._call_sites(ctx, SECRET_KEY_SPEC, "<init>"))
        if not saw_spec:
            return
        try:
            strings = {str(s.get_value()) for s in ctx.analysis.get_strings()}
        except Exception:  # noqa: BLE001
            strings = set()
        if any(marker in s for s in strings for marker in ANDROID_KEYSTORE_MARKERS):
            out.stats["android_keystore_used"] = True
            return
        out.stats["android_keystore_used"] = False
        meta = RULES["C14_NO_HARDWARE_KEYSTORE"]
        self.emit(
            out, "C14_NO_HARDWARE_KEYSTORE",
            [Evidence(
                kind=EvidenceKind.CODE_SITE,
                locator=f"{ctx.metadata.package}:keystore-usage",
                summary="SecretKeySpec is used and no Android Keystore reference was found",
                detail={"markers_searched": list(ANDROID_KEYSTORE_MARKERS)},
            )],
            confidence=Confidence.MEDIUM,
            description=meta.description,
            fingerprint_key="C14:global",
        )


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _is_empty_body(body: MethodBody) -> bool:
    """A method whose only instruction is a bare return performs no validation."""
    meaningful = [i for i in body.instrs if not i.name.startswith("nop")]
    return len(meaningful) == 1 and meaningful[0].name.startswith("return")


def _returns_constant_true(body: MethodBody) -> bool:
    """`const/4 vX, 1` followed by `return vX`, with nothing else of substance."""
    meaningful = [i for i in body.instrs if not i.name.startswith("nop")]
    if len(meaningful) != 2:
        return False
    load, ret = meaningful
    return (load.name.startswith("const") and load.literal == 1
            and ret.name == "return" and ret.regs and load.regs
            and ret.regs[0] == load.regs[0])


def _safe_classes(ctx: AnalysisContext):
    try:
        return list(ctx.analysis.get_classes())
    except Exception:  # noqa: BLE001
        return []


def _safe_methods(cls):
    try:
        vm_class = cls.get_vm_class()
        return list(vm_class.get_methods())
    except Exception:  # noqa: BLE001
        return []


def _jsonable(value):
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return str(value)
