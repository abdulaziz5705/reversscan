"""
Tests for the DEX assembler itself.

The assembler is test infrastructure, so it needs its own tests: if it emits
subtly malformed DEX, every engine test built on it becomes meaningless. These
assert that androguard — the same parser the engines use — reads back exactly
what was written.
"""
import pytest

from apkaudit.engines.unpack.apk_loader import load_apk
from tests.fixtures.apk_builder import activity, build_apk, manifest
from tests.fixtures.dex_builder import (
    ACC_PUBLIC,
    ACC_STATIC,
    DexBuilder,
    _mutf8,
    _parse_proto,
    _shorty,
    uleb128,
)
from tests.fixtures.dex_fixtures import (
    HARDENED_CLASS,
    SDK_CLASS,
    TRUST_ALL_CLASS,
    VERIFY_ALL_CLASS,
    VULNERABLE_CLASS,
    crypto_dex,
)

STRING = "Ljava/lang/String;"
MSG_DIGEST = "Ljava/security/MessageDigest;"


# -- primitives ----------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    (0, b"\x00"), (1, b"\x01"), (127, b"\x7f"),
    (128, b"\x80\x01"), (300, b"\xac\x02"), (0x3FFF, b"\xff\x7f"),
])
def test_uleb128(value, expected):
    assert uleb128(value) == expected


def test_uleb128_rejects_negative():
    with pytest.raises(ValueError):
        uleb128(-1)


def test_mutf8_encodes_nul_as_two_bytes():
    assert _mutf8("a\x00b") == b"a\xc0\x80b\x00"
    assert _mutf8("hi") == b"hi\x00"


@pytest.mark.parametrize("proto,ret,args", [
    ("()V", "V", []),
    ("(Ljava/lang/String;)V", "V", ["Ljava/lang/String;"]),
    ("([BLjava/lang/String;)V", "V", ["[B", "Ljava/lang/String;"]),
    ("([CII)V", "V", ["[C", "I", "I"]),
    ("([[Ljava/lang/Object;)I", "I", ["[[Ljava/lang/Object;"]),
])
def test_parse_proto(proto, ret, args):
    assert _parse_proto(proto) == (ret, args)


def test_parse_proto_rejects_malformed():
    with pytest.raises(ValueError):
        _parse_proto("no-parens")


def test_shorty():
    assert _shorty("V", ["Ljava/lang/String;", "I"]) == "VLI"
    assert _shorty("[B", []) == "L"


# -- single class round trip ---------------------------------------------------

@pytest.fixture(scope="module")
def simple_dex() -> bytes:
    d = DexBuilder()
    c = d.add_class("Lcom/example/T;", source_file="T.java")
    m = c.add_method("hash", "()V")
    m.const_string(0, "MD5")
    m.invoke_static(MSG_DIGEST, "getInstance", f"({STRING}){MSG_DIGEST}", [0])
    m.move_result_object(1)
    m.return_void()
    caller = c.add_method("caller", "()V")
    caller.invoke_static("Lcom/example/T;", "hash", "()V", [])
    caller.return_void()
    return d.build()


def test_header_is_wellformed(simple_dex):
    import hashlib
    import struct
    import zlib
    assert simple_dex[:8] == b"dex\n035\x00"
    checksum, = struct.unpack_from("<I", simple_dex, 8)
    assert checksum == zlib.adler32(simple_dex[12:]) & 0xFFFFFFFF
    assert simple_dex[12:32] == hashlib.sha1(simple_dex[32:]).digest()
    file_size, header_size, endian = struct.unpack_from("<III", simple_dex, 32)
    assert file_size == len(simple_dex)
    assert header_size == 0x70
    assert endian == 0x12345678


def test_androguard_reads_back_the_instructions(simple_dex):
    from androguard.core.dex import DEX
    dx = DEX(simple_dex)
    methods = {m.get_name(): m for c in dx.get_classes() for m in c.get_methods()}
    assert set(methods) == {"hash", "caller"}
    body = [(i.get_name(), i.get_output().strip()) for i in methods["hash"].get_instructions()]
    assert body == [
        ("const-string", 'v0, "MD5"'),
        ("invoke-static", f"v0, {MSG_DIGEST}->getInstance({STRING}){MSG_DIGEST}"),
        ("move-result-object", "v1"),
        ("return-void", ""),
    ]


# -- the crypto fixture, through the real APK pipeline -------------------------

@pytest.fixture(scope="session")
def crypto_apk(tmp_path_factory):
    p = tmp_path_factory.mktemp("apks") / "crypto.apk"
    mf = manifest("com.example.vuln", components=[activity("com.example.vuln.MainActivity", main=True)])
    p.write_bytes(build_apk(mf, {"classes.dex": crypto_dex()}))
    return p


@pytest.fixture(scope="session")
def crypto_loaded(crypto_apk):
    return load_apk(str(crypto_apk))


def test_crypto_apk_loads_with_dex(crypto_loaded):
    assert crypto_loaded.has_dex
    assert crypto_loaded.apk.get_package() == "com.example.vuln"


def test_all_fixture_classes_are_present(crypto_loaded):
    names = {str(c.name) for c in crypto_loaded.analysis.get_classes()}
    for expected in (VULNERABLE_CLASS, HARDENED_CLASS, TRUST_ALL_CLASS, VERIFY_ALL_CLASS, SDK_CLASS):
        assert expected in names, f"{expected} missing"


def test_declared_classes_are_not_external(crypto_loaded):
    """
    An external ClassAnalysis means androguard saw only a reference, not a
    definition — i.e. our class_def or class_data emission is wrong.
    """
    by_name = {str(c.name): c for c in crypto_loaded.analysis.get_classes()}
    for declared in (VULNERABLE_CLASS, HARDENED_CLASS, TRUST_ALL_CLASS, VERIFY_ALL_CLASS, SDK_CLASS):
        assert not by_name[declared].is_external(), f"{declared} parsed as an external reference"
    assert by_name[MSG_DIGEST].is_external()        # this one genuinely is


def test_interfaces_and_superclass_round_trip(crypto_loaded):
    by_name = {str(c.name): c for c in crypto_loaded.analysis.get_classes()}
    tm = by_name[TRUST_ALL_CLASS]
    assert "Ljavax/net/ssl/X509TrustManager;" in tm.implements
    assert tm.extends == "Ljava/lang/Object;"
    assert "Ljavax/net/ssl/HostnameVerifier;" in by_name[VERIFY_ALL_CLASS].implements


def test_external_api_calls_are_cross_referenced(crypto_loaded):
    """find_methods + get_xref_from is the substrate E2/E4 are built on."""
    a = crypto_loaded.analysis
    callers = set()
    for ma in a.find_methods(classname=MSG_DIGEST, methodname="getInstance"):
        for _cls, mth, _off in ma.get_xref_from():
            callers.add(f"{mth.class_name}->{mth.name}")
    assert f"{VULNERABLE_CLASS}->weakHashMd5" in callers
    assert f"{VULNERABLE_CLASS}->weakHashSha1" in callers
    assert f"{HARDENED_CLASS}->strongHash" in callers      # benign twin uses the same API
    assert f"{SDK_CLASS}->hash" in callers                 # and so does the bundled SDK


def test_string_cross_references_resolve(crypto_loaded):
    """E4 needs to tie an algorithm literal to the method that uses it."""
    wanted = {"MD5", "SHA-1", "AES/ECB/PKCS5Padding", "AES", "DES/CBC/PKCS5Padding",
              "SHA-256", "AES/GCM/NoPadding", "SSL", "TLSv1.3"}
    seen: dict[str, set[str]] = {}
    for s in crypto_loaded.analysis.get_strings():
        v = s.get_value()
        if v in wanted:
            seen[v] = {f"{m.class_name}->{m.name}" for _c, m in s.get_xref_from()}
    missing = wanted - set(seen)
    assert not missing, f"string literals with no xref: {missing}"
    assert f"{VULNERABLE_CLASS}->weakHashMd5" in seen["MD5"]
    assert f"{VULNERABLE_CLASS}->ecbExplicit" in seen["AES/ECB/PKCS5Padding"]
    assert f"{HARDENED_CLASS}->strongHash" in seen["SHA-256"]


def test_empty_trust_manager_body_is_visible(crypto_loaded):
    """C08 detects an empty checkServerTrusted, so the body must read as one instruction."""
    a = crypto_loaded.analysis
    found = False
    for ma in a.find_methods(classname=TRUST_ALL_CLASS, methodname="checkServerTrusted"):
        enc = ma.get_method()
        if getattr(enc, "get_instructions", None) is None:
            continue
        body = [i.get_name() for i in enc.get_instructions()]
        assert body == ["return-void"], body
        found = True
    assert found, "checkServerTrusted not found"


def test_constant_true_hostname_verifier_is_visible(crypto_loaded):
    a = crypto_loaded.analysis
    for ma in a.find_methods(classname=VERIFY_ALL_CLASS, methodname="verify"):
        body = [i.get_name() for i in ma.get_method().get_instructions()]
        assert body == ["const/4", "return"], body
        return
    pytest.fail("verify not found")


def test_pbe_iteration_count_is_readable(crypto_loaded):
    """C07 reads the literal iteration count, so const/16 must survive the round trip."""
    a = crypto_loaded.analysis
    for ma in a.find_methods(classname=VULNERABLE_CLASS, methodname="weakPbkdf2"):
        outs = [i.get_output() for i in ma.get_method().get_instructions() if i.get_name() == "const/16"]
        assert any("1000" in o for o in outs), outs
        return
    pytest.fail("weakPbkdf2 not found")


def test_call_graph_is_built(crypto_loaded):
    cg = crypto_loaded.analysis.get_call_graph()
    assert cg.number_of_nodes() > 10
    assert cg.number_of_edges() > 10


def test_dex_is_deterministic():
    """Two builds of the same input must be byte-identical, or fingerprints drift."""
    assert crypto_dex() == crypto_dex()


def test_register_frame_layout_separates_locals_from_parameters():
    """
    Regression: Dalvik puts incoming arguments in the HIGHEST registers, so a
    method using both a local and `this` must declare its locals count —
    otherwise the local and `this` are assigned the same register.
    """
    d = DexBuilder()
    c = d.add_class("Lcom/example/F;")
    m = c.add_method("inst", "(Ljava/lang/String;)V", access=ACC_PUBLIC, locals_=2)
    assert m.ins_size == 2                      # this + 1 declared parameter
    assert m.param_reg(0) == 2                  # `this` sits above the two locals
    assert m.param_reg(1) == 3
    m.const4(0, 1)
    m.return_void()
    assert m.registers_size == 4
    with pytest.raises(IndexError):
        m.param_reg(2)

    static = c.add_method("stat", "()V", access=ACC_PUBLIC | ACC_STATIC)
    static.const4(0, 1)
    static.return_void()
    assert static.ins_size == 0 and static.registers_size == 1
    d.build()                                    # must still assemble


def test_register_limit_is_enforced():
    d = DexBuilder()
    c = d.add_class("Lcom/example/G;")
    m = c.add_method("x", "()V")
    with pytest.raises(ValueError, match="4-bit"):
        m.const4(16, 1)
