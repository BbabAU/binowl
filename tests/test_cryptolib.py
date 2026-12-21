"""M3.5③ 第一刀回归：加密库指纹判据库（双层判据表 / not-in-known-list 语义 /
真实五库 verified 矩阵 / 负基线 / 任意字节防御）。

真实样本（skipif：CI 无本机 Debian 库环境时自动跳过，理由明示）：
  libcrypto.so.3 / libsodium.so.23 / libgnutls.so.30 / libgcrypt.so.20 /
  libmbedcrypto.so.3.6.6 / libz.so.1——verified 层的实证来源（2026-12-21）。
负基线（定标实测零命中）：/bin/ls、fixtures/bin_ls.elf、libc.so.6。
"""
import os
import random

import pytest

FOLLOWS_MODULE = "cryptolib"  # BMP v1 MP-3④：模块与测试同进退

from binowl import cryptolib, registry

# verified 层五库（判据表 tier 的事实来源，缺哪个样本就如实跳哪个）
LIB_DIRS = ["/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu"]
def _lib(name):
    for d in LIB_DIRS:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    return None
def _has(name):
    return _lib(name) is not None

# fixtures 侧负基线
HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
BIN_LS = os.path.join(FIX, "bin_ls.elf")


# ---- A1 判据表双层完备 ----

def test_tables_shape():
    """库层 ≥8 族（verified ≥5 + documented ≥3）、算法层 ≥5；tier/枚举合法。"""
    fams = [f for f, _, _ in cryptolib.LIBRARY_STRING_SIGS]
    vers = [f for f, _, _, _ in cryptolib.LIBRARY_VERSION_RES]
    assert len(set(fams)) >= 8, "库身份层 ≥8 族"
    n_verified = sum(1 for _, _, t in cryptolib.LIBRARY_STRING_SIGS if t == "verified")
    assert n_verified >= 5, "verified ≥5（五库真实样本实证）"
    assert len(fams) + len(set(vers) - set(fams)) == len(set(fams)) + len(set(vers) - set(fams))
    for algo, forms, tier, conf, note in cryptolib.ALGORITHM_CONST_SIGS:
        assert tier in ("verified", "documented"), "tier 双层枚举"
        assert conf in ("strong", "weak"), "强/弱分级枚举"
        assert forms and note, "判据模式与出处注记在位"
    assert len(cryptolib.ALGORITHM_CONST_SIGS) >= 5, "算法层 ≥5 判据"


def test_meta_first_knife_no_cli():
    """两刀拆分制：第一刀 cli_key=None（CLI+verify+fixtures 登记属第二刀）。"""
    assert cryptolib.MODULE_META["key"] == "cryptolib"
    assert cryptolib.MODULE_META["cli_key"] is None
    entry = registry.discover().get("cryptolib")
    assert entry is not None, "registry 零注册自动发现（BMP v1 MP-2）"
    assert entry["conformance"] == [], "conformance 零违规：%r" % entry["conformance"]


# ---- A2 合成正例 ----

def test_wolfssl_string_hit():
    """Weaxor 弹药判据：wolfSSL 字符串命中 documented 层（本机无样本不冒充）。"""
    blob = b"\x00\x00" + b"wolfSSL 5.6.6-stable (Jun 29 2023)" + b"\x00" * 8
    r = cryptolib.detect_cryptolibs(blob)
    wolf = [l for l in r["libraries"] if l["family"] == "wolfSSL"]
    assert wolf and wolf[0]["tier"] == "documented"
    assert r["semantic"] == "in-known-list"
    assert any("wolfSSL" in e for e in wolf[0]["evidence"])


def test_openssl_version_string():
    """版本串正则强判据优先（形态 'OpenSSL x.y.z'）。"""
    blob = b"\x00" + b"OpenSSL 1.1.1k  25 Mar 2021" + b"\x00" * 4
    r = cryptolib.detect_cryptolibs(blob)
    ossl = [l for l in r["libraries"] if l["family"] == "OpenSSL"]
    assert ossl and ossl[0]["tier"] == "verified"
    assert any("version string" in e for e in ossl[0]["evidence"])


def test_algorithm_synthetic_table_forms():
    """表型判据合成正例：SHA-256 K / MD5 T / SHA-1 init / TEA delta（含弱级披露）。"""
    sha256k = bytes.fromhex("982f8a42" "91443771" "cffbc0b5" "a5dbe9b9") + b"\xff" * 8
    md5t_be = bytes.fromhex("d76aa478e8c7b756242070dbc1bdceee") + b"\x00" * 8
    sha1 = bytes.fromhex("0123456789abcdeffedcba9876543210f0e1d2c3") + b"\x11" * 4
    tea = bytes.fromhex("b979379e") + b"\x00" * 12
    for data, name in [(sha256k, "SHA-256"), (md5t_be, "MD5"), (sha1, "SHA-1")]:
        r = cryptolib.detect_cryptolibs(data)
        hit = [a for a in r["algorithms"] if name in a["algorithm"]]
        assert hit and hit[0]["tier"] == "documented" and hit[0]["confidence"] == "strong"
        assert any("constant" in e for e in hit[0]["evidence"]), "%s 表型常量 evidence" % name
    r = cryptolib.detect_cryptolibs(tea)
    hit = [a for a in r["algorithms"] if "TEA" in a["algorithm"]]
    assert hit and hit[0]["confidence"] == "weak", "4B 常量恒带 weak 分级"
    assert any(l["code"] == "weak-criteria" for l in r["limitations"]), "弱判据带局限披露"


def test_layers_independent():
    """库层与算法层独立计数：wolfSSL 串 + ChaCha sigma 同文件两列表各自命中。"""
    blob = b"wolfSSL\x00" + b"expand 32-byte k" + b"\x00" * 4
    r = cryptolib.detect_cryptolibs(blob)
    assert any(l["family"] == "wolfSSL" for l in r["libraries"])
    assert any("ChaCha20" in a["algorithm"] for a in r["algorithms"])


# ---- A3 真实样本 verified 矩阵 ----

@pytest.mark.parametrize("soname,family", [
    ("libcrypto.so.3", "OpenSSL"),
    ("libsodium.so.23", "libsodium"),
    ("libgnutls.so.30", "GnuTLS"),
    ("libgcrypt.so.20", "libgcrypt"),
    ("libmbedcrypto.so.3.6.6", "mbedTLS"),
])
def test_real_libraries_verified(soname, family):
    """五库真实样本各命中自家 family，tier=verified（判据实证来源）。"""
    p = _lib(soname)
    if p is None:
        pytest.skip("本机无 %s——verified 层实证源缺失，如实跳过" % soname)
    r = cryptolib.detect_cryptolibs(open(p, "rb").read())
    hit = [l for l in r["libraries"] if l["family"] == family]
    assert hit and hit[0]["tier"] == "verified", "%s 应 verified 命中: %r" % (family, r["libraries"])
    assert r["semantic"] == "in-known-list"


@pytest.mark.parametrize("soname,algo_part", [
    ("libcrypto.so.3", "AES"),
    ("libcrypto.so.3", "ChaCha20"),
    ("libgcrypt.so.20", "Salsa20"),
])
def test_real_algorithm_constants_verified(soname, algo_part):
    """算法常量 verified 层：真实库中的强常量实证（AES S-box / ChaCha sigma / Salsa20 R）。"""
    p = _lib(soname)
    if p is None:
        pytest.skip("本机无 %s" % soname)
    r = cryptolib.detect_cryptolibs(open(p, "rb").read())
    hit = [a for a in r["algorithms"] if algo_part in a["algorithm"]]
    assert hit and hit[0]["tier"] == "verified" and hit[0]["confidence"] == "strong"


def test_real_crc32_and_tea_weak_fp():
    """CRC32 表 verified（libz/libgcrypt）；TEA delta 弱判据 FP 诚实外显。"""
    p = _lib("libz.so.1") or _lib("libgcrypt.so.20")
    if p is None:
        pytest.skip("本机无 libz/libgcrypt——CRC32 verified 实证源缺失")
    r = cryptolib.detect_cryptolibs(open(p, "rb").read())
    assert any("CRC32" in a["algorithm"] and a["tier"] == "verified"
               for a in r["algorithms"]), "CRC32 反射表 verified"
    # 已知 FP 域钉进测试：libcrypto 无 TEA 实现却含 4B delta 常量——模块如实
    # 报 weak + 局限披露（不冒充「有 TEA」也不静默吞掉）
    q = _lib("libcrypto.so.3")
    if q is not None:
        rq = cryptolib.detect_cryptolibs(open(q, "rb").read())
        tea = [a for a in rq["algorithms"] if "TEA" in a["algorithm"]]
        assert tea and tea[0]["confidence"] == "weak", "弱常量 FP 场景恒 weak 分级"
        assert any(l["code"] == "weak-criteria" for l in rq["limitations"])


# ---- A2 负样本与 R77 语义 ----

def test_negative_random_and_partial():
    """随机字节 → not-in-known-list；短/截断/部分前缀不命中也不崩。"""
    rng = random.Random(20261221)
    for n in (0, 1, 4, 7, 64, 512):
        r = cryptolib.detect_cryptolibs(rng.randbytes(n) if hasattr(rng, "randbytes")
                                        else bytes(rng.getrandbits(8) for _ in range(n)))
        assert r["semantic"] == "not-in-known-list"
        assert r["libraries"] == [] and r["algorithms"] == []
        assert r["incompleteness"], "R77：未命中≠无加密，incompleteness 在位"
    assert "≠ 无加密" in cryptolib.detect_cryptolibs(b"OpenSS")["incompleteness"]
    assert cryptolib.detect_cryptolibs(b"OpenSS")["libraries"] == [], "部分前缀不命中"


def test_negative_real_binary_baseline():
    """负基线：普通未加壳 ELF（bin_ls.elf / /bin/ls）零命中（2026-12-21 定标实测）。"""
    cands = [BIN_LS, "/bin/ls", "/usr/lib/x86_64-linux-gnu/libc.so.6"]
    paths = [p for p in cands if os.path.exists(p)]
    if not paths:
        pytest.skip("负基线样本全缺失")
    for p in paths:
        r = cryptolib.detect_cryptolibs(open(p, "rb").read())
        assert r["semantic"] == "not-in-known-list", "%s 应零命中（负基线）" % p
        assert r["incompleteness"], "黑名单语义不完备性声明在位"


def test_arbitrary_bytes_never_raise():
    """库函数防御边界：任意/恶意字节（含判据字节自身、超长串）不抛（F1 口径）。"""
    rng = random.Random(0x9E3779B9)
    cases = [b"", b"\x00", b"OpenSSL", b"wolfCrypt" + b"expand 32-byte k",
             bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),
             bytes.fromhex("b979379e") * 100,
             rng.randbytes(4096)]
    for i in range(64):
        cases.append(rng.randbytes(i * 13 % 1021))
    for c in cases:
        r = cryptolib.detect_cryptolibs(c)
        assert isinstance(r, dict) and "semantic" in r and "incompleteness" in r
