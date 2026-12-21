"""binowl.cryptolib — 加密库指纹判据库（M3.5③ 第一刀，2026-12-21）。

回答分析师「这样本用了哪个加密库/哪些加密算法」——静态字节常量层，零执行零解密。
**为什么值得做**：Weaxor 勒索（12-15/12-19 深检，cn-sec 原文）用 wolfSSL 的
X25519+ChaCha20+Hash_DRBG——**Hash_DRBG 确定性**意味着「记录种子→重放重建私钥」
的密钥恢复路径成立（wolfSSL 释放密钥时清零内存，事后扫描无望）；知道库=知道
密码学行为边界。STX RAT（12-20 观察档，超窗素材）：XXTEA/zlib/X25519 同理。

判据表双层证据分级（R79，永不混写）：
  verified  : 本机真实库样本实证（2026-12-21：libcrypto.so.3 / libsodium.so.23 /
              libgnutls.so.30 / libgcrypt.so.20 / libmbedcrypto.so.3.6.6 / libz.so.1）
  documented: 文献级判据（I-14 弹药/官方源码命名约定），本机无样本，如实分层。

**R77 黑名单语义**：not-in-known-list ≠ 无加密——判据是字节常量层，strip 混淆/
壳加密/常量改写/立即数内联（见 SHA-256 K 局限）均致漏检；命中也≠来源证明
（字符串可被引用而非内嵌、常量可手造）。两层输出语义见 detect_cryptolibs。

弱判据分级：4 字节级常量（TEA/XXTEA delta 0x9E3779B9）带已知 FP 域——本机
libcrypto.so.3/libgcrypt.so.20 无 TEA 实现却含该常量（2026-12-21 定标实测），
凡此类判据输出恒带 confidence=weak，绝不与 16 字节级常量混判。
"""

import re

MODULE_META = {
    "key": "cryptolib",
    "title": "加密库指纹判据库（库身份字符串层 + 算法常量层；verified/documented 双层）",
    "since": "2026-12-21",
    "cli_key": None,   # 第一刀不接 CLI（两刀拆分制：CLI+verify+fixtures 登记属第二刀）
    "deps": [],
}

INCOMPLETENESS = ("not-in-known-list ≠ 无加密：判据为静态字节常量层——strip/壳加密/"
                   "常量改写可抹掉全部特征；优化实现将常量内联为立即数时表型判据缺席"
                   "（本机五库 SHA-256 K/MD5 T 全缺即此形态）；命中≠来源证明（R77 黑名单语义）")

# ---- 库身份层（字符串/版本串判据）----
# 每条：(family, [字节模式], tier, 证据/出处注记)。模式为 bytes 字面串；正则形态
# 单独走 LIBRARY_VERSION_RES（版本串比裸词强：裸词可出现在仅「提及」库的正文里）。
# soname 类（libcrypto.so 等）在动态链接消费方二进制里也存在——命中语义=「引用该库」
# （内嵌或动态链接），两种归因不区分（如实：字符串层分不出）。
LIBRARY_STRING_SIGS = (
    # verified：本机真实库样本字节实证（2026-12-21，路径见模块 docstring）
    ("OpenSSL", (b"OpenSSL",), "verified"),
    ("libsodium", (b"libsodium",), "verified"),
    ("GnuTLS", (b"GnuTLS",), "verified"),
    ("libgcrypt", (b"Libgcrypt", b"libgcrypt"), "verified"),
    ("mbedTLS", (b"mbedtls", b"MBEDTLS"), "verified"),
    # documented：文献级（I-14 弹药：12-15 Weaxor 深检 wolfSSL 三重判据；
    # wolfSSL 错误码 -173/BAD_FUNC_ARG、Hash_DRBG 52B 播种、wc_Chacha 状态布局为
    # 行为/结构层证据，本表只收字符串层）。PolarSSL = mbedTLS 前身（BoringSSL/
    # LibreSSL 为 OpenSSL 系 fork；Crypto++/Botan 为 C++ 库命名约定）。
    ("wolfSSL", (b"wolfSSL", b"wolfCrypt"), "documented"),
    ("BoringSSL", (b"BoringSSL",), "documented"),
    ("LibreSSL", (b"LibreSSL",), "documented"),
    ("Crypto++", (b"Crypto++",), "documented"),
    ("Botan", (b"Botan 2.", b"Botan 3."), "documented"),
    ("PolarSSL", (b"PolarSSL",), "documented"),
)
# 版本串正则（强于裸词）：family → (bytes 正则, tier, 本机实证注记)
LIBRARY_VERSION_RES = (
    (b"OpenSSL \\d+\\.\\d+\\.\\d+", b"OpenSSL \\d", "verified",
     "libcrypto.so.3: 'OpenSSL 3.5.7 9 Jun 2026'"),
    (b"GnuTLS \\d+\\.\\d+", b"GnuTLS \\d", "verified",
     "libgnutls.so.30: 'GnuTLS 3.8.9 logging...'"),
    (b"wolfSSL \\d+\\.\\d+", b"wolfSSL \\d", "documented",
     "wolfSSL 版本串约定（wolfssl/version.h WOLFSSL_VERSION 落串）"),
)

# ---- 算法常量层（固定字节判据；强=≥16B 固定字节，弱=4B 级常量带已知 FP 域）----
# 每条：(算法名, {模式: 端序/形态注记}, tier, confidence, 出处)
# 表型限定：SHA-256 K/MD5 T 在优化实现（本机五库全量实测）中内联为立即数、
# 表型缺席——判据只覆盖 C 表型实现（vendored/教学型代码，恶意内嵌常态）。
ALGORITHM_CONST_SIGS = (
    ("ChaCha20/Salsa20 (sigma)", {b"expand 32-byte k": "ascii 常量"}, "verified", "strong",
     "四库实测：libcrypto/libsodium/libgcrypt/mbedcrypto"),
    ("Salsa20 (R 常量)", {b"expand 16-byte k": "ascii 常量"}, "verified", "strong",
     "libgcrypt.so.20 实测"),
    ("AES (S-box 前 16B)", {bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"): "字节表无端序"},
     "verified", "strong", "libcrypto/mbedcrypto 实测"),
    ("CRC32 (反射表前 4 项)", {bytes.fromhex("0000000096300777" "2c610eeeba510999"): "LE uint32 表"},
     "verified", "strong", "libz/libgcrypt 实测"),
    ("SHA-256 (K 表前 4 项)", {bytes.fromhex("982f8a4291443 771cffbc0b5a5dbe9b9".replace(" ", "")): "LE",
                                bytes.fromhex("428a2f9871374491b5c0fbcfe9b5dba5"): "BE"},
     "documented", "strong", "表型限定：本机五库优化实现全缺（立即数内联）"),
    ("MD5 (T 表前 4 项)", {bytes.fromhex("78a46ad756b7c7e8db702024eecebd c1".replace(" ", "")): "LE",
                           bytes.fromhex("d76aa478e8c7b756242070dbc1bdceee"): "BE"},
     "documented", "strong", "表型限定同上"),
    ("SHA-1 (init 5 值表)", {bytes.fromhex("0123456789abcdeffedcba9876543210f0e1d2c3"): "LE 连续表"},
     "documented", "strong", "五值连续表型罕见（多为分离立即数）"),
    ("TEA/XXTEA (delta 常量)", {bytes.fromhex("b979379e"): "LE 0x9E3779B9"},
     "documented", "weak",
     "已知 FP 域：libcrypto/libgcrypt 无 TEA 实现仍含此 4B 常量（2026-12-21 实测）；"
     "xxHash 质数 0x9E3779B1 仅差 2 比特，splitmix64 的 64 位金比例常量低位含它"),
)

KNOWN_LIBRARIES = tuple(dict.fromkeys(f for f, _, _ in LIBRARY_STRING_SIGS))
KNOWN_ALGORITHMS = tuple(a for a, _, _, _, _ in ALGORITHM_CONST_SIGS)


def _limitation(code, detail):
    """单条局限记录（与 packers/tail 的 limitation 形状一致）。"""
    return {"code": code, "detail": detail}


def detect_library_layer(data):
    """库身份层扫描：字符串/版本串判据，返回 [命中 dict]（family/tier/evidence）。

    版本串正则优先（强判据，版本号形态几乎不与「仅提及」正文相撞）；裸词串随后。
    同族版本串与裸词都命中时合并为一条（evidence 各留一行；两表同族同 tier，
    防御式：未来不一致时以版本串层的 tier 为准）。永不抛——任意字节输入安全。
    """
    hits = {}
    for pat, _anchor, tier, note in LIBRARY_VERSION_RES:
        m = re.search(pat, data)
        if m:
            fam = m.group(0).split(b" ")[0].decode("ascii", "replace")
            ev = "version string %r @0x%x（%s）" % (m.group(0)[:40], m.start(), note)
            hits.setdefault(fam, {"family": fam, "tier": tier,
                                   "evidence": [ev], "match": m.group(0).decode("ascii", "replace")[:48]})
    for family, pats, tier in LIBRARY_STRING_SIGS:
        for pat in pats:
            i = data.find(pat)
            if i != -1:
                ev = "string %r @0x%x" % (pat, i)
                if family in hits:
                    if ev not in hits[family]["evidence"]:
                        hits[family]["evidence"].append(ev)
                else:
                    hits[family] = {"family": family, "tier": tier, "evidence": [ev], "match": pat.decode("ascii", "replace")}
    return list(hits.values())


def detect_algorithm_layer(data):
    """算法常量层扫描：固定字节判据，返回 [命中 dict]（algorithm/tier/confidence/evidence）。

    同一判据多形态（LE/BE）全部枚举命中（各自一条 evidence）；weak 级判据
    （4B 常量）输出恒带 confidence=weak——evidence 里同时披露已知 FP 域。
    """
    out = []
    for algo, forms, tier, confidence, note in ALGORITHM_CONST_SIGS:
        evs = []
        for pat, form_note in forms.items():
            i = data.find(pat)
            if i != -1:
                evs.append("constant %s @0x%x（%s）" % (form_note, i, pat.hex()))
        if evs:
            entry = {"algorithm": algo, "tier": tier, "confidence": confidence,
                     "evidence": evs, "criteria_note": note}
            out.append(entry)
    return out


def detect_cryptolibs(data):
    """加密库指纹主入口：{libraries, algorithms, semantic, known_*, incompleteness}。

    输出语义（R77）：任一层命中 → semantic=in-known-list；全无命中 →
    not-in-known-list + incompleteness 在位（≠ 无加密）。库层与算法层独立
    计数、独立 evidence——组合（如 ChaCha+X25519）不推断库归属（libsodium
    同有 X25519+ChaCha20，组合≠wolfSSL）。
    """
    libraries = detect_library_layer(data)
    algorithms = detect_algorithm_layer(data)
    semantic = "in-known-list" if (libraries or algorithms) else "not-in-known-list"
    return {
        "libraries": libraries,
        "algorithms": algorithms,
        "semantic": semantic,
        "known_libraries": list(KNOWN_LIBRARIES),
        "known_algorithms": list(KNOWN_ALGORITHMS),
        "incompleteness": INCOMPLETENESS,
        "limitations": ([_limitation("weak-criteria", "TEA/XXTEA delta 为 4B 弱常量，"
                            "已知 FP 域见判据表；命中仅提示需进一步验证")]
                        if any(a["confidence"] == "weak" for a in algorithms) else []),
    }
