"""入口点 stub 字节判据层扩展（TASK_ep_stub.md，校准回路第二段，2026-12-19）。

要回答的问题：节名被改名或抹除之后，各壳还认不认得出来。
验收对应：C2 表的约束 / C3 真实样本抹除节名后仍命中 / C4 其他 PE 两种状态都不新增误报 /
C5 自构造样本写入同形态字节命中、改固定字节即不命中。
"""
import glob
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
from binowl import packers as P  # noqa: E402
import bench_score as bs  # noqa: E402

SAMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples")  # 相对本文件推算；不存在即跳过
PP = os.path.join(SAMP, "2026-12-19_packedpe")
REAL = {
    "UPX": ["UPX__upx_DarkNamer.exe", "UPX__upx_folrep.exe", "UPX__upx_ftp.exe"],
    "MPRESS": ["MPRESS__mpress_DarkNamer.exe", "MPRESS__mpress_ftp.exe"],
    "ASPack": ["ASPack__aspack_Hash.exe", "ASPack__aspack_ftp.exe"],
    "MEW": ["MEW__mew_DarkNamer.exe", "MEW__mew_efsdump.exe"],
    "FSG": ["FSG__fsg_gc.exe", "FSG__fsg_DarkNamer.exe"],
}
# 入口点同形态字节（取自真实样本；UPX 一条在间隔处放 5 个任意字节，验证「~」确实可变）
PINNED = {
    "FSG": "bbd0014000bf00104000be6040410053e80a00000002d27505",
    "UPX": "60be000041008dbe0010ffff57" + "83cdffeb1090" + "8a064688074701db75078b1e83eefc11",
    "MPRESS": "60e80000000058055a0b00008b3003f02bc08bfe66adc1e00c8bc850ad2bc803f1",
    "ASPack": "60e803000000e9eb045d4555c3e801000000eb5dbbedffffff03dd81eb",
    "MEW": "e9c459feff0c400100000000000000000062a701000c4001",
}


def _need(p):
    if not os.path.exists(p):
        pytest.skip("对照样本目录不在（非本机环境）")


# ---- C2：表的约束 ----

def test_table_invariants():
    fams = [f for f, _, _ in P.PACKER_EP_SIGS]
    assert fams == ["FSG", "UPX", "UPX", "MPRESS", "ASPack", "MEW", "PECompact", "WinUpack", "WinUpack",
                    "Themida", "RLPack", "TELock", "PEtite"]  # UPX/WinUpack 各两条；2026-12-22 第二批恢复 +3
    assert set(fams) == {"FSG", "UPX", "MPRESS", "ASPack", "MEW", "PECompact", "WinUpack", "Themida",
                         "RLPack", "TELock", "PEtite"}
    for fam, pat, n in P.PACKER_EP_SIGS:
        assert n >= 2, fam                                   # 每条模式至少两个真实样本
        assert P._ep_fixed(pat) >= P.EP_MIN_FIXED, fam        # 固定字节不能太少
        assert b"~~" not in pat and len(pat.replace(b"~", b"")) % 2 == 0, fam
    assert set(fams) <= set(P.KNOWN_FAMILIES)
    assert len(P.KNOWN_FAMILIES) == len(set(P.KNOWN_FAMILIES))  # UPX 两层都有，不重复


def test_every_entry_pattern_meets_the_discrimination_floor():
    """判别力门槛（TASK_discrimination_bits.md）：每条入口点模式都记录了判别力，且不低于 35 比特。
    「固定字节不少于 8 个」和真实强弱不成正比——MEW 14 个固定字节只有 41 比特——所以两个条件都要满足。"""
    assert P.EP_BITS_MIN == 35
    for fam, pat, n in P.PACKER_EP_SIGS:
        assert pat in P.EP_BITS, "%s 的模式没有记录判别力" % fam
        assert P.EP_BITS[pat] >= P.EP_BITS_MIN, (fam, P.EP_BITS[pat])
    assert set(P.EP_BITS) == {pat for _, pat, _ in P.PACKER_EP_SIGS}      # 没有多余的记录


def test_recorded_bits_match_recomputation_on_benign_corpus():
    """本机有未加壳样本时，按同一方法重算，须与记录值相差不超过 3 比特（防止记录值被手改或方法漂移）。"""
    import ep_pattern_derive as D
    corpus = D.benign_corpus()
    if len(corpus) < 5000000:
        # 记录值按 2026-12-19 的约 7.1MB 未加壳语料算出；仓库自带的 fixtures 只有约 3MB，
        # 用小语料重算会得出不同数值（UPX 64 位模式在 3MB 语料上是 166 比特，记录值 160.4）——如实跳过
        pytest.skip("未加壳语料不足（%d < 5MB）：判别力记录值按本机大语料算出" % len(corpus))
    for fam, pat, n in P.PACKER_EP_SIGS:
        got = D.discrimination_bits(pat, corpus)
        assert abs(got - P.EP_BITS[pat]) <= 3.0, (fam, got, P.EP_BITS[pat])


def test_gap_breaks_alignment_but_fixed_count_is_right():
    """「~」让后面的字符落在奇数位——固定字节必须按词元数，不能按固定步长数。"""
    pat = P.PACKER_EP_SIGS[1][1]
    # 手算：前缀固定 60 BE 8D BE = 4；后缀 8A 06 46 88 07 47 01 DB 75 07 8B 1E 83 EE FC 11 = 16
    assert P._ep_fixed(pat) == 4 + 16
    assert P._ep_fixed(P.PACKER_EP_SIGS[2][1]) == 11      # PE64：53 56 57 55 48 8D 35 48 8D BE 57
    assert P._ep_fixed(P.PACKER_EP_SIGS[0][1]) == 13


def test_gap_is_bounded():
    d = bytearray(open(os.path.join(HERE, "minipe32.exe"), "rb").read())
    ep = P._pe_entry_offset(bytes(d))
    base = bytes.fromhex("60be000041008dbe0010ffff")      # 不带 push edi——间隔从这之后开始数，长度才精确
    tail = bytes.fromhex("8a064688074701db75078b1e83eefc11")
    for gap, expect in ((0, "UPX"), (16, "UPX"), (P.EP_GAP_MAX, "UPX"), (P.EP_GAP_MAX + 1, None)):
        t = bytearray(d) + bytearray(96)
        t[ep:ep + len(base) + gap + len(tail)] = base + b"\x90" * gap + tail
        r = P.detect_ep_family(bytes(t))
        assert (r["family"] if r else None) == expect, "gap=%d" % gap


# ---- C3：真实样本抹除节名后仍命中 ----

@pytest.mark.parametrize("fam", sorted(REAL))
def test_real_samples_survive_section_name_erasure(fam):
    for n in REAL[fam]:
        p = os.path.join(PP, n)
        _need(p)
        raw = open(p, "rb").read()
        assert bs.ablate_section_names(raw) != raw              # 量尺确实动了节名
        r = P.detect_packer_family(bs.ablate_section_names(raw))
        assert r["family"] == fam and r["criteria_tier"] == "verified", n
        assert r["ep_samples"] >= 2
        assert P.detect_ep_family(raw)["family"] == fam          # 不抹节名时入口点层独立也能判


def test_evidence_states_sample_count():
    p = os.path.join(PP, REAL["UPX"][0])
    _need(p)
    ev = P.detect_ep_family(open(p, "rb").read())["evidence"][0]
    assert ev.startswith("EP stub pattern @file 0x") and "6 real samples" in ev


# ---- C3 附加：upx 5.0.2（当前官方版）加壳的开发样本 + 真实 PE64 样本 ----

UPX5 = os.path.join(SAMP, "2026-12-19_upx5dev")


def test_upx_5_0_2_samples_survive_section_name_erasure():
    """官方 upx 5.0.2 对开发侧文件加壳（2026-12-19 制作）：stub 前多一段检查指令，入口点不再是 60 BE。
    首版模式钉死在入口点首字节时这些文件全部漏判——留出集抹除节名后 0/3 才暴露。"""
    if not os.path.isdir(UPX5):
        pytest.skip("upx 5.0.2 开发样本目录不在（非本机环境）")
    for n in sorted(os.listdir(UPX5)):
        raw = open(os.path.join(UPX5, n), "rb").read()
        r = P.detect_packer_family(bs.ablate_section_names(raw))
        assert r["family"] == "UPX", n
    # 真实 PE64 样本（fixture，upx 5.0.2 加壳）
    p = os.path.join(HERE, "fixtures", "cli64_upx.exe")
    if os.path.exists(p):
        assert P.detect_packer_family(bs.ablate_section_names(open(p, "rb").read()))["family"] == "UPX"


def test_pinned_upx_pe64_form():
    src = os.path.join(HERE, "minipe32.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read()) + bytearray(128)
    ep = P._pe_entry_offset(bytes(d))
    stub = bytes.fromhex("53565755488d35f5e7ffff488dbe0080ffff5731db31c9")
    d[ep:ep + len(stub)] = stub
    assert P.detect_ep_family(bytes(d))["family"] == "UPX"
    # 前面放 upx 5.0.2 的 24 字节检查段（48 89 4C 24 08 … 0F 85 xx xx xx xx）仍命中
    lead = bytes.fromhex("48894c240848895424104c8944241880fa010f8578020000")
    d[ep:ep + len(lead) + len(stub)] = lead + stub
    assert P.detect_ep_family(bytes(d))["family"] == "UPX"
    d[ep + len(lead)] ^= 1                                   # 改 stub 第一个固定字节
    assert P.detect_ep_family(bytes(d)) is None


def test_mew_entry_pattern_covers_more_samples():
    """留出集 v2 抹除节名后两个 MEW 漏判 → 用数据集里另 3 个开发侧 MEW 样本复核并加宽模式
    （首版把跳转后第 4 字节钉成 40，实际随样本变）。"""
    d = os.path.join(SAMP, "2026-12-19_mewdev")
    if not os.path.isdir(d):
        pytest.skip("MEW 开发样本目录不在（非本机环境）")
    for n in sorted(os.listdir(d)):
        assert P.detect_packer_family(bs.ablate_section_names(open(os.path.join(d, n), "rb").read()))["family"] == "MEW", n


# ---- C4：其他 PE 两种状态都不新增误报 ----

def test_no_false_positive_with_or_without_section_names():
    """未加壳对照 + fixtures + theZoo + 没有入口点模式的加壳件（Enigma/Themida）：抹除节名后不得报任何家族。
    Enigma/Themida 抹除后判不出是如实的缺口，不是误报——这里只防「报错族」。"""
    if not os.path.isdir(PP):
        pytest.skip("对照样本目录不在（非本机环境）")
    skip = {n for v in REAL.values() for n in v} | {"upx502_pe32.exe"}   # 后者是官方 upx 打包的 fixture，真加壳件不算负样本
    files = (glob.glob(os.path.join(PP, "*")) + glob.glob(os.path.join(SAMP, "2026-12-19_thezoo", "staging", "*"))
             + glob.glob(os.path.join(HERE, "fixtures", "*")) + glob.glob(os.path.join(HERE, "*.exe"))
             + glob.glob(os.path.join(HERE, "*.dll")))
    checked = 0
    for p in files:
        if not os.path.isfile(p) or os.path.basename(p) in skip:
            continue
        raw = open(p, "rb").read()
        if raw[:2] != b"MZ" or os.path.basename(p) == "cli64_upx.exe":
            continue            # cli64_upx 是真加壳件（PE64，单样本未入表），不算负样本
        checked += 1
        before = P.detect_packer_family(raw)["family"]
        after = P.detect_packer_family(bs.ablate_section_names(raw))["family"]
        if after is not None:
            # 抹除节名后仍报族：只允许与抹除前是同一族（第三批 R1 起 Enigma / Themida 靠节表结构 / 入口点仍认得出）
            assert after == before, "%s 抹除节名后报了 %s（抹除前是 %s）" % (os.path.basename(p), after, before)
        if before:
            # 这里的加壳件：靠节名认出的（Enigma/Themida/VMProtect）+ 第二批恢复的三族（PEtite 节名+入口点、
            # RLPack/TELock 入口点——抹除后由入口点层继续认出，after == before 已在上面断言）
            assert before in ("Enigma", "Themida", "VMProtect", "PEtite", "RLPack", "TELock")
    assert checked >= 30      # 实测 37（真实加壳件与 cli64_upx 不算负样本）


# ---- C5：钉测试 ----

@pytest.mark.parametrize("fam", sorted(PINNED))
def test_pinned_form_hits_and_one_fixed_byte_breaks_it(fam):
    src = os.path.join(HERE, "minipe32.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read())
    ep = P._pe_entry_offset(bytes(d))
    assert ep is not None and P.detect_ep_family(bytes(d)) is None
    blob = bytes.fromhex(PINNED[fam])
    d = d + bytearray(96)
    d[ep:ep + len(blob)] = blob
    assert P.detect_packer_family(bytes(d))["family"] == fam
    d[ep] ^= 1                                                # 改第一个固定字节
    assert P.detect_packer_family(bytes(d))["family"] is None


def test_detect_ep_family_never_raises_on_junk():
    for j in (b"", b"MZ" + b"\x00" * 40, b"\x7fELF" + bytes(100)):
        assert P.detect_ep_family(j) is None
