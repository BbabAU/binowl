"""FSG / MEW 入表（校准回路 B2，2026-12-19）。

问题「凭节名还是凭字节特征」的实测答案：
  MEW — 凭节名（两个真实样本首节名恰为 "MEW"）→ 进节名表；
  FSG — 节名被壳清零，只能凭字节 → 入口点 stub 模式（取自两个真实样本入口点的公共字节）。
验收：校准样本命中、未加壳对照与全部其他家族零误报、钉测试、verify 脚本。
"""
import glob
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from binowl import packers as P  # noqa: E402

SAMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples")  # 相对本文件推算；不存在即跳过
PP = os.path.join(SAMP, "2026-12-19_packedpe")
CAL = {"FSG__fsg_gc.exe": "FSG", "FSG__fsg_DarkNamer.exe": "FSG",
       "MEW__mew_efsdump.exe": "MEW", "MEW__mew_DarkNamer.exe": "MEW"}


def _need(p):
    if not os.path.exists(p):
        pytest.skip("对照样本目录不在（非本机环境）")


@pytest.mark.parametrize("name,fam", sorted(CAL.items()))
def test_calibration_samples_hit(name, fam):
    p = os.path.join(PP, name)
    _need(p)
    r = P.detect_packer_family(open(p, "rb").read())
    assert r["family"] == fam and r["criteria_tier"] == "verified"
    assert r["semantic"] == "in-known-list"


def test_evidence_form():
    p = os.path.join(PP, "FSG__fsg_gc.exe")
    _need(p)
    ev = P.detect_packer_family(open(p, "rb").read())["evidence"][0]
    assert ev.startswith("EP stub pattern @file 0x")            # FSG 的证据是入口点字节，不是节名
    p = os.path.join(PP, "MEW__mew_efsdump.exe")
    _need(p)
    assert P.detect_packer_family(open(p, "rb").read())["evidence"] == ["MEW"]


def test_known_families_lists_both():
    assert "FSG" in P.KNOWN_FAMILIES and "MEW" in P.KNOWN_FAMILIES
    assert len(P.KNOWN_FAMILIES) == len(set(P.KNOWN_FAMILIES))


def test_zero_false_positive_on_everything_else():
    """未加壳对照 + 全部其他家族 + fixtures + theZoo：不得报 FSG/MEW。"""
    if not os.path.isdir(os.path.join(SAMP, "2026-12-19_packedpe")):
        pytest.skip("样本目录不在（非本机环境）：此测试要扫全量对照")
    files = (glob.glob(os.path.join(PP, "*")) + glob.glob(os.path.join(SAMP, "2026-12-19_thezoo", "staging", "*"))
             + glob.glob(os.path.join(HERE, "fixtures", "*")) + glob.glob(os.path.join(HERE, "*.exe"))
             + glob.glob(os.path.join(HERE, "*.dll")))
    checked = 0
    for p in files:
        if not os.path.isfile(p) or os.path.basename(p) in CAL:
            continue
        d = open(p, "rb").read()
        if d[:2] != b"MZ":
            continue
        checked += 1
        r = P.detect_packer_family(d)
        assert r.get("family") not in ("FSG", "MEW"), os.path.basename(p)
    assert checked >= 40


def test_pinned_fsg_form_on_crafted_pe(tmp_path):
    """钉测试：在自构造 minipe 上写入 FSG 入口点字节形态 → 命中（真实样本不进分发集）。"""
    src = os.path.join(HERE, "minipe.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read())
    ep = P._pe_entry_offset(bytes(d))
    assert ep is not None
    d[ep:ep + 24] = bytes.fromhex("bbd0014000bf00104000be6040410053e80a00000002d27505")[:25]
    r = P.detect_packer_family(bytes(d))
    assert r["family"] == "FSG"
    # 改掉模式里的固定字节 0x53 即不命中（防「模式过宽」；通配位不计）
    d[ep + 21] ^= 1
    assert P.detect_packer_family(bytes(d))["family"] is None


def test_pinned_mew_section_name(tmp_path):
    src = os.path.join(HERE, "minipe.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read())
    import struct
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    off = lf + 24 + struct.unpack_from("<H", d, lf + 20)[0]
    assert d[off:off + 8].rstrip(b"\x00") == b".text"
    d[off:off + 8] = b"MEW\x00\x00\x00\x00\x00"
    assert P.detect_packer_family(bytes(d))["family"] == "MEW"


def test_entry_offset_helper_never_raises():
    assert P._pe_entry_offset(b"MZ" + b"\x00" * 30) is None
    assert P._pe_entry_offset(b"") is None
    assert P._pe_entry_offset(b"\x7fELFxxxx") is None


def test_entry_offset_pe32plus_real_sample():
    """PE32+（cli-64.exe，真实 x64）：AEP 0x1d40 落在 .text（VA 0x1000，raw 0x400）→ 文件偏移 0x1140。
    手算依据=PE 规范字段序（节表行 +8：VirtualSize/VA/SizeOfRawData/PointerToRawData）。"""
    p = os.path.join(HERE, "fixtures", "cli-64.exe")
    if not os.path.exists(p):
        pytest.skip("不分发样本")
    assert P._pe_entry_offset(open(p, "rb").read()) == 0x400 + (0x1D40 - 0x1000)
