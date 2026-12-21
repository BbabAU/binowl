"""壳家族覆盖面扩大：NSPack / PECompact / WinUpack（TASK_new_families.md，校准回路第三段，2026-12-19）。

顺序是「先封存、后推导」：每族先有 2 个没用过的样本被封进留出集 v3（封存时 binowl 对这三族没有任何判据），
然后用另外的开发样本推导判据。本文件只测开发样本与自构造形态；留出集只经评分器评分
（test_bench_score.py 里的 holdout v3 用例）。

每族「凭节名还是凭字节」的实测答案：
  NSPack    — 凭节名（nsp0 / nsp1，3/3）。入口点落在数据区且各不相同 → 没有入口点模式，节名被抹就认不出。
  PECompact — 只能凭入口点字节（节名是通用的 .text / .rsrc）。
  WinUpack  — 两者都有（.Upack 节名 2/5；入口点两种形态 3/5 与 2/5）。
"""
import glob
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
from binowl import packers as P  # noqa: E402
import bench_score as bs  # noqa: E402

SAMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples")  # 相对本文件推算；不存在即跳过
DEV = os.path.join(SAMP, "2026-12-19_newfam_dev")
FAM = ("NSPack", "PECompact", "WinUpack")
# 抹除节名后的预期：没有入口点模式的族如实为 None
ERASED = {"NSPack": "NSPack", "PECompact": "PECompact", "WinUpack": "WinUpack"}   # NSPack 自第三批 R1 起靠节表结构也认得出


def _dev():
    if not os.path.isdir(DEV):
        pytest.skip("三族开发样本目录不在（非本机环境）")
    return sorted(os.listdir(DEV))


@pytest.mark.parametrize("fam", FAM)
def test_dev_samples_hit_with_names_intact_and_erased(fam):
    names = [n for n in _dev() if n.startswith(fam + "__")]
    assert len(names) >= 3, fam
    for n in names:
        raw = open(os.path.join(DEV, n), "rb").read()
        assert P.detect_packer_family(raw)["family"] == fam, n
        assert P.detect_packer_family(bs.ablate_section_names(raw))["family"] == ERASED[fam], n


def test_nspack_has_no_entry_point_pattern_on_record():
    """NSPack 的缺口写进测试：节名被抹后判不出，是已知且如实的，不是 bug。"""
    assert not [f for f, _, _ in P.PACKER_EP_SIGS if f == "NSPack"]


def test_no_false_positive_on_other_pes():
    """其他全部 PE（未加壳对照、fixtures、theZoo、别的壳族）：节名原样与抹除两种状态都不报这三族。"""
    if not os.path.isdir(os.path.join(SAMP, "2026-12-19_packedpe")):
        pytest.skip("样本目录不在（非本机环境）：此测试要扫全量对照")
    pats = [os.path.join(HERE, "fixtures", "*"), os.path.join(HERE, "*.exe"), os.path.join(HERE, "*.dll"),
            os.path.join(SAMP, "2026-12-19_packedpe", "*"), os.path.join(SAMP, "2026-12-19_thezoo", "staging", "*"),
            os.path.join(SAMP, "2026-12-19_mewdev", "*"), os.path.join(SAMP, "2026-12-19_upx5dev", "*")]
    checked = 0
    for pat in pats:
        for p in sorted(glob.glob(pat)):
            if not os.path.isfile(p) or os.path.getsize(p) < 64:
                continue
            raw = open(p, "rb").read()
            if raw[:2] != b"MZ":
                continue
            checked += 1
            for data in (raw, bs.ablate_section_names(raw)):
                fam = P.detect_packer_family(data)["family"]
                assert fam not in FAM, "%s 被报成 %s" % (os.path.basename(p), fam)
    assert checked >= 40


def _rename_sections(d, names):
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    off = lf + 24 + struct.unpack_from("<H", d, lf + 20)[0]
    for i, n in enumerate(names):
        b = n.encode("ascii")[:8].ljust(8, b"\x00")
        d[off + i * 40:off + i * 40 + 8] = b


@pytest.mark.parametrize("fam", FAM)
def test_pinned_form(fam):
    src = os.path.join(HERE, "minipe32.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    base = bytearray(open(src, "rb").read())
    assert P.detect_packer_family(bytes(base))["family"] is None
    if fam == "NSPack":
        d = bytearray(base)
        _rename_sections(d, ["nsp0", "nsp1"])
        assert P.detect_packer_family(bytes(d))["family"] == "NSPack"
        _rename_sections(d, ["nsp0", ".text"])                 # 只中一个节名不算
        assert P.detect_packer_family(bytes(d))["family"] is None
        return
    ep = P._pe_entry_offset(bytes(base))
    d = base + bytearray(64)
    blob = {"PECompact": "b838f241005064ff35000000006489250000000033c08908",
            "WinUpack": "0b014c6f61644c69627261727941000018100000"}[fam]
    b = bytes.fromhex(blob)
    d[ep:ep + len(b)] = b
    assert P.detect_packer_family(bytes(d))["family"] == fam
    d[ep] ^= 1                                                  # 改第一个固定字节
    assert P.detect_packer_family(bytes(d))["family"] is None


def test_winupack_second_entry_form():
    """WinUpack 的第二种入口点形态（UPX 式解压 stub，2 个真实样本）。"""
    src = os.path.join(HERE, "minipe32.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read()) + bytearray(64)
    ep = P._pe_entry_offset(bytes(d))
    b = bytes.fromhex("60e809000000") + b"\x11\x22\x33\x44" + bytes.fromhex("e90602000033c95e870e")
    d[ep:ep + len(b)] = b
    assert P.detect_ep_family(bytes(d))["family"] == "WinUpack"
