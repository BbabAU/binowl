"""ELF 壳家族第一批（MidgetPack / Pakkero / Ward）的判据测试（TASK_elf_families_b1.md，2026-12-22）。

样本来自 dataset-packed-elf（标签=目录名，入库口径；三个壳的官方工具都不在本机，无法复核加壳事实）。
判据：入口点虚拟地址经 PT_LOAD 换算成文件偏移后，锚定 48 字节全固定的模式（5/2/3/5 个真实开发样本）。
ELF32 暂不支持，如实不判。负样本门槛：仓库内全部 ELF fixtures 不得报成这三个新族。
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

SAMP = os.path.join(os.path.dirname(os.path.abspath(HERE)), "..", "samples")
DEV = os.path.join(SAMP, "2026-12-22_elfdev")
NEW = ("MidgetPack", "Pakkero", "Ward", "Ezuri")


def _dev(fam):
    fs = sorted(glob.glob(os.path.join(DEV, fam.lower() + "__*")))
    if not fs:
        pytest.skip("开发样本目录不在（非本机环境）")
    return fs


def test_table_shape_and_dev_samples_detected_in_both_states():
    """表形状：5 条模式（MidgetPack 5 / Pakkero 两形态 2+3 / Ezuri 5 / Ward 5），48 字节全固定；
    20 个开发样本在节名原样与抹除（.shstrtab 清零）两种状态下都判对。"""
    assert len(P.ELF_PACKER_EP_SIGS) == 5
    assert [f for f, _, n in P.ELF_PACKER_EP_SIGS] == ["MidgetPack", "Pakkero", "Pakkero", "Ezuri", "Ward"]
    assert [n for _, _, n in P.ELF_PACKER_EP_SIGS] == [5, 2, 3, 5, 5]
    for fam, pat, n in P.ELF_PACKER_EP_SIGS:
        assert len(pat) == 96 and b"." not in pat, fam      # 首批全为固定字节，无通配（96 个十六进制字符 = 48 字节）
    assert P.ELF_KNOWN_FAMILIES == ("UPX", "MidgetPack", "Pakkero", "Ward", "Ezuri")
    counts = {}
    for fam in NEW:
        for p in _dev(fam):
            raw = open(p, "rb").read()
            r1 = P.detect_packer_family(raw)
            r2 = P.detect_packer_family(bs.ablate_elf_section_names(raw))
            assert r1["family"] == fam and r1["ep_samples"] >= 2, os.path.basename(p)
            assert r2["family"] == fam, os.path.basename(p) + "（抹除节名后）"
            counts[fam] = counts.get(fam, 0) + 1
    assert counts == {"MidgetPack": 5, "Pakkero": 5, "Ward": 5, "Ezuri": 5}


def test_no_new_family_on_repo_elves():
    """负样本面：仓库内全部 ELF fixtures（未加壳与 UPX 件除外——它们该报 UPX）不得报成这三个新族，
    节名原样与抹除两种状态都查。"""
    files = sorted(glob.glob(os.path.join(HERE, "fixtures", "*"))) + sorted(glob.glob(os.path.join(HERE, "*.exe")))
    checked = 0
    for p in files:
        raw = open(p, "rb").read()
        if raw[:4] != b"\x7fELF":
            continue
        checked += 1
        for data in (raw, bs.ablate_elf_section_names(raw)):
            fam = P.detect_packer_family(data)["family"]
            assert fam not in NEW, "%s 被报成 %s" % (os.path.basename(p), fam)
    assert checked >= 8      # 实测 10：fp_* 五件 + dyn_* 五件等；minelf32_* 是 ELF32，如实不判


def test_pinned_entry_patch_on_repo_elf64():
    """自构造形态：把仓库内 ELF64 fixture（dyn_pie）入口点处的字节换成 MidgetPack 模式 → 判 MidgetPack；
    破坏其中一个固定字节 → 不再判它。"""
    src = os.path.join(HERE, "fixtures", "dyn_pie")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read())
    pat = P.ELF_PACKER_EP_SIGS[0][1]
    ep = P._elf_entry_offset(bytes(d))
    assert ep is not None
    d[ep:ep + len(pat) // 2] = bytes.fromhex(pat.decode("ascii"))   # 表内是十六进制文本，写入要转原始字节
    assert P.detect_packer_family(bytes(d))["family"] == "MidgetPack"
    d[ep + 4] ^= 0xFF
    assert P.detect_packer_family(bytes(d))["family"] != "MidgetPack"


def test_elf32_is_honestly_unsupported():
    """ELF32 暂不支持：入口点换算返回 None，不判族（不冒充）。"""
    src = os.path.join(HERE, "fixtures", "minelf32_i386.elf")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    raw = open(src, "rb").read()
    assert raw[:4] == b"\x7fELF" and raw[4] == 1
    assert P._elf_entry_offset(raw) is None
    r = P.detect_packer_family(raw)
    assert r["family"] is None and r["semantic"] == "not-in-known-list"


def test_elf_ep_bits_recorded_above_floor_and_reproducible_on_same_corpus():
    """判别力比特（执行队列批次 E，TASK_elf_ep_bits.md）：每条 ELF 模式都有记录值且不低于下限；
    本机语料与记录时摘要一致就重算比对（相差 ≤ 3 比特），不一致——别的机器、或系统更新让语料漂移——
    如实跳过重算，只验记录值。不装过。"""
    pats = {pat for _f, pat, _n in P.ELF_PACKER_EP_SIGS}
    assert set(P.ELF_EP_BITS) == pats and len(pats) == 5
    assert P.ELF_EP_BITS_MIN == 100                      # 只许上调；改它必须连 CHANGELOG 一起
    for pat in pats:
        assert P.ELF_EP_BITS[pat] >= P.ELF_EP_BITS_MIN
    import elf_ep_bits as E
    corpus, _used, _dropped = E.elf_corpus()
    if not corpus or E.corpus_digest(corpus) != P.ELF_EP_CORPUS["sha256_12"]:
        pytest.skip("本机语料与记录时不一致（非记录机或系统更新）——只验记录值")
    assert _used == P.ELF_EP_CORPUS["files"] and len(corpus) == P.ELF_EP_CORPUS["bytes"]
    for fam, pat, n in P.ELF_PACKER_EP_SIGS:
        got = E.D.discrimination_bits(pat, corpus)
        assert abs(got - P.ELF_EP_BITS[pat]) <= 3, (fam, got, P.ELF_EP_BITS[pat])
