"""第二批恢复（PEtite / RLPack / TELock）的钉测试（PLAN_2026-12-22.md 批次 B，2026-12-22）。

三条判据的来源（TASK_new_families_b2.md）：
  RLPack — 3 个开发样本入口点 48 字节全固定（253.1 比特）；
  TELock — 34/48 固定（102.4 比特；地址/计数字段随样本变）；
  PEtite — 节名 .petite（verified，DiE 旁证一致）+ 入口点 43/48 固定（246.9 比特），两条并用。
封存件在 v4/v5（2026-12-19T20:21:39 封存，早于判据）。本文件只钉自构造形态。
"""
import glob
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from binowl import packers as P  # noqa: E402


def _table(d):
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    n = struct.unpack_from("<H", d, lf + 6)[0]
    off = lf + 24 + struct.unpack_from("<H", d, lf + 20)[0]
    return lf, n, off


def _need(p):
    if not os.path.exists(p):
        pytest.skip("不分发样本")


def _ep(d):
    return P._pe_entry_offset(bytes(d))


def _pat_bytes(pat):
    """表内模式是十六进制文本（含 .. 通配）→ 构造字节：固定位填真值，通配位填 0x00。"""
    out = bytearray(len(pat) // 2)
    raw = pat.decode("ascii")
    for i in range(0, len(raw), 2):
        if raw[i:i + 2] != "..":
            out[i // 2] = bytes.fromhex(raw[i:i + 2])[0]
    return out


def test_pinned_rlpack_entry_patch():
    src = os.path.join(HERE, "minipe32.exe")
    _need(src)
    d = bytearray(open(src, "rb").read())
    pat = P.PACKER_EP_SIGS[10][1]
    ep = _ep(d)
    d[ep:ep + len(pat) // 2] = _pat_bytes(pat)
    assert P.detect_packer_family(bytes(d))["family"] == "RLPack"
    d[ep + 2] ^= 0xFF
    assert P.detect_packer_family(bytes(d))["family"] != "RLPack"


def test_pinned_telock_entry_patch():
    src = os.path.join(HERE, "minipe32.exe")
    _need(src)
    d = bytearray(open(src, "rb").read())
    pat = P.PACKER_EP_SIGS[11][1]
    ep = _ep(d)
    d[ep:ep + len(pat) // 2] = _pat_bytes(pat)
    assert P.detect_packer_family(bytes(d))["family"] == "TELock"
    d[ep] = 0xEB                                  # 跳码改成短跳 → 模式不再命中
    assert P.detect_packer_family(bytes(d))["family"] != "TELock"


def test_pinned_petite_section_name_and_entry_patch():
    src = os.path.join(HERE, "minipe32.exe")
    _need(src)
    d = bytearray(open(src, "rb").read())
    lf, n, off = _table(bytes(d))
    # 节名钉：PE 的节名就存在节表项的前 8 字节里（不是 ELF 那种独立字符串表）——直接把末节名改成 .petite
    d[off + (n - 1) * 40:off + (n - 1) * 40 + 8] = b".petite\x00"
    r = P.detect_packer_family(bytes(d))
    assert r["family"] == "PEtite" and "petite" in " ".join(r["evidence"])
    # 入口点钉：入口点模式单独成立（换干净文件再打入口点字节）
    d2 = bytearray(open(src, "rb").read())
    pat = P.PACKER_EP_SIGS[12][1]
    ep = _ep(d2)
    d2[ep:ep + len(pat) // 2] = _pat_bytes(pat)
    assert P.detect_packer_family(bytes(d2))["family"] == "PEtite"


def test_pe_structure_matches_objdump_on_fixtures():
    """批次 C：仓库内全部 PE fixtures 的节表与入口点换算，与系统 objdump 的独立解析逐项一致。
    objdump 不在的环境如实跳过；长节名（/偏移）与非 ASCII 节名按脚本分类跳过（缺口记入候选池）。"""
    import shutil
    sys.path.insert(0, os.path.join(HERE, "bench"))
    import pe_objdump_crosscheck as C
    if shutil.which("objdump") is None:
        pytest.skip("objdump 不在（非本机环境）")
    files = sorted(glob.glob(os.path.join(HERE, "fixtures", "*"))) + sorted(glob.glob(os.path.join(HERE, "*.exe")))
    match = mismatch = checked = 0
    for p in files:
        if not os.path.isfile(p):
            continue
        r = C.check_file(p)
        if r["status"].startswith("skip"):
            continue
        checked += 1
        if r["status"] == "match":
            match += 1
        else:
            mismatch += 1
            print("不一致 %s：%s" % (r["file"], "; ".join(r["diffs"])[:160]))
    assert checked >= 8, "可对照的 PE fixture 不足（%d）" % checked
    assert mismatch == 0
