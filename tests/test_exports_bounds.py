"""test_exports_bounds.py — exports eat/names 循环同族越界钉测试（2026-12-19 第七刀）。

三畸形形态手工构造（fixtures 从不撒谎——真实畸形才暴露）：
  E1 导出目录头落在文件尾（40B 不全）→ exports=None 诚实降级
  E2 EatRVA/names RVA 越界（指向文件外）→ 截断/空表不崩
  E3 nfuncs 巨值（DoS 形态）→ 循环由文件尺寸约束，毫秒级返回
基准：minidll/minipe fixture 的正常导出解析不受影响（零回归）。
"""
import os
import struct
import subprocess
import sys

import pytest

from binowl import pe as pe_mod

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def _dirs_and_sections(d):
    """从 fixture 拿真实 sections（rva_to_raw 需要）——解析一次复用。"""
    r = pe_mod.parse(os.path.join(FIX, "minidll.dll"))
    return r["sections"]


def test_e1_dir_header_at_eof():
    """导出目录 RVA→raw 落在文件尾（不足 40B）→ None 不崩。"""
    secs = _dirs_and_sections(None)
    data = b"MZ" + b"\0" * 100            # 任意短数据
    assert pe_mod.parse_exports(data, [(0x1000, 0)], secs) is None  # rva 落节外→raw None
    # raw 命中但不足 40B：构造 sections 使 raw 指向 data 尾
    secs2 = [(0x1000, 0x10, 90, 0x10, b"t")]   # raw=90，90+40>102=越界
    assert pe_mod.parse_exports(data, [(0x1000, 0)], secs2) is None


def test_e2_eat_names_oob(tmp_path):
    """EatRVA 指向文件外 → 空表/截断，不崩；输出语义诚实。"""
    secs = [(0x1000, 0x100, 0, 0x100, b"t")]
    hdr = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0x100, 1, 2, 1, 0xDEAD0000, 0xDEAD0000, 0xDEAD0000)
    data = b"MZ" + b"\0" * 0xFE + hdr
    r = pe_mod.parse_exports(data, [(0x1000, 0)], secs)
    assert r is not None and r["exports"] == [] and r["nfuncs"] == 0


def test_e3_nfuncs_huge_dos():
    """nfuncs=0xFFFFFFF0（巨循环 DoS 形态）→ 由文件尺寸约束毫秒级返回。"""
    import time
    secs = [(0x1000, 0x100, 0, 0x100, b"t")]
    hdr = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0x100, 0, 0xFFFFFFF0, 0, 0x1200, 0, 0)
    data = b"MZ" + b"\0" * 0xFE + hdr + b"\xAA\xBB\xCC\xDD" * 4   # 尾部 16B=4 个 EAT 项
    secs2 = [(0x1000, 0x100, 0, 0x100, b"t"), (0x1200, 0x10, 0x100, 0x10, b"u")]
    t0 = time.time()
    r = pe_mod.parse_exports(data, [(0x1000, 0)], secs2)
    dt = time.time() - t0
    assert dt < 0.5, "巨 nfuncs 应被文件尺寸约束截断，耗时 %.2fs" % dt
    assert len(r["exports"]) <= 8     # 实际文件只有几十字节可读


def test_baseline_minidll_unchanged():
    """正常导出零回归：minidll 解析结果与直接读表一致（无截断发生）。"""
    r = pe_mod.parse(os.path.join(FIX, "minidll.dll"))
    ex = r["exports"]
    assert ex and ex["nfuncs"] == len(ex["exports"]) > 0
    names = [n for (n, _o, _r) in ex["exports"] if n]
    assert names, "minidll 应有名字导出"
