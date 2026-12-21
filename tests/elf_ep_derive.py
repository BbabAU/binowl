#!/usr/bin/env python3
"""elf_ep_derive.py — 从同族真实 ELF 样本的入口点字节推导固定字节模式（ELF 壳家族第一批，2026-12-22）。

方法与 PE 版（tests/ep_pattern_derive.py）相同：同族 ≥2 个真实样本，把入口点虚拟地址经 PT_LOAD
换算成文件偏移，逐位置比较——全部样本相同的字节 = 固定字节，不同的 = 通配。
输入文件需为 ELF64（ELF32 暂不支持，如实报错）。

边界：本工具只推导**候选**模式。入表前仍须过零误报面与钉测试（TASK_elf_families_b1.md E5/E6）。

用法：python3 tests/elf_ep_derive.py <family> <file> [<file> ...] [--width 48]
"""
import argparse
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))


def entry_offset(data):
    """ELF64：入口点虚拟地址 → 文件偏移（经覆盖该地址的 PT_LOAD 换算）；换算不出 / ELF32 → None。"""
    if data[:4] != b"\x7fELF" or len(data) < 64 or data[4] != 2:
        return None
    entry = struct.unpack_from("<Q", data, 24)[0]
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    try:
        for i in range(phnum):
            typ, flags, off, va, pa, fsz, msz, al = struct.unpack_from("<IIQQQQQQ", data, phoff + i * 56)
            if typ == 1 and va <= entry < va + msz:
                return off + (entry - va)
    except struct.error:
        return None
    return None


def derive(files, width):
    stubs, names = [], []
    for f in files:
        d = open(f, "rb").read()
        ep = entry_offset(d)
        if ep is None:
            print("  跳过（ELF32 或入口换算不出）：%s" % os.path.basename(f))
            continue
        avail = min(width, len(d) - ep)
        if avail <= 0:
            print("  跳过（入口点越界）：%s" % os.path.basename(f))
            continue
        stubs.append(d[ep:ep + avail])
        names.append(os.path.basename(f))
    if len(stubs) < 2:
        print("  样本不足 2 个可换算入口点，拒答（区分不了壳的固定字节与单个样本的巧合字节）")
        return None
    for n, s in zip(names, stubs):
        print("  %-44s %s" % (n[:44], s.hex()))
    pat = []
    for i in range(min(width, min(len(s) for s in stubs))):
        col = {s[i] for s in stubs}
        pat.append("%02x" % col.pop() if len(col) == 1 else "..")
    fixed = sum(1 for p in pat if p != "..")
    while pat and pat[-1] == "..":
        pat.pop()
    print("  候选模式  %s" % "".join(pat))
    print("  固定字节  %d / %d" % (fixed, len(pat)))
    return "".join(pat), fixed


def main():
    ap = argparse.ArgumentParser(description="ELF 入口点模式推导（候选）")
    ap.add_argument("family")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--width", type=int, default=48)
    a = ap.parse_args()
    print("== %s（%d 个样本）" % (a.family, len(a.files)))
    derive(a.files, a.width)
    return 0


if __name__ == "__main__":
    sys.exit(main())
