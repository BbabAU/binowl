#!/usr/bin/env python3
# make_packer_samples.py — M3.4 壳家族节名判据的自构造正样本（matcher ground truth）
# 构造三家族节名 PE32+（结构复用 make_minipe 布局，节名替换为壳家族签名节名）：
#   packer_vmp.exe    : .vmp0 + .vmp1（VMProtect 双节命中）
#   packer_themida.exe: .themida（单节命中）
#   packer_enigma.exe : .enigma1（单节命中）
#   packer_plain.exe  : .text + .idata（负样本对照——普通节名不撞表）
# 与 binowl/packers.py 互不引用（双向验证）；判据 tier 不因构造样本升格。
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))  # tests/

SIZE = 0x800


def build(section_names, path):
    buf = bytearray(SIZE)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf[0x40:0x44] = b"PE\x00\x00"
    n = len(section_names)
    struct.pack_into("<HHIIIHH", buf, 0x44, 0x8664, n, 0x672A0000, 0, 0, 0xF0, 0x0022)
    # OptHdr PE32+ @0x58（240B，同 minipe 参数）
    ENTRY, IMAGE_BASE = 0x1000, 0x140000000
    opt = struct.pack("<HBBIIIII Q II HHHHHH IIII HH QQQQ II",
                      0x20B, 14, 0, 0x200, 0x400, 0, ENTRY, 0x1000,
                      IMAGE_BASE, 0x1000, 0x200,
                      6, 0, 0, 0, 6, 0, 0,
                      0x3000, 0x200, 0, 3, 0x8160,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    buf[0x58:0x58 + len(opt) + 16 * 8] = opt + b"\x00" * (16 * 8)  # 数据目录全空
    # 节表 @0x148（n×40B）：首节可执行放 0x1000/0x400，其余数据节顺排
    off = 0x148
    raw = 0x400
    for i, name in enumerate(section_names):
        vaddr = 0x1000 * (i + 1)
        chars = 0x60000020 if i == 0 else 0xC0000040
        struct.pack_into("<8sIIIIIIHHI", buf, off + i * 40,
                         name.encode()[:8], 0x100, vaddr, 0x200, raw, 0, 0, 0, 0, chars)
        raw += 0x200
    buf[0x400] = 0xC3  # 入口 ret
    open(os.path.join(HERE, path), "wb").write(bytes(buf))
    print("%s written, %d bytes" % (path, len(buf)))


build([".vmp0", ".vmp1"], "packer_vmp.exe")
build([".themida", ".rsrc"], "packer_themida.exe")
build([".enigma1", ".enigma2"], "packer_enigma.exe")
build([".text", ".idata"], "packer_plain.exe")
