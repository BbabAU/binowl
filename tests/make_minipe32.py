#!/usr/bin/env python3
# make_minipe32.py — M3.3③ 独立构造最小 PE32（32 位，与 binowl/iat.py 解析代码互不引用，双向验证）
# 布局与 minipe.exe（PE32+ 版）同构，仅头部换成 32 位：
#   DOS头64B(含e_lfanew=0x40) + PE sig + COFF(20B) + OptHdrPE32(0xE0=224B) +
#   节表(2×40B @0x138) + .text@0x400 + .idata@0x600
# .idata 与 minipe 完全同构（descriptor@0x600 / name@0x628 / IAT@0x640 / INT@0x660 / hint/name@0x700），
# 但 thunk 为 4 字节；INT/IAT 数组 = [ExitProcess(名字), 0x80000005(序号 #5), 0]：
#   entry[0] ILT=IAT=0x2100 → hint=0 + "ExitProcess"（名字导入）
#   entry[1] ILT=IAT=0x80000005 → bit31=1 序号导入 ordinal=5（1<<31 ord_flag 路径覆盖）
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))          # tests/

SIZE = 0x800
buf = bytearray(SIZE)

# ---- DOS header ----
buf[0:2] = b"MZ"
struct.pack_into("<I", buf, 0x3C, 0x40)          # e_lfanew

# ---- PE signature + COFF header @0x40 ----
buf[0x40:0x44] = b"PE\x00\x00"
MACHINE, NSECT, OPTSZ, CHARS = 0x14C, 2, 0xE0, 0x0102       # i386, 2 节, PE32 opt
struct.pack_into("<HHIIIHH", buf, 0x44, MACHINE, NSECT, 0x672A0000, 0, 0, OPTSZ, CHARS)

# ---- Optional header PE32 @0x58 (224B) ----
# 字段序（30 项，R1 字段计数先行）：Magic(H) LinkerVer(B,B) | Size3×I Entry/I BaseOfCode/I
#         BaseOfData/I ImageBase/I SectAlign/I FileAlign/I —— 9×I | OS·Img·SubVer 6×H | Win32Ver/I
#         SizeOfImage/I SizeOfHeaders/I CheckSum/I | Subsys(H) DllChars(H) | Stack2×I Heap2×I | Loader/I NumRva/I
ENTRY, IMAGE_BASE, SECT_ALIGN, FILE_ALIGN = 0x1000, 0x400000, 0x1000, 0x200
SIZEOF_IMAGE, SIZEOF_HEADERS, SUBSYS = 0x3000, 0x200, 3
opt = struct.pack("<HBBIIIIIIIII HHHHHH IIII HH IIII II",
                  0x10B, 14, 0, 0x200, 0x400, 0, ENTRY, 0x1000, 0x1000,
                  IMAGE_BASE, SECT_ALIGN, FILE_ALIGN,
                  6, 0, 0, 0, 6, 0, 0,
                  SIZEOF_IMAGE, SIZEOF_HEADERS, 0, SUBSYS, 0x8160,
                  0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
dirs = (struct.pack("<II", 0, 0)                      # [0] Export — 空
        + struct.pack("<II", 0x2000, 0x50)           # [1] Import — 导入表
        + b"\x00" * (14 * 8))                         # [2..15] 空
buf[0x58:0x58 + len(opt) + len(dirs)] = opt + dirs

# ---- 节表 @0x138 (2×40B) ----
def sect(name, vsize, vaddr, rawsize, rawptr, chars):
    return struct.pack("<8sIIIIIIHHI", name.encode(), vsize, vaddr,
                       rawsize, rawptr, 0, 0, 0, 0, chars)

buf[0x138:0x138 + 40] = sect(".text", 0x100, 0x1000, 0x200, 0x400, 0x60000020)
buf[0x138 + 40:0x138 + 80] = sect(".idata", 0x140, 0x2000, 0x200, 0x600, 0xC0000040)

# ---- .text @0x400: 入口代码（ret）----
buf[0x400] = 0xC3

# ---- .idata @0x600: 导入表（RVA→RAW delta = 0x2000-0x600 = 0x1A00，与 minipe 同构）----
#   Descriptor  @RVA0x2000 → RAW0x600 : INT_RVA=0x2060, Name_RVA=0x2028, IAT_RVA=0x2040
#   终止符      @RVA0x2014 → RAW0x614 : 20B 全零
#   DLL 名      @RVA0x2028 → RAW0x628 : "KERNEL32.dll\0"
#   IAT         @RVA0x2040 → RAW0x640 : [0x2100, 0x80000005, 0]（4B thunk）
#   INT         @RVA0x2060 → RAW0x660 : [0x2100, 0x80000005, 0]（4B thunk）
#   Hint/Name   @RVA0x2100 → RAW0x700 : hint=0 + "ExitProcess\0"
buf[0x600:0x600 + 20] = struct.pack("<IIIII", 0x2060, 0, 0, 0x2028, 0x2040)
buf[0x600 + 20:0x600 + 40] = b"\x00" * 20          # 终止 descriptor
buf[0x628:0x628 + 13] = b"KERNEL32.dll\x00"
struct.pack_into("<I", buf, 0x640, 0x2100)          # IAT[0] 名字导入
struct.pack_into("<I", buf, 0x644, 0x80000005)     # IAT[1] 序号导入 #5
struct.pack_into("<I", buf, 0x648, 0)               # 终止
struct.pack_into("<I", buf, 0x660, 0x2100)          # INT[0]
struct.pack_into("<I", buf, 0x664, 0x80000005)     # INT[1]
struct.pack_into("<I", buf, 0x668, 0)              # 终止
buf[0x700:0x700 + 2] = b"\x00\x00"                  # hint
buf[0x702:0x702 + 12] = b"ExitProcess\x00"

# 双落盘：tests/minipe32.exe = 生成器源（make_iat_samples.py 的 base32），
# tests/fixtures/minipe32.exe = 回归锚点（test_iat 直接引用——比 minipe 的手工双拷贝更可复现）
for path in (os.path.join(HERE, "minipe32.exe"),
             os.path.join(HERE, "fixtures", "minipe32.exe")):
    open(path, "wb").write(bytes(buf))
    print("minipe32.exe written, %d bytes -> %s" % (len(buf), path))
