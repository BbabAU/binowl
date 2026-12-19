#!/usr/bin/env python3
"""make_minelf32.py — 自构造极简 ELF32 样本（2026-12-19 ELF32 校准钉测试用）。

背景：ELF 恶意真实样本（theZoo：Wirenet i386 / Mirai.B ARM / Encoder.1）撞出
「ELF64 专用解析器」缺口；真实样本不进分发集，故本脚本构造等结构的最小样本：
  - ELF32 头 + 2 段（PT_LOAD / PT_DYNAMIC）
  - 节：.dynsym .dynstr .rel.dyn .rel.plt .got .got.plt .text .dynamic .shstrtab
  - SHT_REL（无 addend）重定位：RELATIVE + GLOB_DAT + JUMP_SLOT（i386/ARM 类型码不同）
  - 大端变体覆盖 end='>' 路径

产出（tests/fixtures/）：minelf32_i386.elf / minelf32_arm.elf / minelf32_arm_be.elf
再生：python3 tests/make_minelf32.py
"""
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")

BASE = 0x08048000          # 链接基址（ET_EXEC）
EHDR_SZ, PHDR_SZ, SHDR_SZ = 52, 32, 40

# 机器相关类型码（readelf -rW 实测定标 2026-12-19：Wirenet i386 / Mirai.B ARM）
SPEC = {
    "i386": dict(machine=3, be=False, relative=8, glob_dat=6, jmp_slot=7,
                 prefix="R_386_"),
    "arm": dict(machine=40, be=False, relative=23, glob_dat=21, jmp_slot=22,
                prefix="R_ARM_"),
}


def build(key, be_override=None):
    sp = SPEC[key]
    be = sp["be"] if be_override is None else be_override
    end = ">" if be else "<"
    P, I = "I", "I"

    # ---- 字符串表与符号 ----
    dynstr = b"\x00libc.so.6\x00foo\x00bar\x00"
    off_libc, off_foo, off_bar = 1, 11, 15
    # Elf32_Sym(16B): st_name st_value st_size st_info st_other st_shndx
    def sym(name, info, shndx=0):
        return struct.pack(end + "IIIBBH", name, 0, 0, info, 0, shndx)
    dynsym = (sym(0, 0)                                   # [0] 空
              + sym(off_foo, 0x12, 0)                     # [1] foo  GLOBAL FUNC UNDEF
              + sym(off_bar, 0x10, 0))                    # [2] bar  GLOBAL NOTYPE UNDEF

    def rel(off, sym_idx, rtype):
        return struct.pack(end + "II", off, (sym_idx << 8) | rtype)
    rel_dyn = (rel(BASE + 0x1000, 0, sp["relative"])
               + rel(BASE + 0x1004, 1, sp["glob_dat"]))
    rel_plt = (rel(BASE + 0x1100, 1, sp["jmp_slot"])
               + rel(BASE + 0x1104, 2, sp["jmp_slot"]))
    got = b"\x00" * 8
    got_plt = b"\x00" * 8
    text = b"\x90" * 4                                   # 占位指令（.text 4B）
    shstrtab = b"\x00.dynsym\x00.dynstr\x00.rel.dyn\x00.rel.plt\x00.got\x00.got.plt\x00.text\x00.dynamic\x00.shstrtab\x00"
    n = lambda s: shstrtab.index(s.encode() + b"\x00")      # noqa: E731

    # ---- 布局：ehdr | phdrs | 各节数据 | dynamic | shstrtab | shdr 表 ----
    cur = EHDR_SZ + 2 * PHDR_SZ
    def place(blob):
        nonlocal cur
        off = cur
        cur += len(blob)
        return off, blob
    (o_dynsym, d_dynsym), (o_dynstr, d_dynstr) = place(dynsym), place(dynstr)
    (o_reldyn, d_reldyn), (o_relplt, d_relplt) = place(rel_dyn), place(rel_plt)
    (o_got, d_got), (o_gotplt, d_gotplt) = place(got), place(got_plt)
    (o_text, d_text) = place(text)
    va = lambda o: BASE + o                               # noqa: E731
    dyn_items = [(1, off_libc),                      # DT_NEEDED（值=dynstr 内偏移，非 vaddr）
                 (5, va(o_dynstr)), (6, va(o_dynsym)), (10, len(dynstr)),
                 (17, 17),                              # DT_PLTREL = DT_REL(17)
                 (18, va(o_reldyn)), (19, len(d_reldyn)), (20, 8),  # DT_REL/RELSZ/RELENT
                 (23, va(o_relplt)), (2, len(d_relplt)), (0, 0)]
    o_dyn, d_dyn = place(b"".join(struct.pack(end + "II", t, v) for t, v in dyn_items))
    o_shstr, d_shstr = place(shstrtab)

    def shdr(name, typ, off, size, link=0, info=0, entsize=0, flags=0):
        return struct.pack(end + "IIIIIIIIII", n(name), typ, flags, va(off) if off else 0,
                          off, size, link, info, 4, entsize)
    SHT = dict(dynsym=11, dynstr=3, reldyn=9, relplt=9, got=1, gotplt=1, text=1, dyn=6, shstr=3)
    # link: .dynsym→.dynstr(2)；.rel.dyn→.dynsym(1)，info→.got(5)；.rel.plt info→.got.plt(6)
    shdrs = (shdr("", 0, 0, 0)
             + shdr(".dynsym", 11, o_dynsym, len(d_dynsym), link=2, info=1, entsize=16)
             + shdr(".dynstr", 3, o_dynstr, len(d_dynstr))
             + shdr(".rel.dyn", 9, o_reldyn, len(d_reldyn), link=1, info=5, entsize=8)
             + shdr(".rel.plt", 9, o_relplt, len(d_relplt), link=1, info=6, entsize=8)
             + shdr(".got", 1, o_got, len(d_got), flags=3)
             + shdr(".got.plt", 1, o_gotplt, len(d_gotplt), flags=3)
             + shdr(".text", 14, o_text, len(d_text), flags=6)
             + shdr(".dynamic", 6, o_dyn, len(d_dyn), link=2, flags=3)
             + shdr(".shstrtab", 3, o_shstr, len(d_shstr)))
    o_shdr, d_shdr = place(shdrs)

    ehdr = (b"\x7fELF" + bytes([1, 2 if be else 1, 1, 0]) + b"\x00" * 8
            + struct.pack(end + "HHIIIIIHHHHHH", 2, sp["machine"], 1,
                          va(o_text), EHDR_SZ, o_shdr, 0, EHDR_SZ,
                          PHDR_SZ, 2, SHDR_SZ, 10, 9))
    # PT_LOAD（R E 覆盖全文件）+ PT_DYNAMIC；Elf32_Phdr: type off vaddr paddr filesz memsz flags align
    total = len(ehdr) + len(d_shdr) + (o_shdr - EHDR_SZ)   # 占位，下面按实际长度重算
    body = d_dynsym + d_dynstr + d_reldyn + d_relplt + d_got + d_gotplt + d_text + d_dyn + d_shstr
    assert EHDR_SZ + 2 * PHDR_SZ + len(body) == o_shdr
    filesz = EHDR_SZ + 2 * PHDR_SZ + len(body) + len(d_shdr)
    def phdr(typ, off, flags, size):
        return struct.pack(end + "IIIIIIII", typ, off, va(off), va(off), size, size, flags, 0x1000)
    phdrs = (phdr(1, 0, 5, filesz) + phdr(2, o_dyn, 6, len(d_dyn)))
    assert o_shdr + len(d_shdr) == filesz
    return ehdr + phdrs + body + d_shdr


if __name__ == "__main__":
    for name, key, be in [("minelf32_i386.elf", "i386", None),
                          ("minelf32_arm.elf", "arm", None),
                          ("minelf32_arm_be.elf", "arm", True)]:
        blob = build(key, be)
        with open(os.path.join(FIX, name), "wb") as fh:
            fh.write(blob)
        print("%-24s %d bytes" % (name, len(blob)))
