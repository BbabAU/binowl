#!/usr/bin/env python3
# test_elf32.py — ELF32 解析回归（2026-12-19 ELF 恶意真实样本校准钉测试）
# 背景：theZoo 真实样本（Wirenet i386 / Mirai.B ARM / Encoder.1）撞出
#       「ELF64 专用解析器」缺口（i386/ARM 全崩）——本套件锁死修复。
# 样本：tests/make_minelf32.py 自构造（分发集内）；真实样本仅路径引用 + skipif 守卫。
import os
import re
import shutil
import subprocess

import pytest

from conftest import SKIP_CLI
from binowl.elf import decode_relr_entries, parse, rtype_name  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
REAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples", "2026-12-19_elfmalware")  # 相对本文件推算；不存在即跳过

CASES = {  # 文件名 → (e_machine, 类型名前缀)
    "minelf32_i386.elf": (3, "R_386_"),
    "minelf32_arm.elf": (40, "R_ARM_"),
    "minelf32_arm_be.elf": (40, "R_ARM_"),   # 大端：覆盖 end='>' 路径
}
SEC_NAMES = ["", ".dynsym", ".dynstr", ".rel.dyn", ".rel.plt", ".got", ".got.plt",
             ".text", ".dynamic", ".shstrtab"]


@pytest.mark.parametrize("name", sorted(CASES))
def test_elf32_header_and_sections(name):
    mach, _ = CASES[name]
    r = parse(os.path.join(FIX, name))
    assert r["machine"] == mach and r["type"] == 2        # ET_EXEC
    assert r["entry"] == 0x80480e7
    assert [s[0] for s in r["sections"]] == SEC_NAMES
    assert [s[1] for s in r["sections"]][3] == "REL"     # SHT_REL（无 addend）被识别
    assert [(p[0], p[1]) for p in r["phdrs"]] == [(1, 5), (2, 6)]  # LOAD R E / DYNAMIC RW


@pytest.mark.parametrize("name", sorted(CASES))
def test_elf32_dynamic_needed(name):
    d = parse(os.path.join(FIX, name))["dynamic"]
    assert d["needed"] == ["libc.so.6"]
    assert d["strtab_off"] == d["strtab_vaddr"] - 0x08048000   # vaddr→offset 经 PT_LOAD 换算


@pytest.mark.parametrize("name", sorted(CASES))
def test_elf32_rel_relocations(name):
    _, pre = CASES[name]
    arm = pre == "R_ARM_"
    r = parse(os.path.join(FIX, name))
    got = {sec: ents for (sec, _off, ents) in r["relocations"]}
    assert sorted(got) == [".rel.dyn", ".rel.plt"]
    # r_info 拆解：ELF32 = 高 24 位符号序号 | 低 8 位类型（≠ ELF64 的 32/32 切分）
    rel_t, glob_t = (23, 21) if arm else (8, 6)
    assert got[".rel.dyn"][0][1:4] == (rel_t, rel_t, pre + "RELATIVE")            # sym_idx=0
    assert got[".rel.dyn"][1][1:4] == ((1 << 8) | glob_t, glob_t, pre + "GLOB_DAT")
    assert got[".rel.dyn"][1][5] == "foo" and got[".rel.dyn"][1][7] == 0          # REL：addend 恒 0
    assert [e[3] for e in got[".rel.plt"]] == [pre + "JUMP_SLOT"] * 2
    assert [e[5] for e in got[".rel.plt"]] == ["foo", "bar"]


def test_elf32_dynsym():
    syms = parse(os.path.join(FIX, "minelf32_i386.elf"))["symbols"]["dynsym"]
    assert [(s[0], s[3], s[4], s[5]) for s in syms] == [
        ("", "LOCAL", "NOTYPE", 0), ("foo", "GLOBAL", "FUNC", 0), ("bar", "GLOBAL", "NOTYPE", 0)]


def test_rtype_name_table():
    assert rtype_name(62, 7) == "R_X86_64_JUMP_SLOT"
    assert rtype_name(3, 7) == "R_386_JUMP_SLOT"       # readelf 实测真名（非 JMP_SLOT）
    assert rtype_name(40, 22) == "R_ARM_JUMP_SLOT"
    assert rtype_name(3, 123) == "R_386_?123"           # 未知类型占位
    assert rtype_name(8, 1) == "R_mach8_1"               # 未知机器不猜


def test_decode_relr_word4():
    # 0b111 = 位图字（bit0=1）：bit1、bit2 两位置位 → +8、+16
    assert decode_relr_entries([0x1000, 0b111, 0x2000]) == [0x1000, 0x1008, 0x1010, 0x2000]
    # ELF32 RELR：字长 4、位宽 31（地址/步长随 word）
    assert decode_relr_entries([0x1000, 0b111, 0x2000], word=4) == [0x1000, 0x1004, 0x1008, 0x2000]


@pytest.mark.skipif(not shutil.which("readelf"), reason="readelf 不可用")
@pytest.mark.parametrize("name", sorted(CASES))
def test_elf32_cross_validate_with_readelf(name):
    """重定位「偏移/类型名/符号名」逐行对拍 readelf -rW（R16 常量对拍律）。"""
    path = os.path.join(FIX, name)
    out = subprocess.run(["readelf", "-rW", path], capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        w = line.split()
        # readelf 行：Offset Info Type [Sym.Value [Symbol's Name]]（RELATIVE 行无值列）
        if len(w) >= 3 and re.fullmatch(r"[0-9a-f]{8}", w[0]) and w[2].startswith("R_"):
            rows.append((w[0], w[2], w[4].split("@")[0] if len(w) > 4 else ""))
    ours = [("%08x" % e[0], e[3], e[5]) for (_s, _o, ents) in parse(path)["relocations"] for e in ents]
    assert len(rows) == 4, out
    assert ours == rows
    hdr = subprocess.run(["readelf", "-h", path], capture_output=True, text=True).stdout
    assert re.search(r"Number of section headers:\s+10", hdr) and re.search(r"Number of program headers:\s+2", hdr)


# ---- 真实样本（路径引用 + skipif；样本不进分发集）----
@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Wirenet__i386_exe_dyn.elf")), reason=SKIP_CLI)
def test_real_i386_wirenet():
    r = parse(os.path.join(REAL, "Wirenet__i386_exe_dyn.elf"))
    assert r["machine"] == 3 and r["entry"] == 0x804ccda
    assert len(r["sections"]) == 21 and len(r["phdrs"]) == 9
    assert r["security"]["relro"] == "partial" and r["security"]["pie"] == "no"
    assert sum(len(x[2]) for x in r["relocations"]) == 74          # readelf -rW 74 行
    # readelf -SW 实测：仅 .rel.plt 一节（74 条全 JUMP_SLOT），无 .rel.dyn——不按「应有类型」臆断
    assert [x[0] for x in r["relocations"]] == [".rel.plt"]
    assert {e[3] for (_s, _o, es) in r["relocations"] for e in es} == {"R_386_JUMP_SLOT"}
    assert r["symbols"]["dynsym"][1][0] == "setsockopt"


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "MiraiB__arm_exe_static.elf")), reason=SKIP_CLI)
def test_real_arm_mirai_exec_stack():
    r = parse(os.path.join(REAL, "MiraiB__arm_exe_static.elf"))
    assert r["machine"] == 40 and r["entry"] == 0x8194
    assert len(r["sections"]) == 29
    # Mirai 的 GNU_STACK = RWE：可执行栈（壳/自修改代码的常见指纹，真实恶意样本实证）
    assert r["security"]["nx"] == "disabled" and r["security"]["nx_reason"] == "GNU_STACK RWE"
    assert r["relocations"] == [] and r["dynamic"] is None   # 静态链接无 REL/RELA


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Encoder1__i386_exe_static.elf")), reason=SKIP_CLI)
def test_real_i386_sectionless_encoder():
    r = parse(os.path.join(REAL, "Encoder1__i386_exe_static.elf"))
    # 勒索样本 Encoder.1：shnum=0 → 无节表，解析不崩（防御性空节表）
    assert r["sections"] == [] and r["symbols"]["dynsym"] is None
    assert len(r["phdrs"]) == 2 and r["entry"] == 0xc1c5e8


# ---- fp / map 的 ELF32 同病病灶（各自持有 ELF64 写死的节表读取）----
@pytest.mark.parametrize("name", sorted(CASES))
def test_elf32_fingerprint_no_crash(name):
    """fp 净室自读节表原为 ELF64 写死（i386/ARM 真实样本崩溃 rc=3）——自构造 ELF32 三变体全语义化。
    断言只用自构造样本的已知事实：无 .symtab → stripped=True；无 .comment → compiler unknown。"""
    import binowl.fingerprint as fp
    res = fp.fingerprint(os.path.join(FIX, name))
    assert res["stripped"] is True          # 无 .symtab（结构事实，非猜测）
    assert res["compiler"] is None
    assert res["family"] is None and res["packer_version"] is None   # 无壳（结构事实）


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "MiraiB__arm_exe_static.elf")), reason=SKIP_CLI)
def test_real_arm_mirai_fp_and_map_labels():
    """Mirai ARM：fp stripped=False（.symtab 存在）；map 入口落点与列表行同号且地址区间自洽
    （原 phdr 下标 #1 与列表序号 #0 同物异号）。"""
    import binowl.fingerprint as fp
    import binowl.map as bmap
    path = os.path.join(REAL, "MiraiB__arm_exe_static.elf")
    assert fp.fingerprint(path)["stripped"] is False
    r = parse(path)
    text = bmap.render_elf(bmap.elf_memory_map(r), r)   # 返回整段文本（非行列表）
    assert "entry 0x8194 -> file offset 0x194 (LOAD #0)" in text
    assert "LOAD #0  R E  vaddr [0x8000, 0x23bd4)" in text   # 同号行的区间确实包含入口 0x8194


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Encoder1__x64_exe_static.elf")), reason=SKIP_CLI)
def test_real_encoder_upx_packed_elf():
    """Linux.Encoder.1 勒索样本（x64 变体）= UPX 3.91 加壳 ELF：真实恶意样本的主流形态
    被 UPX 判据抓到（UPX! magic ∧ e_shnum==0 ∧ $Info 串三条件）。"""
    import binowl.fingerprint as fp
    res = fp.fingerprint(os.path.join(REAL, "Encoder1__x64_exe_static.elf"))
    assert res["family"] == "UPX" and res["packer_version"] == "3.91"
