#!/usr/bin/env python3
# binowl.elf — ELF 手解解析器（纯 struct；ELF64 + ELF32，32 位支持 2026-12-19 真实样本校准补齐）
# 谱系：2026-11-06 mini_elf.py（白银任务）→ 2026-11-07 基线A：新增节区表+节名解析
#        → 2026-11-07 白银：新增动态段解析（PT_DYNAMIC → DT_NEEDED）
#        → 2026-11-08 白银：新增符号表解析（SHT_SYMTAB/SHT_DYNSYM → 符号名+地址）
#        → 2026-11-09 白银：新增重定位解析（SHT_RELA → offset/type/sym_idx/sym_name/addend）
import struct

from binowl._render import p as _p
import sys

SH_TYPES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
            5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
            10: "SHLIB", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
            17: "GROUP", 18: "SYMTAB SHndx", 19: "RELR",
            0x6ffffff6: "GNU_HASH",
            0x6ffffffd: "VERDEF", 0x6ffffffe: "VERNEED", 0x6fffffff: "VERSYM"}

PT_TYPES = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE",
            6: "PHDR", 7: "TLS", 0x6474e550: "EH_FRAME", 0x6474e551: "STACK",
            0x6474e552: "RELRO", 0x6474e553: "PROPERTY"}
PT_LOAD, PT_DYNAMIC = 1, 2
PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 3, 0x6474e551, 0x6474e552

DT_TAGS = {0: "NULL", 1: "NEEDED", 2: "PLTRELSZ", 3: "PLTGOT", 4: "HASH",
           5: "STRTAB", 6: "SYMTAB", 7: "RELA", 8: "RELASZ", 9: "RELAENT",
           10: "STRSZ", 11: "SYMENT", 15: "RPATH", 20: "PLTREL", 21: "DEBUG",
           22: "TEXTREL", 23: "JMPREL", 24: "BIND_NOW", 30: "FLAGS",
           0x19: "INIT_ARRAY", 0x1a: "FINI_ARRAY",
           0x1b: "INIT_ARRAYSZ", 0x1c: "FINI_ARRAYSZ", 0x6ffffffb: "FLAGS_1",
           0x6ffffffe: "VERNEED", 0x6fffffff: "VERNEEDNUM", 0x6ffffff0: "VERSYM"}
# 2026-11-10 修正：原表 15:"DEBUG"/21:"JMPREL"/23:"BIND_NOW" 三处错位
# （真值 15=RPATH 21=DEBUG 22=TEXTREL 23=JMPREL 24=BIND_NOW 30=FLAGS），
# 今日 RELRO 语义依赖 tag 24 精确值，错误暴露并修复。
DT_BIND_NOW_TAG, DT_FLAGS_TAG, DT_FLAGS_1_TAG = 24, 30, 0x6ffffffb
DF_BIND_NOW, DF_1_NOW = 0x8, 0x1  # DT_FLAGS / DT_FLAGS_1 的立即绑定位
# RELR 打包重定位三标签（2026-12-02 M3.3② 定标：值域 readelf -d 实测对拍——
# 预研 36/37/38 被证伪，真值 RELRSZ=35/RELR=36/RELRENT=37，R16 常量对拍律当场拦下）
DT_RELRSZ_TAG, DT_RELR_TAG, DT_RELRENT_TAG = 35, 36, 37
DT_TAGS.update({35: "RELRSZ", 36: "RELR", 37: "RELRENT"})
ET_EXEC, ET_DYN = 2, 3
DT_NULL, DT_NEEDED, DT_STRTAB = 0, 1, 5
SHT_SYMTAB, SHT_DYNSYM, SHT_RELA = 2, 11, 4
SHT_REL = 9  # 无 addend 重定位（SHT_REL；ELF32 i386/ARM 的 .rel.dyn/.rel.plt 即此类型）
SHT_RELR = 19  # 打包相对重定位节（.relr.dyn）
ST_BIND = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}
ST_TYPE = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE"}
# x86-64 重定位类型（本机实测覆盖：5/6/7/8/37；其余为常见静态链接类型，防御性收录）
R_TYPES = {0: "R_X86_64_NONE", 1: "R_X86_64_64", 2: "R_X86_64_PC32", 3: "R_X86_64_GOT32",
           4: "R_X86_64_PLT32", 5: "R_X86_64_COPY", 6: "R_X86_64_GLOB_DAT",
           7: "R_X86_64_JUMP_SLOT", 8: "R_X86_64_RELATIVE", 9: "R_X86_64_GOTPCREL",
           11: "R_X86_64_32", 12: "R_X86_64_32S", 16: "R_X86_64_16", 17: "R_X86_64_PC16",
           18: "R_X86_64_8", 32: "R_X86_64_PC64", 37: "R_X86_64_IRELATIVE",
           41: "R_X86_64_GOTPCRELX", 42: "R_X86_64_REX_GOTPCRELX"}
# ELF32 重定位类型（2026-12-19 ELF32 校准补表；mach= e_machine 值：3=i386 40=ARM）
R_TYPES_386 = {0: "R_386_NONE", 1: "R_386_32", 2: "R_386_PC32", 3: "R_386_GOT32",
               4: "R_386_PLT32", 5: "R_386_COPY", 6: "R_386_GLOB_DAT",
               7: "R_386_JUMP_SLOT", 8: "R_386_RELATIVE", 9: "R_386_GOTOFF",
               10: "R_386_GOTPC", 20: "R_386_16", 21: "R_386_PC16",
               22: "R_386_8", 23: "R_386_PC8", 42: "R_386_IRELATIVE"}
R_TYPES_ARM = {0: "R_ARM_NONE", 1: "R_ARM_PC24", 2: "R_ARM_ABS32", 3: "R_ARM_REL32",
               5: "R_ARM_ABS32_NOI", 10: "R_ARM_THM_CALL", 17: "R_ARM_REL32_NOI",
               20: "R_ARM_COPY", 21: "R_ARM_GLOB_DAT", 22: "R_ARM_JUMP_SLOT",
               23: "R_ARM_RELATIVE", 24: "R_ARM_GOTOFF32", 25: "R_ARM_BASE_PREL",
               26: "R_ARM_GOT_BREL", 27: "R_ARM_PLT32", 28: "R_ARM_CALL",
               29: "R_ARM_JUMP24", 30: "R_ARM_THM_JUMP24", 160: "R_ARM_IRELATIVE"}
R_TYPES_BY_MACH = {62: ("R_X86_64_", R_TYPES), 3: ("R_386_", R_TYPES_386), 40: ("R_ARM_", R_TYPES_ARM)}


def rtype_name(machine, rtype):
    """重定位类型码 → 名称（按 e_machine 查表；未知机器/未知类型返回占位）。"""
    ent = R_TYPES_BY_MACH.get(machine)
    if ent is None:
        return "R_mach%d_%d" % (machine, rtype)
    prefix, tbl = ent
    return tbl.get(rtype, prefix + "?%d" % rtype)


def _table(data, off, n, entsz, std_size, one):
    """定长表的一次性解包（等价加速用，2026-12-24，TASK_perf_elf_parity.md）。

    仅当条目大小就是标准大小、且整表都在文件内时，用 iter_unpack 在整表缓冲上逐条产出（格式串 one 与原逐条
    路径是同一个），返回与逐条 unpack_from 同值同序的列表；其余情况返回 None——调用方须走原逐条路径，
    让越界时的 struct.error（含报错时机）原样发生。one = 单条记录的完整格式串（如 "<IBBHQQ"）。
    教训：不能用 "<%dIBBHQQ"——重复数只作用于紧随其后的那一个格式字符，字段会整体错位
    （当天快慢路径差分 359 例里抓出 42 例不一致，符号表被读空）。"""
    if n <= 0 or entsz != std_size or off + n * std_size > len(data):
        return None
    return list(struct.iter_unpack(one, memoryview(data)[off:off + n * std_size]))


def pflags_str(f):
    """ELF p_flags(R=4/W=2/X=1) → readelf 风格 "R" / "RW" / "RW E"（缺位字符不出现，strip 收尾）。
    map/memory 视图与 mcp/tool_map 共用此单一实现（2026-11-30 去冗余：原两处同体重复）。"""
    return (("R" if f & 4 else "") + ("W" if f & 2 else "")
            + (" E" if f & 1 else "")).strip()


def decode_relr_entries(entries, word=8):
    """RELR 打包表 → 展开的重定位地址列表（位图四规则，纯函数）。

    entries = 逐个 Relr 字（整数列表，调用方负责按端序解包）。
    word = 地址字长（ELF32=4 / ELF64=8；2026-12-19 ELF32 校准补参，位宽=8*word-1）。
    规则（VoidTrace 原文级 + dyn_relr 实测定标 2026-12-02）：
      偶字（bit0=0）= 地址：本条即重定位地址，且 base = addr + 8；
      奇字（bit0=1）= 位图：bit i（1..63）为 1 → 展开地址 base + (i-1)*8；
      位图处理完后 base += 63*8（0x1F8）。
    校准证据：dyn_relr 三字 0x3d88/0x1f/0xff200001 → 14 地址与 readelf
    展开表全等（bit21→+0xa0 实证 (i-1)*8 约定，非 bit 序号直乘）。"""
    addrs = []
    base = 0
    nbits = word * 8 - 1  # 位图可用位数（ELF64=63 / ELF32=31）
    for e in entries:
        if e & 1 == 0:
            addrs.append(e)
            base = e + word
        else:
            for i in range(1, nbits + 1):
                if e & (1 << i):
                    addrs.append(base + (i - 1) * word)
            base += nbits * word
    return addrs


def parse(path):
    """解析 ELF：返回 {type, machine, entry, phdrs, sections, dynamic, symbols, relocations, relr, security}——字段语义与 readelf 对齐（对拍证据见 artifacts/）。relr = DT_RELR 打包表展开（无 RELR 时 None）。"""
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF", "not ELF"
    ei_class, ei_data = data[4], data[5]
    # ELF32/ELF64 分格式（2026-12-19 ELF 恶意样本校准：i386/ARM 真实样本撞出
    # 「64 位格式套 32 位 ELF」→ e_shoff 错到 2^53 量级崩溃；此前 ELF32 零真实覆盖）
    is64 = ei_class == 2
    end = "<" if ei_data == 1 else ">"
    PTR = "Q" if is64 else "I"
    (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flg, _ehsz,
     e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = \
        struct.unpack_from(end + "HHI" + PTR * 3 + "IHHHHHH", data, 16)
    DYN_SZ, SYM_SZ, RELA_SZ, REL_SZ = (16, 24, 24, 16) if is64 else (8, 16, 12, 8)

    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if is64:  # ELF64：type|flags|offset|vaddr|paddr|filesz|memsz|align
            (p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, p_memsz, _al) = \
                struct.unpack_from(end + "II" + PTR * 6, data, off)
        else:  # Elf32_Phdr：flags 在末尾（字段序 ≠ ELF64——R1 数过）
            (p_type, p_offset, p_vaddr, _pa, p_filesz, p_memsz, p_flags, _al) = \
                struct.unpack_from(end + "I" + PTR * 5 + "II", data, off)
        # 2026-11-24 M3.1：元组 5→6 字段，补 p_memsz（内存映射视图需区分文件背衬 filesz 与零填充 memsz）
        phdrs.append((p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))

    # ---- 节表 + shstrtab 节名（基线A新增） ----
    # 元组增补 sh_link/sh_entsize（2026-11-08：符号表解析需要 sh_link 定位字符串表节）
    shdrs = []
    if e_shoff and e_shoff + e_shnum * e_shentsize <= len(data):
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if is64:
                (sh_name, sh_type, _fl, sh_addr, sh_offset, sh_size,
                 sh_link, _info, _align, sh_entsz) = struct.unpack_from(end + "II" + PTR * 4 + "IIII", data, off)  # sh_flags 在 ELF64 是 Xword(8B)
            else:  # Elf32_Shdr：flags 在 type 之后（字段序 ≠ ELF64——数过）
                (sh_name, sh_type, _fl, sh_addr, sh_offset, sh_size,
                 sh_link, _info, _align, sh_entsz) = struct.unpack_from(end + "IIIIIIIIII", data, off)
            shdrs.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsz))

    # shstrtab: 节表第 e_shstrndx 项给出字符串表的文件偏移与大小
    # M2.1（2026-11-16）：UPX 等加壳 ELF 的节表被剥（e_shnum==0），shdrs 为空——
    # 无节名可查，sections 置空（净室观察：file 显示 "no section header"；
    # 此前 shdrs[e_shstrndx] 直接 IndexError——M2 样本暴露的 M1 健壮性缺口）
    sections = []
    if shdrs:
        sn_off, sn_size = shdrs[e_shstrndx][3], shdrs[e_shstrndx][4]
        blob = data[sn_off:sn_off + sn_size]

        def cstr(o):
            e = blob.index(b"\x00", o)
            return blob[o:e].decode("ascii", "replace")

        sections = [(cstr(n), SH_TYPES.get(t, hex(t)), a, o, s)
                    for (n, t, a, o, s, _lk, _es) in shdrs]
    # ---- 动态段解析（2026-11-07 白银新增）----
    # 技术核心：DT_STRTAB 的值是 vaddr，PIE/非 PIE 中都可能与文件偏移不同，
    # 必须经 PT_LOAD 映射换算：file_off = vaddr - p_vaddr + p_offset
    def vaddr_to_off(v):
        for (_t, _fl, off, va, fsz, _msz) in phdrs:
            if _t == PT_LOAD and va <= v < va + fsz:
                return v - va + off
        return None

    dynamic = None
    dyn_ph = next((p for p in phdrs if p[0] == PT_DYNAMIC), None)
    if dyn_ph is not None:
        _t, _fl, d_off, d_va, d_fsz, _msz = dyn_ph
        # Elf64_Dyn = { Elf64_Sxword d_tag; union d_val; } 共 16 字节
        entries = []
        for i in range(d_fsz // DYN_SZ):
            tag, val = struct.unpack_from(end + PTR + PTR, data, d_off + i * DYN_SZ)
            if tag == DT_NULL:
                entries.append((tag, val))
                break
            entries.append((tag, val))
        strtab_va = next((v for (t, v) in entries if t == DT_STRTAB), None)
        strtab_off = vaddr_to_off(strtab_va) if strtab_va is not None else None
        needed = []
        if strtab_off is not None:
            for (t, v) in entries:
                if t == DT_NEEDED:
                    s = strtab_off + v
                    e = data.index(b"\x00", s)
                    needed.append(data[s:e].decode("ascii", "replace"))
        dynamic = {"offset": d_off, "vaddr": d_va, "filesz": d_fsz,
                   "strtab_vaddr": strtab_va, "strtab_off": strtab_off,
                   "needed": needed, "n_entries": len(entries), "raw": entries}

    # ---- 符号表解析（2026-11-08 白银新增）----
    # 路线：节表直查（SHT_SYMTAB=2 完整静态表 / SHT_DYNSYM=11 动态表），
    # 符号名在 sh_link 指向的字符串表节（.strtab/.dynstr）里——sh_link 是【节索引】
    # Elf64_Sym(24B): st_name u32 | st_info u8 | st_other u8 | st_shndx u16 | st_value u64 | st_size u64
    # 注意：st_value 是链接视图的 vaddr（readelf 原样显示，无需换算文件偏移）；
    #       st_shndx==0(SHN_UNDEF) 表示导入符号，value 恒为 0
    def parse_symtab(sh_type):
        sym_sh = next((s for s in shdrs if s[1] == sh_type), None)
        if sym_sh is None:
            return None
        str_sh = shdrs[sym_sh[5]]  # sh_link → 配套字符串表节
        strtab = data[str_sh[3]:str_sh[3] + str_sh[4]]
        entsz = sym_sh[6] or SYM_SZ
        n = sym_sh[4] // entsz
        # 等价加速（2026-12-24，TASK_perf_elf_parity.md）：定长且整表在文件内 → _table 一次解包；
        # 否则回原逐条路径（越界时的 struct.error 原样保留）。名字解析与组装只此一处。
        if is64:
            one = end + "IBBHQQ"
            ni, vi, si, ii, xi = 0, 4, 5, 1, 3        # name|info|other|shndx|value|size
        else:  # Elf32_Sym(16B)：name|value|size|info|other|shndx
            one = end + "IIIBBH"
            ni, vi, si, ii, xi = 0, 1, 2, 3, 5
        raw = _table(data, sym_sh[3], n, entsz, SYM_SZ, one)
        if raw is None:
            raw = [struct.unpack_from(one, data, sym_sh[3] + i * entsz) for i in range(n)]
        syms = []
        for t in raw:
            st_name, st_info = t[ni], t[ii]
            nm = ""
            if st_name:
                e2 = strtab.index(b"\x00", st_name)
                nm = strtab[st_name:e2].decode("ascii", "replace")
            syms.append((nm, t[vi], t[si],
                         ST_BIND.get(st_info >> 4, hex(st_info >> 4)),
                         ST_TYPE.get(st_info & 0xF, hex(st_info & 0xF)),
                         t[xi]))
        return syms

    _symtab_cache = {}

    def symtab(sh_type):
        """等价加速（2026-12-24，TASK_perf_elf_parity.md）：同一张符号表一次解析只解一遍——此前「符号」一节
        解一遍、每个重定位节又各解一遍。parse_symtab 只依赖 sh_type 与文件内容，重复调用结果相同；返回的列表无人改动。"""
        if sh_type not in _symtab_cache:
            _symtab_cache[sh_type] = parse_symtab(sh_type)
        return _symtab_cache[sh_type]

    symbols = {"dynsym": symtab(SHT_DYNSYM), "symtab": symtab(SHT_SYMTAB)}

    # ---- 重定位解析（2026-11-09 白银新增）----
    # 路线：节表直查 SHT_RELA(4) 节（.rela.dyn / .rela.plt）
    # Elf64_Rela(24B) = r_offset u64 | r_info u64 | r_addend i64（3 字段，R1 数过）
    # r_info 拆解：高 32 位 = 符号表序号（0=无符号，RELATIVE/IRELATIVE 皆如此），
    #              低 32 位 = 重定位类型（x86_64: 8=RELATIVE 6=GLOB_DAT 7=JUMP_SLOT 5=COPY 37=IRELATIVE）
    # 联动：RELA 节的 sh_link 指向配套符号表节（.dynsym）→ 序号查名字；
    #       sh_info 指向重定位作用的节（.got/.got.plt/.bss）——A3 验收用它做落点交叉验证
    def parse_rela_sections():
        relocs = []
        for i, (_n, t, _a, o, s, lk, es) in enumerate(shdrs):
            if t not in (SHT_RELA, SHT_REL):
                continue
            has_add = t == SHT_RELA
            syms = None
            if lk < len(shdrs) and shdrs[lk][1] in (SHT_DYNSYM, SHT_SYMTAB):
                syms = symtab(shdrs[lk][1])     # 同一张符号表一次解析只解一遍（等价加速，见 symtab）
            entsz = es or (RELA_SZ if has_add else REL_SZ)
            n_ent = s // entsz
            # 等价加速（2026-12-24，TASK_perf_elf_parity.md）：RELA/REL 定长且整表在文件内 → _table 一次解包
            # （REL 补 addend=0，与原赋值同值）；否则回原逐条路径，越界时的 struct.error 原样保留。
            AQ = "q" if is64 else "i"
            if has_add:
                raw = _table(data, o, n_ent, entsz, RELA_SZ, end + PTR + PTR + AQ)
                if raw is None:
                    raw = [struct.unpack_from(end + PTR + PTR + AQ, data, o + j * entsz) for j in range(n_ent)]
            else:
                raw = _table(data, o, n_ent, entsz, REL_SZ, end + PTR + PTR)
                raw = ([(x, y, 0) for (x, y) in raw] if raw is not None
                       else [(struct.unpack_from(end + PTR + PTR, data, o + j * entsz) + (0,)) for j in range(n_ent)])
            S, M = (32, 0xFFFFFFFF) if is64 else (8, 0xFF)
            _empty = ("", 0)

            class _RNames(dict):
                """重定位类型名表：缺键时才调用 rtype_name——它是 (e_machine, rtype) 的纯函数，查表结果相同。"""
                def __missing__(self, t):
                    v = rtype_name(e_machine, t)
                    self[t] = v
                    return v

            # 等价加速（2026-12-24，TASK_perf_elf_parity.md）：逐条循环改表驱动的一次性组装。nmap 的键是
            # 符号序号（直接作列表下标），不含 0 号——序号 0 与越界都取空，与原判断「sym_idx 非零且未越界才查」同义
            # （0 号即便在畸形文件里起了名字也不取，原逻辑如此）。当天这里建表偏过一位，被输出快照与测试抓出。
            rname = _RNames()
            nmap = {i: (s[0], s[1]) for i, s in enumerate(syms or ()) if i}
            entries = [(o, i, t, rname[t], si, nv[0], nv[1], ad)
                       for (o, i, ad) in raw
                       for si, t in ((i >> S, i & M),)        # ELF64：高 32 位=符号序号 低 32 位=类型；ELF32：高 24 位 / 低 8 位
                       for nv in (nmap.get(si, _empty),)]
            relocs.append((sections[i][0], o, entries))
        return relocs

    relocations = parse_rela_sections()

    # ---- RELR 打包重定位解码（2026-12-02 白银 M3.3②）----
    # 路线：DT_RELR（动态段标签 35/36/37，readelf -d 实测定标）而非 SHT_RELR 节表
    # 直查——节表可被 objcopy 剥而动态段幸存（VoidTrace 实证：strip 洗不掉 DT_RELR，
    # objdump -R 走 BFD 节枚举所以丢条）；DT_RELR 值是 vaddr，须经 PT_LOAD 换算
    # （R6/R69 同族：vaddr≠offset）。位图展开 = decode_relr_entries 纯函数。
    # 节名仅 best-effort（渲染用；无节表时 None——解码不依赖节表）。
    relr = None
    if dynamic is not None:
        d_map = {t: v for (t, v) in dynamic["raw"]}
        if DT_RELR_TAG in d_map:
            sz = d_map.get(DT_RELRSZ_TAG, 0)
            ent = d_map.get(DT_RELRENT_TAG, 8)
            r_off = vaddr_to_off(d_map[DT_RELR_TAG])
            word = 8 if is64 else 4
            if r_off is not None and ent == word:
                n = sz // word
                words = list(struct.unpack_from(end + "%d%s" % (n, PTR), data, r_off))
                addrs = decode_relr_entries(words, word)
                sec_nm = next((sec[0] for sh, sec in zip(shdrs, sections)
                               if sh[1] == SHT_RELR), None)
                relr = {"offset": r_off, "vaddr": d_map[DT_RELR_TAG], "size": sz,
                        "entsize": ent, "n_entries": n,
                        "n_locations": len(addrs), "addresses": addrs,
                        "section": sec_nm}
            # ent != 8 或 vaddr 不落任何 PT_LOAD → 防御性 relr=None（ELF64 恒 8；
            # 异常表不为解码方猜，R70 区分不了的不猜）

    # ---- 安全态检测（2026-11-10 白银新增，checksec 语义对齐）----
    # NX：PT_GNU_STACK flags 含 X(1) → 栈可执行 → disabled；RW → enabled；
    #     段缺失 → 老内核回退栈可执行语义，保守报 disabled 并注明原因
    # RELRO 三态：无 PT_GNU_RELRO → none；有 + 立即绑定 → full；有 + 延迟绑定 → partial
    #     立即绑定三路：DT_BIND_NOW(24) 存在 ∨ DT_FLAGS(30)&DF_BIND_NOW(0x8)
    #                   ∨ DT_FLAGS_1(0x6ffffffb)&DF_1_NOW(0x1)
    #     （证据等级：FLAGS/FLAGS_1 路径有真实样本；tag-24 为防御性收录，无样本覆盖）
    # PIE：ET_EXEC → no；ET_DYN+PT_INTERP → yes；ET_DYN 无 INTERP → dso（共享库）
    # W+X 扫描：任一 PT_LOAD 同含 W(2)+X(1) → 报警（壳/自修改代码的常见指纹）
    dyn_raw = dynamic["raw"] if dynamic else []
    stack_ph = next((p for p in phdrs if p[0] == PT_GNU_STACK), None)
    relro_ph = next((p for p in phdrs if p[0] == PT_GNU_RELRO), None)
    if stack_ph is None:
        nx, nx_reason = "disabled", "no PT_GNU_STACK (kernel default: exec)"
    else:
        nx = "disabled" if stack_ph[1] & 0x1 else "enabled"
        nx_reason = "GNU_STACK %s" % ("RWE" if stack_ph[1] & 0x1 else "RW")
    bind_now = (any(t == DT_BIND_NOW_TAG for t, _v in dyn_raw)
                or any(t == DT_FLAGS_TAG and _v & DF_BIND_NOW for t, _v in dyn_raw)
                or any(t == DT_FLAGS_1_TAG and _v & DF_1_NOW for t, _v in dyn_raw))
    relro = "none" if relro_ph is None else ("full" if bind_now else "partial")
    if e_type == ET_EXEC:
        pie = "no"
    elif any(p[0] == PT_INTERP for p in phdrs):
        pie = "yes"
    else:
        pie = "dso"
    wx_loads = ["0x%x" % p[3] for p in phdrs
                if p[0] == PT_LOAD and p[1] & 0x3 == 0x3]
    security = {"nx": nx, "nx_reason": nx_reason, "relro": relro,
                "bind_now": bind_now, "pie": pie,
                "gnu_stack_flags": None if stack_ph is None else stack_ph[1],
                "relro_filesz": 0 if relro_ph is None else relro_ph[4],
                "wx_segments": wx_loads}

    return {"type": e_type, "machine": e_machine, "entry": e_entry,
            "phdrs": phdrs, "sections": sections, "dynamic": dynamic,
            "symbols": symbols, "relocations": relocations, "relr": relr,
            "security": security}


def main(argv=None):
    """ELF 解析报告的 CLI 渲染入口（readelf 风格输出），返回退出码。argv=None 时取 sys.argv；cli.py 统一入口以 main([path]) 复用本渲染通道。"""
    # 2026-11-14 参数化：argv=None 时取 sys.argv（直调行为不变）；
    # cli.py 统一入口以 main([path]) 复用本渲染通道，保证输出逐字节一致。
    argv = sys.argv[1:] if argv is None else list(argv)
    path = argv[0] if argv else "/bin/ls"
    r = parse(path)
    s = r["security"]
    print("Checksec: NX %s (%s) | RELRO %s | PIE %s | W+X segs %s" %
          (s["nx"], s["nx_reason"], s["relro"], s["pie"],
           ",".join(s["wx_segments"]) or "none"))
    print("Entry: 0x%x  Sections: %d  Phdrs: %d" %
          (r["entry"], len(r["sections"]), len(r["phdrs"])))
    print("%-3s %-24s %-14s %-18s %10s %10s" %
          ("Nr", "Name", "Type", "Address", "Off", "Size"))
    for i, (nm, t, a, o, s) in enumerate(r["sections"]):
        print("[%2d] %-24s %-14s 0x%016x 0x%08x 0x%08x" % (i, _p(nm), t, a, o, s))
    d = r["dynamic"]
    if d:
        print("\nDYNAMIC: offset 0x%x vaddr 0x%x filesz 0x%x (%d entries)" %
              (d["offset"], d["vaddr"], d["filesz"], d["n_entries"]))
        print("  STRTAB vaddr 0x%x -> file offset 0x%x" %
              (d["strtab_vaddr"] or 0, d["strtab_off"] or 0))
        for lib in d["needed"]:
            print("  NEEDED: %s" % lib)
    for key in ("dynsym", "symtab"):
        syms = r["symbols"][key]
        if syms:
            print("\n%s: %d symbols" % (key, len(syms)))
            print("%-30s %-18s %-6s %-8s %-8s %s" %
                  ("Name", "Value", "Size", "Bind", "Type", "Ndx"))
            # 等价加速（2026-12-24，TASK_perf_elf_parity.md）：逐行 print 改先攒后一次输出——字节相同
            # （N 行各带换行 = 用换行连接再补一个换行）；行格式、跳过与截断规则只此一处
            out = []
            for (nm, val, sz, bd, ty, ndx) in syms:
                if not nm and key == "symtab":
                    continue  # symtab 噪音多，跳过匿名 SECTION 符号
                out.append("%-30s 0x%016x %-6d %-8s %-8s %s" % (_p(nm) if nm else "<null>", val, sz, bd, ty, ndx))
                if len(out) >= 12 and key == "symtab":
                    out.append("  ... (%d total)" % len(syms))
                    break
            if out:
                print("\n".join(out))
        else:
            print("\n%s: (absent)" % key)

    # 重定位（readelf -r 风格；无符号行 addend 为裸十六进制，带符号行为 "+ 十进制"）
    for (nm, off, ents) in r["relocations"]:
        print("\nRelocation section '%s' at offset 0x%x contains %d entries:" %
              (nm, off, len(ents)))
        print("%-18s %-18s %-21s %s" %
              ("Offset", "Info", "Type", "Sym.Value Sym. Name + Addend"))
        if ents:   # 等价加速（2026-12-24）：先攒后一次输出，字节相同；两种行格式只此一处
            # 类型名不过转义：rtype_name 只会产出类型表里的名字或 "%d" 拼出的数字（全是可打印 ASCII），p() 对它是
            # 恒等——由 tests/test_rtype_render_stable.py 守住。符号名攻击者可控，仍逐个过 _p。
            # 教训（同日第二段）：这里试过换 f-string，本机实测反而更慢（libLLVM 707 → 1116 ms），已退回百分号写法。
            print("\n".join([("%016x  %016x %-21s %016x %s + %d" % (o, info, tname, sv, _p(sn), ad)) if sn
                             else ("%016x  %016x %-21s %x" % (o, info, tname, ad))
                             for (o, info, _tn, tname, si, sn, sv, ad) in ents]))

    # RELR 打包重定位（2026-12-02 M3.3②；readelf 锚点风格双计数行 + 逐地址展开行，
    # Info 列恒 8 = readelf 展开表语义：无符号 RELATIVE）
    rr = r.get("relr")
    if rr:
        print("\nRelocation section '%s' at offset 0x%x contains %d entries "
              "which relocate %d locations:" %
              (rr["section"] or ".relr.dyn", rr["offset"],
               rr["n_entries"], rr["n_locations"]))
        print("%-18s %-18s %-21s" % ("Offset", "Info", "Type"))
        for a in rr["addresses"]:
            print("%016x  %016x %-21s" % (a, 8, "R_X86_64_RELATIVE"))


if __name__ == "__main__":
    main()
