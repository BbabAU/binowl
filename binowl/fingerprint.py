"""binowl.fingerprint — 净室二进制指纹（M2.1，2026-11-16）

净室观察法：判据只用外部可见特征（魔数字节 / 节名 / 头部结构），不做解压、
不猜测内部语义。判据全部经 2026-11-16 实测定标（TASK_m2_fingerprint.md）：

  UPX-ELF : b"UPX!" 存在 AND e_shnum==0 AND b"$Info: ... packed with the UPX"
            版本从 b"$Id: UPX (\\d+\\.\\d+)" 提取（5.02 ↔ upx 5.0.2 实测）
  UPX-PE  : 节名含 UPX0 AND UPX1 AND b"UPX!" 存在（无 $Id 串 → 版本 None）
  副作用  : ELF 节表消失 → compiler/stripped 诚实降级 None
  ELF compiler : .comment 节首条 C 串（"GCC: (…) ..."，与 readelf -p 逐字一致）
  ELF stripped : .symtab 节有无（strip 保留 .comment——fp_stripped 实测）
  PE compiler   : Rich 头存在 → "MSVC(Rich)"（UPX 保留 DOS stub，Rich 跨壳幸存）

M2.3（2026-11-18）anti_debug_hints：ELF 五家族反调试净室判据（4 召回 + 1 观察），
findings/observations 分层输出（R38），UPX/PE 诚实降级 None。
"""
import re
import struct
import sys

MODULE_META = {
    "key": "fingerprint",
    "title": "净室指纹（壳家族/编译器/stripped）+ 反调试线索",
    "since": "2026-11-16",
    "cli_key": "fp",
    "deps": [],
}

UPX_MAGIC = b"UPX!"
UPX_INFO = b"$Info: This file is packed with the UPX"
UPX_ID = re.compile(rb"\$Id: UPX (\d+\.\d+) ")

# ---- M2.3 反调试判据常量（anti_debug_criteria.md，2026-11-17 实测定标） ----
RDTSC = b"\x0f\x31"
ENV_STRINGS = (b"LD_PRELOAD", b"TracerPid:", b"/proc/self/status")
PLT_ENTRY_SZ = 16
# cmp $0xCC 字节模式集（观察层，非反汇编级）：imm8/imm32 × reg/内存直寻形式
CC_CMP_PATTERNS = tuple(
    [b"\x3c\xcc", b"\x3d\xcc\x00\x00\x00"]
    + [bytes((0x80, 0xF0 | r_, 0xCC)) for r_ in range(8)]           # cmp r8, 0xCC
    + [bytes((0x80, 0x30 | r_, 0xCC)) for r_ in range(8)]           # cmp byte [reg], 0xCC
    + [bytes((0x81, 0xF0 | r_, 0xCC, 0, 0, 0)) for r_ in range(8)]  # cmp r32, 0xCC
)
ANTI_DEBUG_NEG_NOTE = ("判据经构造样本 ground truth + 系统负样本（2026-11-17）"
                       "及 binowl fixtures 全集（2026-11-18）实测定标；"
                       "hints ≠ detection，观察层需动态确认")


def _elf_shnum(data):
    """净室直读 ELF 头 e_shnum（ELF64@0x3C / ELF32@0x30），不依赖解析器。

    2026-12-19 修正：原注「ELF32@0x2C」是 e_phnum 的位置（ELF32 e_shnum 真值 0x30）——
    11 月凭记忆写入，ELF32 此前零真实覆盖；真实样本 Linux.Encoder.1 i386（UPX 壳、
    e_shnum==0）因此被判成 !=0 → UPX 判据漏报。readelf -h + 结构体逐字段数各定标。"""
    off = 0x3C if data[4] == 2 else 0x30
    return struct.unpack_from("<H" if data[5] == 1 else ">H", data, off)[0]


def _elf_shdrs(data):
    """净室直读 ELF 节表 → (shdrs, strtab)；shnum==0 / 越界 → (None, None)。
    shdrs 元组 = (name_off, type, flags, addr, file_off, size)。
    ELF64 与 ELF32 共用（2026-12-19 ELF32 校准：原两份 ELF64 写死的同体拷贝收编——
    i386/ARM 真实样本撞出崩溃；ELF64 sh_flags 为 Xword(8B)，节头宽 64 vs 40）。"""
    if _elf_shnum(data) == 0:
        return None, None
    is64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    PTR = "Q" if is64 else "I"
    (_t, _m, _v, _e, _ph, e_shoff, _f, _eh, _pe, _pn, e_shentsize,
     e_shnum, e_shstrndx) = struct.unpack_from(end + "HHI" + PTR * 3 + "IHHHHHH", data, 16)
    if not e_shoff or e_shoff + e_shnum * e_shentsize > len(data):
        return None, None
    fmt = end + ("II" + PTR * 4 + "IIII" if is64 else "IIIIIIIIII")
    shdrs = [struct.unpack_from(fmt, data, e_shoff + i * e_shentsize)
             for i in range(e_shnum)]
    if e_shstrndx >= len(shdrs):
        return None, None
    sn = shdrs[e_shstrndx]
    return shdrs, data[sn[4]:sn[4] + sn[5]]


def _elf_upx(data):
    if (UPX_MAGIC in data and _elf_shnum(data) == 0 and UPX_INFO in data):
        m = UPX_ID.search(data)
        return "UPX", (m.group(1).decode() if m else None), [
            "UPX! magic", "e_shnum==0 (节表被剥)", UPX_INFO.decode()]
    return None, None, []


def _shname(strtab, name_off):
    """节头名字：strtab 内从 name_off 到 \\0 截断，ASCII 解码（容错 replace）。
    2026-11-30 去冗余：原 _elf_comment_and_symtab / _elf_exec_sections 各持一份同名闭包。"""
    e = strtab.index(b"\x00", name_off)
    return strtab[name_off:e].decode("ascii", "replace")


def _elf_comment_and_symtab(data):
    """净室自读节表：返回 (.comment 首条串|None, has_symtab|None)
    shnum==0 → (None, None)。独立于 elf.parse，判据零依赖深解析器。"""
    shdrs, strtab = _elf_shdrs(data)
    if shdrs is None:
        return None, None
    shdrs = [(sh[0], sh[1], sh[4], sh[5]) for sh in shdrs]   # (name_off, type, file_off, size)

    comment, has_symtab = None, False
    for sh in shdrs:
        nm = _shname(strtab, sh[0])
        if nm == ".comment" and comment is None:
            blob = data[sh[2]:sh[2] + sh[3]]
            comment = blob.split(b"\x00")[0].decode("ascii", "replace")
        elif nm == ".symtab":
            has_symtab = True
    return comment, has_symtab


def _pe_section_names(data):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    n = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    off = e_lfanew + 24 + optsz
    return [data[off + i * 40:off + i * 40 + 8].rstrip(b"\x00").decode(errors="replace")
            for i in range(n)]


# ---------------------------------------------------------------- O1 权威数据
# PRODID→工具名权威映射（O1 关单，2026-12-05）。
# 来源：msobj140-msvcrt.lib（VS2015 工具链）CodeView 调试信息 enum PRODID
# （微软内部 prodids.h），270 唯一值 / 271 名（0xD3 双名：Utc1700_LTCG_CPP、
# Utc1800_CVTCIL_CPP——微软枚举内部复用，此处取字典序首个）。
# 提取与 A/B 双库全等对拍证据：learning/artifacts/2026-12-05/O1_msobj/
# （extract_prodid.py，A=eeeffca8… B=f2125a9b…，两库 271 条零差异）。
# cli-64.exe 11 对 comp.id 实测全命中（R16 对拍，见 test_fingerprint.py）。
_PRODID_NAMES = {
    0x0: "Unknown", 0x1: "Import0", 0x2: "Linker510", 0x3: "Cvtomf510",
    0x4: "Linker600", 0x5: "Cvtomf600", 0x6: "Cvtres500", 0x7: "Utc11_Basic",
    0x8: "Utc11_C", 0x9: "Utc12_Basic", 0xA: "Utc12_C", 0xB: "Utc12_CPP",
    0xC: "AliasObj60", 0xD: "VisualBasic60", 0xE: "Masm613", 0xF: "Masm710",
    0x10: "Linker511", 0x11: "Cvtomf511", 0x12: "Masm614", 0x13: "Linker512",
    0x14: "Cvtomf512", 0x15: "Utc12_C_Std", 0x16: "Utc12_CPP_Std", 0x17: "Utc12_C_Book",
    0x18: "Utc12_CPP_Book", 0x19: "Implib700", 0x1A: "Cvtomf700", 0x1B: "Utc13_Basic",
    0x1C: "Utc13_C", 0x1D: "Utc13_CPP", 0x1E: "Linker610", 0x1F: "Cvtomf610",
    0x20: "Linker601", 0x21: "Cvtomf601", 0x22: "Utc12_1_Basic", 0x23: "Utc12_1_C",
    0x24: "Utc12_1_CPP", 0x25: "Linker620", 0x26: "Cvtomf620", 0x27: "AliasObj70",
    0x28: "Linker621", 0x29: "Cvtomf621", 0x2A: "Masm615", 0x2B: "Utc13_LTCG_C",
    0x2C: "Utc13_LTCG_CPP", 0x2D: "Masm620", 0x2E: "ILAsm100", 0x2F: "Utc12_2_Basic",
    0x30: "Utc12_2_C", 0x31: "Utc12_2_CPP", 0x32: "Utc12_2_C_Std", 0x33: "Utc12_2_CPP_Std",
    0x34: "Utc12_2_C_Book", 0x35: "Utc12_2_CPP_Book", 0x36: "Implib622", 0x37: "Cvtomf622",
    0x38: "Cvtres501", 0x39: "Utc13_C_Std", 0x3A: "Utc13_CPP_Std", 0x3B: "Cvtpgd1300",
    0x3C: "Linker622", 0x3D: "Linker700", 0x3E: "Export622", 0x3F: "Export700",
    0x40: "Masm700", 0x41: "Utc13_POGO_I_C", 0x42: "Utc13_POGO_I_CPP", 0x43: "Utc13_POGO_O_C",
    0x44: "Utc13_POGO_O_CPP", 0x45: "Cvtres700", 0x46: "Cvtres710p", 0x47: "Linker710p",
    0x48: "Cvtomf710p", 0x49: "Export710p", 0x4A: "Implib710p", 0x4B: "Masm710p",
    0x4C: "Utc1310p_C", 0x4D: "Utc1310p_CPP", 0x4E: "Utc1310p_C_Std", 0x4F: "Utc1310p_CPP_Std",
    0x50: "Utc1310p_LTCG_C", 0x51: "Utc1310p_LTCG_CPP", 0x52: "Utc1310p_POGO_I_C", 0x53: "Utc1310p_POGO_I_CPP",
    0x54: "Utc1310p_POGO_O_C", 0x55: "Utc1310p_POGO_O_CPP", 0x56: "Linker624", 0x57: "Cvtomf624",
    0x58: "Export624", 0x59: "Implib624", 0x5A: "Linker710", 0x5B: "Cvtomf710",
    0x5C: "Export710", 0x5D: "Implib710", 0x5E: "Cvtres710", 0x5F: "Utc1310_C",
    0x60: "Utc1310_CPP", 0x61: "Utc1310_C_Std", 0x62: "Utc1310_CPP_Std", 0x63: "Utc1310_LTCG_C",
    0x64: "Utc1310_LTCG_CPP", 0x65: "Utc1310_POGO_I_C", 0x66: "Utc1310_POGO_I_CPP", 0x67: "Utc1310_POGO_O_C",
    0x68: "Utc1310_POGO_O_CPP", 0x69: "AliasObj710", 0x6A: "AliasObj710p", 0x6B: "Cvtpgd1310",
    0x6C: "Cvtpgd1310p", 0x6D: "Utc1400_C", 0x6E: "Utc1400_CPP", 0x6F: "Utc1400_C_Std",
    0x70: "Utc1400_CPP_Std", 0x71: "Utc1400_LTCG_C", 0x72: "Utc1400_LTCG_CPP", 0x73: "Utc1400_POGO_I_C",
    0x74: "Utc1400_POGO_I_CPP", 0x75: "Utc1400_POGO_O_C", 0x76: "Utc1400_POGO_O_CPP", 0x77: "Cvtpgd1400",
    0x78: "Linker800", 0x79: "Cvtomf800", 0x7A: "Export800", 0x7B: "Implib800",
    0x7C: "Cvtres800", 0x7D: "Masm800", 0x7E: "AliasObj800", 0x7F: "PhoenixPrerelease",
    0x80: "Utc1400_CVTCIL_C", 0x81: "Utc1400_CVTCIL_CPP", 0x82: "Utc1400_LTCG_MSIL", 0x83: "Utc1500_C",
    0x84: "Utc1500_CPP", 0x85: "Utc1500_C_Std", 0x86: "Utc1500_CPP_Std", 0x87: "Utc1500_CVTCIL_C",
    0x88: "Utc1500_CVTCIL_CPP", 0x89: "Utc1500_LTCG_C", 0x8A: "Utc1500_LTCG_CPP", 0x8B: "Utc1500_LTCG_MSIL",
    0x8C: "Utc1500_POGO_I_C", 0x8D: "Utc1500_POGO_I_CPP", 0x8E: "Utc1500_POGO_O_C", 0x8F: "Utc1500_POGO_O_CPP",
    0x90: "Cvtpgd1500", 0x91: "Linker900", 0x92: "Export900", 0x93: "Implib900",
    0x94: "Cvtres900", 0x95: "Masm900", 0x96: "AliasObj900", 0x97: "Resource",
    0x98: "AliasObj1000", 0x99: "Cvtpgd1600", 0x9A: "Cvtres1000", 0x9B: "Export1000",
    0x9C: "Implib1000", 0x9D: "Linker1000", 0x9E: "Masm1000", 0x9F: "Phx1600_C",
    0xA0: "Phx1600_CPP", 0xA1: "Phx1600_CVTCIL_C", 0xA2: "Phx1600_CVTCIL_CPP", 0xA3: "Phx1600_LTCG_C",
    0xA4: "Phx1600_LTCG_CPP", 0xA5: "Phx1600_LTCG_MSIL", 0xA6: "Phx1600_POGO_I_C", 0xA7: "Phx1600_POGO_I_CPP",
    0xA8: "Phx1600_POGO_O_C", 0xA9: "Phx1600_POGO_O_CPP", 0xAA: "Utc1600_C", 0xAB: "Utc1600_CPP",
    0xAC: "Utc1600_CVTCIL_C", 0xAD: "Utc1600_CVTCIL_CPP", 0xAE: "Utc1600_LTCG_C", 0xAF: "Utc1600_LTCG_CPP",
    0xB0: "Utc1600_LTCG_MSIL", 0xB1: "Utc1600_POGO_I_C", 0xB2: "Utc1600_POGO_I_CPP", 0xB3: "Utc1600_POGO_O_C",
    0xB4: "Utc1600_POGO_O_CPP", 0xB5: "AliasObj1010", 0xB6: "Cvtpgd1610", 0xB7: "Cvtres1010",
    0xB8: "Export1010", 0xB9: "Implib1010", 0xBA: "Linker1010", 0xBB: "Masm1010",
    0xBC: "Utc1610_C", 0xBD: "Utc1610_CPP", 0xBE: "Utc1610_CVTCIL_C", 0xBF: "Utc1610_CVTCIL_CPP",
    0xC0: "Utc1610_LTCG_C", 0xC1: "Utc1610_LTCG_CPP", 0xC2: "Utc1610_LTCG_MSIL", 0xC3: "Utc1610_POGO_I_C",
    0xC4: "Utc1610_POGO_I_CPP", 0xC5: "Utc1610_POGO_O_C", 0xC6: "Utc1610_POGO_O_CPP", 0xC7: "AliasObj1100",
    0xC8: "Cvtpgd1700", 0xC9: "Cvtres1100", 0xCA: "Export1100", 0xCB: "Implib1100",
    0xCC: "Linker1100", 0xCD: "Masm1100", 0xCE: "Utc1700_C", 0xCF: "Utc1700_CPP",
    0xD0: "Utc1700_CVTCIL_C", 0xD1: "Utc1700_CVTCIL_CPP", 0xD2: "Utc1700_LTCG_C", 0xD3: "Utc1700_LTCG_CPP",
    0xD4: "Utc1700_LTCG_MSIL", 0xD5: "Utc1700_POGO_I_C", 0xD6: "Utc1700_POGO_I_CPP", 0xD7: "Utc1700_POGO_O_C",
    0xD8: "Utc1700_POGO_O_CPP", 0xD9: "AliasObj1200", 0xDA: "Cvtpgd1800", 0xDB: "Cvtres1200",
    0xDC: "Export1200", 0xDD: "Implib1200", 0xDE: "Linker1200", 0xDF: "Masm1200",
    0xE0: "Utc1800_C", 0xE1: "Utc1800_CPP", 0xE2: "Utc1800_CVTCIL_C", 0xE4: "Utc1800_LTCG_C",
    0xE5: "Utc1800_LTCG_CPP", 0xE6: "Utc1800_LTCG_MSIL", 0xE7: "Utc1800_POGO_I_C", 0xE8: "Utc1800_POGO_I_CPP",
    0xE9: "Utc1800_POGO_O_C", 0xEA: "Utc1800_POGO_O_CPP", 0xEB: "AliasObj1210", 0xEC: "Cvtpgd1810",
    0xED: "Cvtres1210", 0xEE: "Export1210", 0xEF: "Implib1210", 0xF0: "Linker1210",
    0xF1: "Masm1210", 0xF2: "Utc1810_C", 0xF3: "Utc1810_CPP", 0xF4: "Utc1810_CVTCIL_C",
    0xF5: "Utc1810_CVTCIL_CPP", 0xF6: "Utc1810_LTCG_C", 0xF7: "Utc1810_LTCG_CPP", 0xF8: "Utc1810_LTCG_MSIL",
    0xF9: "Utc1810_POGO_I_C", 0xFA: "Utc1810_POGO_I_CPP", 0xFB: "Utc1810_POGO_O_C", 0xFC: "Utc1810_POGO_O_CPP",
    0xFD: "AliasObj1400", 0xFE: "Cvtpgd1900", 0xFF: "Cvtres1400", 0x100: "Export1400",
    0x101: "Implib1400", 0x102: "Linker1400", 0x103: "Masm1400", 0x104: "Utc1900_C",
    0x105: "Utc1900_CPP", 0x106: "Utc1900_CVTCIL_C", 0x107: "Utc1900_CVTCIL_CPP", 0x108: "Utc1900_LTCG_C",
    0x109: "Utc1900_LTCG_CPP", 0x10A: "Utc1900_LTCG_MSIL", 0x10B: "Utc1900_POGO_I_C", 0x10C: "Utc1900_POGO_I_CPP",
    0x10D: "Utc1900_POGO_O_C", 0x10E: "Utc1900_POGO_O_CPP",
}

_PRODID_ROLE_RULES = (
    ("Utc", "compiler"), ("Linker", "linker"), ("Implib", "implib"),
    ("Cvtres", "res"), ("Masm", "asm"), ("AliasObj", "alias_obj"),
    ("Cvtomf", "omf_cvt"), ("Cvtpgd", "pgo"), ("Phx", "phoenix"),
    ("Export", "export"), ("ILAsm", "ilasm"), ("Import", "import"),
)


def _prodid_role(name):
    for prefix, role in _PRODID_ROLE_RULES:
        if name.startswith(prefix):
            return role
    return "misc"


def decode_rich_compiler(pairs):
    """M2.2（2026-11-17）+ O1 权威精化（2026-12-05）：comp.id → (family, compiler_str, entries)。

    结构层（100% 可证伪）：compid → prodid=hi16 / build=lo16 / count。
    每条 entry 附 O1 权威命名：name=_PRODID_NAMES.get(prodid)（msobj140
    CodeView PRODID 枚举，证据见模块头）、role=_prodid_role(name)；未命中
    prodid → name=None/role=None（诚实降级，不猜）。

    family 判据（O1 精化 + 2026-12-19 真实样本修正）：
      msvc_modern : 存在 prodid∈[0xFD,0x10E]（AliasObj1400…Utc1900_POGO_O_CPP，
                    VS2015+ 全系工具，含 Linker1400/Implib1400/Utc1900_*）。
                    prodid 区间本身即 VS2015+ 工具标记，天然排除 VS2008 系
                    （Implib900=0x93 不在区间）。
      msvc_legacy : 全部 prodid≤216（VS2012 及更早工具段）。
      其他        : ("unknown", None)
    2026-12-19 真实样本双门修正（theZoo ElectroRAT/CryptoLocker 逐门实证）：
      * 旧 modern 门的 build≥0x7000 是 O1'' 用 VS2019 样本（30159）定标的
        残留条件——VS2015（23026=0x59D2）/VS2017（26213~28612）全系被误伤
        成 unknown；区间已足够排除 VS2008，该条件冗余且有害，删除。
      * 旧 legacy 门的 build<0x8000 被 VS2012 Update 3（60610=0xECC2）实证
        打破——老时代 build 也会超 0x8000，删除。
    顶层串（modern/legacy 对称）：b 锚定**本次构建时刻**——取 role==linker
    条目（链接一次成产物，build=本次 link 版本）——O1'' 修正（2026-12-05 双
    样本定标）：CRT 静态库对象会把多代历史 build 并入 Rich（hello.exe 实测
    count 最大的 compiler 条目 b27412/30034 均为 CRT 时代，本次实际工具链
    30159 仅 count=1），compiler-count 最大者 ≠ 本次编译器；无 linker 条目时
    回退 compiler 条目（count 最大），再回退域内最大/tools 计数。

    已知限制（O1' 残余，2026-12-05 定标后）：
      * Utc1900 段（0x104/0x105）复用**已实证**：VS2015（msobj140 枚举起源）
        → VS2019 cl 19.29.30159（用户机 hello/hello64 实测，build=版本号第三段，
        与 cl/link banner 交叉验证）同段不换号；cli-64 的 b32420/32532 强推断
        VS2022 系（build 落 19.3x 区）但无 banner 级交叉——VS 发行版名仍不硬报，
        判定路径已明：build ↔ cl 版本号表对照（O1' 待多代锚定）。
      * CRT/静态库对象会把多代历史 build 并入产物 Rich（hello.exe 三段 build
        共存实测）——顶层 b 已锚 linker 规避；entries 层消费者注意 count 大的
        条目属库时代而非本次构建。
      * skochinsky PRODID_MAP（社区流传 0x60=VC6 等）与微软内部枚举值域
        不匹配（微软 AliasObj60=0x0C），两套体系对不上；本实现以微软枚举为
        唯一权威，skochinsky 表降级为未验证参考。
    """
    entries = [{"prodid": c >> 16, "build": c & 0xFFFF, "count": n}
               for (c, n) in pairs]
    for e in entries:
        e["name"] = _PRODID_NAMES.get(e["prodid"])
        e["role"] = _prodid_role(e["name"]) if e["name"] else None
    modern = [e for e in entries if 0x00FD <= e["prodid"] <= 0x010E]
    if modern:
        linkers = [e for e in modern if e["role"] == "linker"]
        compilers = [e for e in modern if e["role"] == "compiler"]
        comp_entry = (max(linkers, key=lambda e: e["count"]) if linkers else
                      max(compilers, key=lambda e: e["count"]) if compilers
                      else max(modern, key=lambda e: e["count"]))
        return "msvc_modern", "MSVC(modern, b%d)" % comp_entry["build"], entries
    legacy = all(e["prodid"] <= 216 for e in entries)
    if legacy:
        linkers = [e for e in entries if e["role"] == "linker"]
        compilers = [e for e in entries if e["role"] == "compiler"]
        if linkers:
            comp = "MSVC(legacy, b%d)" % max(linkers, key=lambda e: e["count"])["build"]
        elif compilers:
            comp = "MSVC(legacy, b%d)" % max(compilers, key=lambda e: e["count"])["build"]
        else:
            comp = "MSVC(legacy, %d tools)" % len(entries)
        return "msvc_legacy", comp, entries
    return "unknown", None, entries


def _elf_exec_sections(data):
    """净室直读节表 → 可执行节 [(name, vaddr, file_off, size)]（SHF_EXECINSTR=0x4）。

    SHT_NOBITS（.bss）无文件内容，跳过。shnum==0（UPX）→ 空列表。
    """
    shdrs, strtab = _elf_shdrs(data)
    if shdrs is None:
        return []

    return [(_shname(strtab, s[0]), s[3], s[4], s[5]) for s in shdrs
            if s[1] != 8 and s[2] & 0x4]  # 非 NOBITS ∧ EXECINSTR


def _count_in(data, off, size, pat):
    return data[off:off + size].count(pat)


def _plt_targets(r, sym):
    """sym@plt 候选地址集合：{.plt+16*(i+1), .plt.sec+16*i}。

    i = sym 在 .rela.plt 中的序号（0 起）。两种形式并存是因为 CET 编译产物
    （-fcf-protection）call 目标在 .plt.sec（无 PLT0 头，i 直接映射）。
    """
    targets = set()
    sec_vaddr = {s[0]: s[2] for s in r["sections"]}
    for (secname, _off, ents) in r["relocations"]:
        if secname != ".rela.plt":
            continue
        for i, e in enumerate(ents):
            if e[5] == sym:  # e = (offset, info, rtype, tname, sym_idx, sym_nm, ...)
                if ".plt" in sec_vaddr:
                    targets.add(sec_vaddr[".plt"] + PLT_ENTRY_SZ * (i + 1))
                if ".plt.sec" in sec_vaddr:
                    targets.add(sec_vaddr[".plt.sec"] + PLT_ENTRY_SZ * i)
                break
    return targets


def _count_calls_to(data, exec_secs, targets):
    """可执行节中 call rel32（E8）目标 ∈ targets 的计数（call@plt 直调验证）。"""
    n = 0
    for (_nm, va, off, size) in exec_secs:
        blob = data[off:off + size]
        pos = blob.find(b"\xe8")
        while pos != -1:
            if pos + 5 <= len(blob):
                rel = struct.unpack_from("<i", blob, pos + 1)[0]
                if va + pos + 5 + rel in targets:
                    n += 1
            pos = blob.find(b"\xe8", pos + 1)
    return n


def anti_debug_hints(path):
    """M2.3（2026-11-18）：ELF 反调试净室提示——五家族判据（4 召回 + 1 观察）。

    判据来源：artifacts/2026-11-17/anti_debug_criteria.md（构造样本 ground truth
    + 4 系统负样本实测定标）；2026-11-18 净室实现期两项分层修正（R43，见 CHANGELOG）：
    rdtsc 字节级降观察层（bin_ls 跨边界假阳性实证）、env 字符串静态链接降观察层
    （fp_static 的 LD_PRELOAD 归属 glibc）。分层（R38 独立性分层律）：

      findings     高置信召回（净室静态可判）：env-check（动态链接）/ anti-trace /
                   parent-check（medium，容器误报源注明）
      observations 需进一步确认：timing（字节级非指令级）、int3-check（cmp $0xCC
                   字节模式）、env-check（静态链接）、dynsym ptrace 无 PLT 直调

    已知限制：hints ≠ detection；UPX（节表被剥）与 PE 返回 None（诚实降级，
    PE 侧判据不在 M2.3 范围）；间接调用 ptrace（dlsym/函数指针）不在此判据内。
    """
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or _elf_shnum(data) == 0:
        return None
    from . import elf
    r = elf.parse(path)
    findings, observations = [], []

    # 家族4 环境自检（字符串强判据；静态链接降级——字符串归属 glibc 可能）
    # PT_INTERP 无 ⇔ 静态链接（fp_static 实测；LD_PRELOAD 来自静态 glibc dl 代码）
    is_dynamic = any(p[0] == 3 for p in r["phdrs"])
    env_hits = [s.decode() for s in ENV_STRINGS if s in data]
    if env_hits:
        item = {"family": "env-check",
                "evidence": "strings: " + ", ".join(env_hits)}
        if is_dynamic:
            item.update(confidence="high")
            findings.append(item)
        else:
            item.update(confidence="medium",
                        note="静态链接（无 PT_INTERP）：字符串归属 glibc 可能，非反调试意图")
            observations.append(item)

    exec_secs = _elf_exec_sections(data)
    # 家族2 rdtsc 成对计时（字节级扫描，阈值 ≥2）
    # R43：字节命中 ≠ 指令级——bin_ls.elf 实证跨指令边界假阳性（objdump 指令级 0
    # vs 字节级 2），无反汇编器（M4 前）净室不可判指令边界 → 观察层
    n_rdtsc = sum(_count_in(data, off, size, RDTSC)
                  for (_nm, _va, off, size) in exec_secs)
    if n_rdtsc >= 2:
        observations.append({"family": "timing", "confidence": "medium",
                             "evidence": "rdtsc 字节序列 ×%d（可执行节字节扫描）" % n_rdtsc,
                             "note": "字节级匹配非指令级，需反汇编/动态确认"})

    # dynsym 簇（家族5/4b）
    dyn = {s[0] for s in (r["symbols"]["dynsym"] or [])}
    if "ptrace" in dyn:
        n_call = _count_calls_to(data, exec_secs, _plt_targets(r, "ptrace"))
        if n_call:
            findings.append({"family": "anti-trace", "confidence": "high",
                             "evidence": "dynsym ptrace + call <ptrace@plt> ×%d" % n_call})
        else:
            observations.append({"family": "anti-trace", "confidence": "medium",
                                 "evidence": "dynsym ptrace（未定位到 PLT 直调）"})
    if "getppid" in dyn:
        findings.append({"family": "parent-check", "confidence": "medium",
                         "evidence": "dynsym getppid",
                         "note": "容器内 PID1 场景天然触发，需结合上下文"})

    # 家族3 0xCC 陷阱字节自检（观察层）
    n_cc = sum(_count_in(data, off, size, p)
               for p in CC_CMP_PATTERNS for (_nm, _va, off, size) in exec_secs)
    if n_cc:
        observations.append({"family": "int3-check", "confidence": "low",
                             "evidence": "cmp $0xCC 字节模式 ×%d" % n_cc,
                             "note": "需动态确认（字节级匹配，非反汇编；gcc 负样本有已知误报）"})

    return {"findings": findings, "observations": observations,
            "negative_evidence": ANTI_DEBUG_NEG_NOTE}


def fingerprint(path):
    """主入口：返回 {family, packer_version, compiler, stripped, evidence, anti_debug_hints}

    anti_debug_hints（M2.3）：仅未加壳 ELF 有值（五家族判据）；UPX/PE → None 诚实降级。
    """
    data = open(path, "rb").read()
    ev = []
    if data[:4] == b"\x7fELF":
        family, ver, ev = _elf_upx(data)
        if family == "UPX":
            # 副作用：节表消失 → compiler/stripped 不可判定（诚实降级）
            compiler = stripped = None
            ev.append("节表消失 → compiler/stripped 不可判定")
        else:
            compiler, has_sym = _elf_comment_and_symtab(data)
            stripped = None if has_sym is None else (not has_sym)
            if compiler:
                ev.append(".comment: " + compiler)
            if stripped is not None:
                ev.append(".symtab %s → stripped=%s" %
                          ("缺失" if stripped else "存在", stripped))
        anti = None if family == "UPX" else anti_debug_hints(path)
        if anti is None and family == "UPX":
            ev.append("节表被剥 → 反调试静态判据不可用")
        return {"format": "ELF", "family": family, "packer_version": ver,
                "compiler": compiler, "stripped": stripped, "evidence": ev,
                "anti_debug_hints": anti}
    if data[:2] == b"MZ":
        names = _pe_section_names(data)
        if names is None:
            raise ValueError("MZ 但无合法 PE 头")
        if "UPX0" in names and "UPX1" in names and UPX_MAGIC in data:
            family, ver = "UPX", None
            ev = ["节名 UPX0+UPX1", "UPX! magic"]
        else:
            family, ver = None, None
        from . import pe
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        rich = pe.parse_rich_header(data, e_lfanew)
        if rich is not None:
            fam_rich, compiler, entries = decode_rich_compiler(rich["pairs"])
            ev.append("Rich 头 %d 对 → %s（DOS stub 幸存）" % (len(entries), fam_rich))
            # 2026-12-19 真实样本首跑修正（CryptoLocker/theZoo）：Rich 在但无编译器
            # 角色 prodid 时 decoder 按契约返回 None——证据行不得对 None 拼接（诚实
            # 降级要落到证据文本层，不能只在字段层）。
            ev.append("compiler: %s" % (compiler if compiler
                     else "None（Rich 在但未命中编译器角色 prodid——诚实降级不猜）"))
        else:
            compiler = None
        return {"format": "PE", "family": family, "packer_version": ver,
                "compiler": compiler, "stripped": None, "evidence": ev,
                "anti_debug_hints": None}
    raise ValueError("非 ELF / 非 PE（magic=%s）" % data[:4].hex())


def main(argv=None):
    """指纹 CLI 入口（`binowl fp <file>`）：打印 family/compiler/stripped + 证据链；退出码遵循 R30（0 成功 / 2 文件级 / 3 解析级）。"""
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv:
        print("usage: binowl fp <file>", file=sys.stderr)
        return 2
    path = argv[0]
    import os
    if not os.path.exists(path):
        print("binowl fp: %s: 文件不存在" % path, file=sys.stderr)
        return 2
    try:
        fp = fingerprint(path)
    except Exception as e:  # R30：解析异常 exit 3，与文件级错误（2）分层
        print("binowl fp: %s: 指纹失败(%s: %s)" % (path, type(e).__name__, e), file=sys.stderr)
        return 3
    fam = fp["family"] or "none(known)"
    ver = fp["packer_version"]
    fam_full = fam + ("/" + ver if ver else "")
    print("fingerprint: %s" % fam_full)
    print("  compiler: %s" % (fp["compiler"] or "unknown"))
    s = fp["stripped"]
    print("  stripped: %s" % ("unknown" if s is None else str(s).lower()))
    for e in fp["evidence"]:
        print("  evidence: %s" % e)
    ad = fp["anti_debug_hints"]
    if ad is None:
        print("  anti-debug: n/a（壳内/PE 判据不可用，诚实降级）")
    else:
        print("  anti-debug: %d finding(s), %d observation(s) %s" %
              (len(ad["findings"]), len(ad["observations"]), "（hints ≠ detection）"
               if ad["findings"] or ad["observations"] else ""))
        for f in ad["findings"]:
            print("    [%s] %s: %s" % (f["confidence"], f["family"], f["evidence"]))
        for o in ad["observations"]:
            print("    [%s] %s: %s — %s" %
                  (o["confidence"], o["family"], o["evidence"], o.get("note", "")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
