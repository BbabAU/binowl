#!/usr/bin/env python3
# binowl.pe — PE32/PE32+ 手解解析器（纯 struct）
# 2026-11-07 基线B：头/节表/数据目录/导入表（DLL+函数名）
# 2026-11-12 白银#1：Rich 头解析（双向锚定，防数据深处 "Rich" 误匹配）
import struct
import sys

from binowl._render import p as _p

MACHINES = {0x014C: "i386", 0x8664: "AMD64", 0x01C0: "ARM", 0xAA64: "ARM64"}
SUBSYS = {1: "Native", 2: "GUI", 3: "Console", 5: "OS/2", 9: "CE GUI"}

# Rich 头常量（2026-11-12 定标：pefile 源码 + 手动 dump 双重验证）
_DANS = 0x536E6144     # 'DanS' as dword
_RICH = 0x68636952     # 'Rich' as dword


def parse_rich_header(data, e_lfanew):
    """解析 DOS stub 里的 Rich 头（MSVC 编译器指纹）。

    结构（加密域 = 每 dword ^ key）：
        [DanS][pad x3 = 0][(comp.id, count) x N]['Rich' 明文][key 明文]
    双向锚定：先限界找明文 'Rich'+key，再向前找加密态 DanS——
    单向找 'Rich' 会被 .NET 元数据/数据段深处的巧合字节串骗到（Aspose 0x147ba89 实坑）。
    返回 dict(key/pairs/dans_off/rich_off) 或 None（无 Rich / 无 DanS 锚 / 结构非法）。
    """
    # 1) 限界 [0x40, e_lfanew)：Rich 标记只可能出现在 DOS stub 区
    rich_off = data.find(b"Rich", 0x40, e_lfanew)
    if rich_off == -1 or rich_off + 8 > len(data):
        return None
    key = struct.unpack_from("<I", data, rich_off + 4)[0]
    if key == 0:
        return None
    # 2) 向前 4 字节对齐扫描加密态 DanS（双向锚定的第二锚）
    enc_dans = _DANS ^ key
    dans_off = -1
    off = 0x40
    while off + 4 <= rich_off:
        if struct.unpack_from("<I", data, off)[0] == enc_dans:
            dans_off = off
            break
        off += 4
    if dans_off == -1:
        return None
    # 3) 解密 [dans_off, rich_off)：DanS + 3 pad + 偶数个 comp.id
    n = (rich_off - dans_off) // 4
    if n < 6 or (n - 4) % 2 != 0:
        return None
    dws = [struct.unpack_from("<I", data, dans_off + 4 * i)[0] ^ key
           for i in range(n)]
    # dws[0] 已验证 = DanS；老格式(DanS^ck,ck,ck,ck)与新格式(DanS,0,0,0)
    # 在解密域统一为 [DanS, 0, 0, 0]——严格校验 3 个 padding
    if dws[1] != 0 or dws[2] != 0 or dws[3] != 0:
        return None
    pairs = [(dws[i], dws[i + 1]) for i in range(4, n, 2)]
    if not pairs:
        return None
    return {"key": key, "pairs": pairs, "dans_off": dans_off, "rich_off": rich_off}


def rva_to_raw(rva, sections):
    """RVA → 文件偏移换算：仅节表 (VA, VSize, RawPtr, RawSize) 的 RawSize 范围内有文件背衬（rawptr + rva - va）；
    [va+RawSize, va+VSize) 是加载时零填充的虚拟尾，RawSize=0（NOBITS）与不落任何节均返回 None。
    2026-11-24 M3.1 修复：原实现按 max(VSize, RawSize) 判界，虚拟尾会算出越过该节原始数据的偏移
    （真实样本证据见 artifacts/2026-11-24/evidence_m31_rva_to_raw_before.log）。"""
    for (va, vsize, rawptr, rawsize, _name) in sections:
        if rawsize and va <= rva < va + rawsize:
            return rawptr + (rva - va)
    return None


def cstr(data, off):
    """读 data[off:] 起的 NUL 结尾 ASCII 串（cstr = C-string），供导入/导出表名称解析。
    2026-12-19 真实样本校准（dataset-packed-pe MEW）：off=None（rva 无文件背衬）/
    越界/无 NUL 结尾均安全降级不抛异常——壳压缩后节表声明的 raw 范围可超出
    实际文件长度（rva_to_raw 第三层边界：前两层=虚拟尾 11-24/NOBITS RawSize=0）。"""
    if off is None:
        return ""
    end = data.find(b"\x00", off)
    if end == -1:
        return data[off:].decode("ascii", "replace") if off < len(data) else ""
    return data[off:end].decode("ascii", "replace")


def parse_exports(data, dirs, sections):
    """解析导出目录（目录[0]，IMAGE_EXPORT_DIRECTORY 40B）→ 三数组联动。

    结构（10 字段，R1 计数）：<IIHHIIIIIII
      Char, Time, MajVer, MinVer, Name, Base, NumFuncs, NumNames,
      AddrFuncs(EAT), AddrNames(名字RVA表), AddrOrds(EAT索引表,WORD)
    语义：
      名字导出   ordinal = Base + AddrOrds[i]，RVA = EAT[AddrOrds[i]]
      纯序号导出 只在 EAT、不在名字表（遍历全 EAT 反查发现）
      名字表顺序 ≠ EAT 顺序（本函数不假设任何顺序，全凭 AddrOrds 换算）。
    返回 dict(dll/base/nfuncs/exports=[(name|None, ordinal, rva)]) 或 None（无导出表）。
    """
    exp_rva, _sz = dirs[0]
    if not exp_rva:
        return None
    off = rva_to_raw(exp_rva, sections)
    if off is None or off + 40 > len(data):
        return None
    (_char, _ts, _maj, _min, name_rva, base, nfuncs, nnames,
     eat_rva, names_rva, ords_rva) = struct.unpack_from("<IIHHIIIIIII", data, off)
    dll = cstr(data, rva_to_raw(name_rva, sections))

    # ---- 边界（2026-12-19 第七刀 exports 同族修复，与 import 族同款语义）----
    # 三缺全补：rva_to_raw None 防护 / 逐项读边界=截断终止 / 循环上限由实际文件
    # 尺寸约束（nfuncs/nnames 攻击者可控——防巨循环 DoS；真实 PE 导出最多数万）。
    def _table(rva, item_sz, count):
        base_off = rva_to_raw(rva, sections)
        if base_off is None:
            return []
        out = []
        for i in range(min(count, 1 << 20)):
            o = base_off + i * item_sz
            if o + item_sz > len(data):
                break                      # 截断终止：声明范围超出实际文件
            out.append(struct.unpack_from("<I" if item_sz == 4 else "<H", data, o)[0])
        return out

    eat = _table(eat_rva, 4, nfuncs)
    name_rvas = _table(names_rva, 4, nnames)
    ord_idx = _table(ords_rva, 2, nnames)
    named = {}
    for s_rva, eat_idx in zip(name_rvas, ord_idx):
        if eat_idx < len(eat):            # 索引超界项跳过（不污染命名表）
            named[eat_idx] = cstr(data, rva_to_raw(s_rva, sections))

    exports = [(named.get(i), base + i, eat[i]) for i in range(len(eat))]
    return {"dll": dll, "base": base, "nfuncs": len(eat), "exports": exports}


def parse(path):
    """解析 PE：返回 {machine, bits, type, entry_rva, image_base, sections, imports, exports, rich, dirs}——字段语义与 pefile 对齐（M1 对拍证据见 artifacts/）。"""
    data = open(path, "rb").read()
    assert data[:2] == b"MZ", "no MZ"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00", "no PE sig"

    # ---- COFF header ----
    machine, nsect, _ts, _psym, _nsym, optsize, chars = \
        struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)

    # ---- Optional header ----
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    pe32plus = magic == 0x20B
    if pe32plus:
        (entry, _basecode, image_base, sect_align, file_align, _mos, _mios,
         _mim, _mimn, _msub, _msubn, _w32v, size_image, size_headers, _csum,
         subsystem, _dllch, *_rest) = struct.unpack_from("<IIQIIHHHHHHIIIIHH", data, opt + 16)
    else:
        (entry, _basecode, _basedata, image_base, sect_align, file_align, _mos,
         _mios, _mim, _mimn, _msub, _msubn, _w32v, size_image, size_headers,
         _csum, subsystem, _dllch, *_rest) = struct.unpack_from("<IIIIIIHHHHHHIIIIHH", data, opt + 16)
    ndirs_off = opt + (108 if pe32plus else 92)
    num_dirs = struct.unpack_from("<I", data, ndirs_off)[0]

    # ---- 数据目录：导入表 = 目录[1] ----
    dirs = []
    for i in range(min(num_dirs, 16)):
        rva, sz = struct.unpack_from("<II", data, ndirs_off + 4 + i * 8)
        dirs.append((rva, sz))

    # ---- 节表 ----
    sect_off = opt + optsize
    sections = []
    for i in range(nsect):
        o = sect_off + i * 40
        name = data[o:o + 8].rstrip(b"\x00").decode("ascii", "replace")
        (vsize, vaddr, rawsize, rawptr, _rel, _ln, _nrel, _nln,
         schars) = struct.unpack_from("<IIIIIIHHI", data, o + 8)
        sections.append((vaddr, vsize, rawptr, rawsize, name))

    # ---- 导入表（目录[1]）----
    imports = []
    imp_rva, imp_sz = dirs[1]
    if imp_rva:
        off = rva_to_raw(imp_rva, sections)
        # 2026-12-19 真实样本校准（MEW）：节表声明 raw 范围可超出实际文件——
        # 换算出的 off 可落在文件末尾/之外，原 while 只认全零 descriptor 不查边界，
        # data[off:off+20]=b"" ≠ 20 零字节 → 越界 unpack 抛异常拖垮全解析链。
        while off is not None and off + 20 <= len(data) and data[off:off + 20] != b"\x00" * 20:
            int_rva, _ts2, _fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", data, off)
            dll = cstr(data, rva_to_raw(name_rva, sections))
            funcs = []
            thunk_rva = int_rva or iat_rva
            toff = rva_to_raw(thunk_rva, sections)
            while toff is not None:
                if pe32plus:
                    val = struct.unpack_from("<Q", data, toff)[0]
                    step = 8
                else:
                    val = struct.unpack_from("<I", data, toff)[0]
                    step = 4
                if val == 0:
                    break
                if val & (1 << 63 if pe32plus else 1 << 31):
                    funcs.append("#%d" % (val & 0xFFFF))
                else:
                    ho = rva_to_raw(val, sections)
                    # 2026-12-19 MEW 校准：无文件背衬的 hint/name RVA 不得进 cstr 拼接
                    funcs.append(cstr(data, ho + 2) if ho is not None else "?unmapped-rva")
                toff += step
            imports.append((dll, funcs))
            off += 20
    return {"machine": MACHINES.get(machine, hex(machine)), "magic": magic,
            "entry": entry, "image_base": image_base, "subsystem": SUBSYS.get(subsystem, subsystem),
            "size_image": size_image, "size_headers": size_headers,
            "nsect": nsect, "chars": hex(chars), "sections": sections,
            "import_dir": (imp_rva, imp_sz), "imports": imports,
            "export_dir": dirs[0], "exports": parse_exports(data, dirs, sections),
            "rich": parse_rich_header(data, e_lfanew)}


def main(argv=None):
    """PE 解析报告的 CLI 渲染入口，返回退出码。argv=None 时取 sys.argv；cli.py 统一入口以 main([path]) 复用本渲染通道。"""
    # 2026-11-14 参数化：argv=None 时取 sys.argv（直调行为不变）；
    # cli.py 统一入口以 main([path]) 复用本渲染通道，保证输出逐字节一致。
    argv = sys.argv[1:] if argv is None else list(argv)
    path = argv[0] if argv else "tests/minipe.exe"
    r = parse(path)
    print("Machine:    %s" % r["machine"])
    print("Magic:      0x%X (%s)" % (r["magic"], "PE32+" if r["magic"] == 0x20B else "PE32"))
    print("EntryPoint: 0x%X (RVA)" % r["entry"])
    print("ImageBase:  0x%X" % r["image_base"])
    print("Subsystem:  %s" % r["subsystem"])
    print("SizeOfImage: 0x%X  SizeOfHeaders: 0x%X" % (r["size_image"], r["size_headers"]))
    print("ImportDir:  RVA 0x%X size 0x%X" % r["import_dir"])
    ex = r["exports"]
    if ex is None:
        print("Exports:    (none)")
    else:
        print("Exports:    %s (base=%d, %d funcs)" % (ex["dll"], ex["base"], ex["nfuncs"]))
        for (nm, ordinal, rva) in ex["exports"]:
            print("  ord %-4d  RVA 0x%04X  %s" % (ordinal, rva, _p(nm) if nm else "(ordinal-only)"))
    print("Sections (%d):" % r["nsect"])
    for (va, vs, rp, rs, nm) in r["sections"]:
        print("  %-8s VA=0x%08x VSize=0x%x RawPtr=0x%x RawSize=0x%x" % (_p(nm), va, vs, rp, rs))
    print("Imports:")
    for (dll, funcs) in r["imports"]:
        print("  %s: %s" % (_p(dll), ", ".join(_p(x) for x in funcs)))
    rh = r["rich"]
    if rh is None:
        print("Rich:       (none)")
    else:
        print("Rich:       key=0x%08X DanS@0x%x Rich@0x%x pairs=%d" %
              (rh["key"], rh["dans_off"], rh["rich_off"], len(rh["pairs"])))
        for (cid, cnt) in rh["pairs"]:
            print("    comp.id=0x%08X (prodid=%d build=%d) count=%d" %
                  (cid, cid >> 16, cid & 0xFFFF, cnt))


if __name__ == "__main__":
    main()
