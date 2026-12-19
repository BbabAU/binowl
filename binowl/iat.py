"""IAT (Import Address Table) thunk 层视图与未绑定态修复雏形（M3.2）。

导入表深挖到 thunk 级：ILT(OriginalFirstThunk) 与 IAT(FirstThunk) 双数组逐条对照，
判定每个 IAT 条目的静态状态；repair_iat 把 ILT 值写回 IAT 恢复未绑定态
（脱壳流程「unwind IAT」动作的静态雏形——让加载器重新解析导入）。

状态语义（静态可证伪，不猜运行时）：
- UNBOUND : ILT 幸存且 iat_value == ilt_value（磁盘上正常未绑定文件，加载器将用 ILT 重填 IAT）
- MISMATCH: ILT 幸存且 iat_value != ilt_value（bound / 壳改写 / dump 残留三合一，雏形不细分）
- NOILT   : OriginalFirstThunk == 0（ILT 被抹，真实脱壳场景常态）——判定不可用，如实降级不猜
"""

import struct

MODULE_META = {
    "key": "iat",
    "title": "IAT thunk 层视图 + 未绑定态修复（PE 专属）",
    "since": "2026-11-27",
    "cli_key": "iat",
    "deps": [],
}

from .cli import detect_format
from .pe import cstr, rva_to_raw


def _pe_layout(data):
    """轻量 PE 头解析：返回 (sections, import_rva, thunk_size, ord_flag, e_lfanew)。

    只取 IAT 视图所需的最小布局（节表 + 数据目录[1]），不复用 pe.parse 的完整 dict——
    iat 层的输入是 bytes（repair 需要字节级改写），pe.parse 面向 path。
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("no MZ")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("no PE sig")
    nsect = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsize = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:                                   # PE32+
        thunk_size, ord_flag, ndirs_off = 8, 1 << 63, opt + 108
    elif magic == 0x10B:                                 # PE32
        thunk_size, ord_flag, ndirs_off = 4, 1 << 31, opt + 92
    else:
        raise ValueError("bad magic 0x%x" % magic)
    num_dirs = struct.unpack_from("<I", data, ndirs_off)[0]
    import_rva = struct.unpack_from("<I", data, ndirs_off + 4 + 8)[0] if num_dirs > 1 else 0

    sect_off = opt + optsize
    sections = []
    for i in range(nsect):
        # IMAGE_SECTION_HEADER @+8: VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, sect_off + i * 40 + 8)
        sections.append((va, vsize, rawptr, rawsize, b""))
    return sections, import_rva, thunk_size, ord_flag, e_lfanew


def parse_iat(data):
    """解析导入表到 thunk 层：返回 [ {dll, ilt_rva, iat_rva, entries}, ... ]（无导入 → []）。

    entry = dict(i, name|None, ordinal|None, hint, iat_rva, iat_value, ilt_value|None, state)
    name/ordinal 互斥：thunk 最高位=1 → 序号导入（ordinal 低 16 位），否则 hint(2B)+ASCII 名。
    遍历长度以 ILT（幸存时）或 IAT 的 0 终止 thunk 为准；两者长度不一致属深层畸形，
    以先遇 0 者截断（雏形边界，docstring 如实声明）。
    """
    sections, import_rva, tsz, ord_flag, _ = _pe_layout(data)
    if not import_rva:
        return []
    off = rva_to_raw(import_rva, sections)
    if off is None:
        return []
    out = []
    # 2026-12-19 真实样本校准（MEW）：节表声明 raw 范围可超出实际文件——descriptor
    # 循环与 thunk/hint 读取均须边界检查，越界=截断终止（与 ILT 先终止同语义），
    # 不得让 unpack 越界异常拖垮全判定链（R70 不可读→声明）。
    while off is not None and off + 20 <= len(data):
        ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", data, off)
        if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
            break                                        # 全零终止 descriptor
        ilt_off = rva_to_raw(ilt_rva, sections) if ilt_rva else None
        iat_off = rva_to_raw(iat_rva, sections) if iat_rva else None
        name_off = rva_to_raw(name_rva, sections) if name_rva else None
        entries = []
        i = 0
        while True:
            if iat_off is not None and iat_off + i * tsz + tsz > len(data):
                break                                    # IAT 表读越界=截断终止
            if ilt_off is not None and ilt_off + i * tsz + tsz > len(data):
                break                                    # ILT 表读越界=截断终止
            iat_val = struct.unpack_from("<Q" if tsz == 8 else "<I", data, iat_off + i * tsz)[0] \
                if iat_off is not None else 0
            ilt_val = struct.unpack_from("<Q" if tsz == 8 else "<I", data, ilt_off + i * tsz)[0] \
                if ilt_off is not None else None
            if iat_val == 0 and (ilt_val is None or ilt_val == 0):
                break                                    # 双表一致的终止 0
            if ilt_val is not None and ilt_val == 0:
                break                                    # ILT 先终止：截断（深层畸形边界）
            name = ordinal = hint = None
            ref = ilt_val if ilt_val is not None else iat_val   # 名字沿 ILT；ILT 抹掉后尽力沿 IAT
            if ref is not None and ref & ord_flag:
                ordinal = ref & 0xFFFF
            elif ref is not None:
                hn_off = rva_to_raw(ref & 0x7FFFFFFF, sections)
                if hn_off is not None and hn_off + 2 <= len(data):
                    hint = struct.unpack_from("<H", data, hn_off)[0]
                    name = cstr(data, hn_off + 2)
            state = "NOILT" if ilt_val is None else \
                ("UNBOUND" if iat_val == ilt_val else "MISMATCH")
            entries.append({"i": i, "name": name, "ordinal": ordinal, "hint": hint,
                            "iat_rva": iat_rva + i * tsz, "iat_value": iat_val,
                            "ilt_value": ilt_val, "state": state})
            i += 1
        out.append({"dll": cstr(data, name_off) if name_off is not None else None,
                    "ilt_rva": ilt_rva, "iat_rva": iat_rva, "entries": entries})
        off += 20
    return out


def repair_iat(data):
    """把 ILT 值逐条写回 IAT（恢复未绑定态），返回 (修复后的 bytes, 修复条数)。

    仅修复 MISMATCH 条目（UNBOUND 已是目标态、NOILT 无 ILT 可写回——如实跳过）。
    静态字节级语义：不加载不执行，修复后加载器将走标准 ILT→IAT 重填路径。
    """
    sections, _import_rva, tsz, _ord_flag, _ = _pe_layout(data)
    buf = bytearray(data)
    n = 0
    for dll in parse_iat(data):
        ilt_off = rva_to_raw(dll["ilt_rva"], sections) if dll["ilt_rva"] else None
        if ilt_off is None:
            continue                                     # NOILT：无源可写回
        for e in dll["entries"]:
            if e["state"] == "MISMATCH":
                raw = rva_to_raw(e["iat_rva"], sections)
                fmt = "<Q" if tsz == 8 else "<I"
                struct.pack_into(fmt, buf, raw, e["ilt_value"])
                n += 1
    return bytes(buf), n


def render(dlls):
    """CLI 表格渲染（readelf 风格对齐）：返回多行字符串。"""
    lines = ["IAT view: %d DLL%s" % (len(dlls), "s" if len(dlls) != 1 else "")]
    for d in dlls:
        lines.append("%s  ILT 0x%x  IAT 0x%x  %d entr%s" %
                     (d["dll"] or "?", d["ilt_rva"], d["iat_rva"],
                      len(d["entries"]), "y" if len(d["entries"]) == 1 else "ies"))
        for e in d["entries"]:
            what = e["name"] or ("ord#%d" % e["ordinal"] if e["ordinal"] is not None else "?")
            lines.append("  [%d] %-24s iat=0x%x ilt=%s state=%s" %
                         (e["i"], what, e["iat_value"],
                          "0x%x" % e["ilt_value"] if e["ilt_value"] is not None else "-",
                          e["state"]))
    return "\n".join(lines)


def main(argv=None):
    """`binowl iat <file> [--repair OUT]`：IAT thunk 层视图（PE 专属）。
    --repair 把 ILT 值写回 IAT 恢复未绑定态（脱壳 unwind 静态雏形）。
    退出码：0 成功 / 2 文件级（不存在、ELF·非 PE——格式分诊）/ 3 解析级（截断、损坏）——R30 语义分层。"""
    import argparse
    import os
    import sys

    argv = sys.argv[1:] if argv is None else list(argv)
    ap = argparse.ArgumentParser(prog="binowl iat",
                                 description="IAT thunk 层视图：ILT/IAT 双表对照 + 状态判定（UNBOUND/MISMATCH/NOILT）")
    ap.add_argument("file", help="待分析的 PE 文件")
    ap.add_argument("--repair", metavar="OUT", default=None,
                    help="把 ILT 值写回 IAT（恢复未绑定态）并另存为 OUT（静态字节级，不执行）")
    args = ap.parse_args(argv)
    if not os.path.exists(args.file):
        print("binowl: %s: 文件不存在" % args.file, file=sys.stderr)
        return 2
    try:
        if detect_format(args.file) != "pe":
            print("binowl iat: %s: 非 PE（IAT 为 PE 专属结构）" % args.file, file=sys.stderr)
            return 2
    except OSError as e:
        print("binowl: %s: 读取失败(%s)" % (args.file, e), file=sys.stderr)
        return 2
    try:
        data = open(args.file, "rb").read()
        dlls = parse_iat(data)
        print(render(dlls))
        if args.repair:
            out, n = repair_iat(data)
            with open(args.repair, "wb") as f:
                f.write(out)
            print("repair: %d MISMATCH entr%s written back to %s" %
                  (n, "y" if n == 1 else "ies", args.repair))
    except Exception as e:
        print("binowl: %s: 解析失败(%s: %s)" % (args.file, type(e).__name__, e),
              file=sys.stderr)
        return 3
    return 0
