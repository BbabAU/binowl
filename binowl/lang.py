"""binowl.lang — 语言运行时指纹：Go/Rust（M2.6，2026-12-16 加餐白银）。

**判据层定位（对比成熟方案后的采纳结论）**：GoReSym/redress 做深解析（符号恢复/
函数表重建），binowl 只做判据层——「这是 Go+版本+构建信息+strip 态」，深解析在
limitations 里指路 GoReSym。与 R77/limitations 协议同精神：判据可解释，边界显式。

**Go 三重判据**：
  ①pclntab magic 代际（字节扫描全文件——strip 后节名消失但 pclntab 运行时必需
    字节仍在；Go issue #42954 同思路）。四代常量源码级权威（go/src/debug/gosym/
    pclntab.go:174-177，对拍见 verify_m26）：0xfffffffb=1.2-1.15 / 0xfffffffa=
    1.16-1.17 / 0xfffffff0=1.18-1.19 / 0xfffffff1=1.20+。
    **R60 实证：记忆值 0xF1/F0 错过——ABI 常量必须源码级对拍**
  ②buildinfo（`\xff Go buildinf:` 14B 前缀〔\xff 故意非法 UTF-8 防误命中——与 R77
    判据设计同思想〕+ptrSize+flags+uvarint 双串〔version+modinfo〕；源码
    cmd/link/internal/ld/data.go:2352）——modinfo 行制 path/mod/dep/build
  ③strip 态：magic 命中但无 .gopclntab/.symtab 节名 → stripped（反 strip 判据）

**Rust 判据**：.comment rustc 版本串（未 strip）/ core::panicking·_R·_ZN 符号族 /
  "library/std/src/" 源路径残留（strip 后 .rodata 仍有）

**INCOMPLETENESS（R77）**：magic 扫描是必要非充分（理论上可伪造——判据置信分层
  R43）；不恢复函数名/类型（GoReSym 领地）；buildinfo 可被 build flags 改写
  （-ldflags -X 覆盖 modinfo）；Rust 版本串可被 cargo 配置删——判据命中≠完整画像。
"""
import argparse
import os
import sys

MODULE_META = {
    "key": "lang",
    "title": "语言运行时指纹：Go/Rust 判据层（magic+buildinfo+strip 态）",
    "since": "2026-12-16",
    "cli_key": "lang",
    "deps": [],
}

# pclntab magic 四代（源码级权威：go/src/debug/gosym/pclntab.go:174-177）
GO_PCLNTAB_MAGIC = {
    0xfffffffb: "go1.2-1.15",
    0xfffffffa: "go1.16-1.17",
    0xfffffff0: "go1.18-1.19",
    0xfffffff1: "go1.20+",
}
GO_BUILDINF_PREFIX = b"\xff Go buildinf:"  # 14B，\xff 故意非法 UTF-8


def _uvarint(data, off):
    """Go uvarint（binary.Uvarint 同义）：返回 (值, 新偏移)。"""
    x = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        if b < 0x80:
            return x | (b << shift), off
        x |= (b & 0x7f) << shift
        shift += 7
        if shift > 63:
            return -1, off


def _append_string(data, off):
    """读 uvarint 长度前缀字符串（linker appendString 的逆）。"""
    n, off = _uvarint(data, off)
    if n < 0 or off + n > len(data):
        return None, off
    return data[off:off + n].decode("utf-8", "replace"), off + n


def go_info(path, data=None):
    """Go 判据：magic 代际 + buildinfo + strip 态。非 Go 返回 None。"""
    data = open(path, "rb").read() if data is None else data
    gen = None
    magic_off = -1
    for magic, label in GO_PCLNTAB_MAGIC.items():
        pat = magic.to_bytes(4, "little")
        i = 0
        while True:
            off = data.find(pat, i)
            if off == -1:
                break
            # header 校验（pclntab.go:211「4-byte magic, two zeros, pc quantum,
            # pointer size」）——裸 magic find 假阳性实证：go1.22 样本 12309/262955
            # 两处巧合命中（fa/f1），真身 780512 靠 header 结构定位——R16 同族
            if (off + 8 <= len(data) and data[off + 4] == 0 and data[off + 5] == 0
                    and data[off + 6] in (1, 2, 4) and data[off + 7] in (4, 8)):
                gen = label
                magic_off = off
                break
            i = off + 1
        if gen:
            break
    buildinf_off = data.find(GO_BUILDINF_PREFIX)
    if magic_off == -1 and buildinf_off == -1:
        return None  # 非命中不猜（R70）
    out = {"lang": "go", "pclntab_generation": gen,
           "pclntab_offset": magic_off, "buildinfo_offset": buildinf_off}
    if buildinf_off != -1:
        p = buildinf_off + len(GO_BUILDINF_PREFIX)
        out["ptr_size"] = data[p]
        out["buildinfo_flags"] = data[p + 1]
        # 32B header（prefix14+2+16 零占位），varint 数据从 header+32 起
        # （debug/buildinfo/buildinfo.go buildInfoSize=32——首版从 +16 读零，
        # 被 `go version -m` 权威输出打脸后源码修正——R16 对拍精神）
        ver, q = _append_string(data, buildinf_off + 32)
        mod, _ = _append_string(data, q)
        # 模块边框剥离（debug/buildinfo/buildinfo.go）：modinfo 首尾各有 16B
        # sentinel（modload.infoStart/infoEnd）——条件判断含验证防误剥
        if mod and len(mod) >= 33 and mod[len(mod) - 17] == "\n":
            mod = mod[16:-16]
        out["goversion"] = ver
        if mod:
            mi = {}
            for line in mod.split("\n"):
                if "\t" in line:
                    k, *rest = line.split("\t")
                    if k == "build":  # build 多行同名——列表收集（权威 11 行）
                        mi.setdefault("build", []).append("\t".join(rest))
                    else:
                        mi[k] = "\t".join(rest)
            out["modinfo"] = mi
            for kv in mi.get("build", []):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    if k in ("GOOS", "GOARCH", "CGO_ENABLED"):
                        out[k.lower()] = v
            out["module_path"] = mi.get("path")
    # strip 态：符号表实况判定（.gopclntab 是运行时必需节——strip 后仍在，
    # 首版「节名缺失→stripped」判据被真样本打脸：-s -w 只去 DWARF+symtab。
    # 符号表空 = stripped；build flags -s -w 仅自述证据（documented 层））
    stripped = None
    if data[:4] == b"\x7fELF":
        from . import elf as _elf
        try:
            r = _elf.parse(path)
            symtab = (r.get("symbols") or {}).get("symtab")
            stripped = not symtab  # None 或 [] 均 stripped（dict 结构双键 dynsym/symtab）
        except Exception:  # noqa: BLE001
            stripped = None
    out["stripped"] = stripped
    return out


def rust_info(path, data=None):
    """Rust 判据：.comment 版本串 / 符号族 / 源路径残留。非命中返回 None。"""
    data = open(path, "rb").read() if data is None else data
    out = {"lang": "rust"}
    hit = False
    # ① .comment 节 rustc 版本串（ELF）
    if data[:4] == b"\x7fELF":
        from . import elf as _elf
        try:
            r = _elf.parse(path)
            for (name, _t, _addr, off, size) in r["sections"]:
                if name == ".comment" and size:
                    blob = data[off:off + size]
                    for seg in blob.split(b"\x00"):
                        if seg.startswith(b"rustc version "):
                            out["rustc_version"] = seg.decode("utf-8", "replace")
                            hit = True
        except Exception:  # noqa: BLE001
            pass
    # ② 符号族（未 strip 符号表内）
    sym_markers = [b"rust_begin_unwind", b"__rust_", b"_ZN4core", b"_RNvN4core",
                   b"core::panicking"]
    syms = [m.decode() for m in sym_markers if m in data]
    if syms:
        out["symbol_family"] = syms
        hit = True
    # ③ 源路径残留（strip 后 .rodata 仍有——运行时 panic 消息带路径）
    src_markers = [b"library/std/src/", b"library/core/src/", b"library/alloc/src/"]
    srcs = [m.decode() for m in src_markers if m in data]
    if srcs:
        out["src_paths"] = srcs
        hit = True
    return out if hit else None


# ---- PE 非 MSVC 工具链提示（2026-12-19 校准回路 B1，文献层）----
# 字节证据（本机实测 2026-12-19）：两个 theZoo Delphi DLL 各含 Borland×3/Delphi×2（diec 同判
# 「Borland Delphi 6-7 or 2005」）；一个 MinGW 构建的 gspawn 辅助程序含 "GCC: ("×19 + mingw。
# 判据=字符串必要非充分（R43/R77）；**已加壳文件的字符串可能属于壳 stub 而非原程序**——
# 实证：Enigma Virtual Box 加壳件同样含 Borland/Delphi（壳本身是 Delphi 写的）→ 带 packed 标记时降级为
# 「文件级提示」而不是「原程序工具链」。MSVC 不在此处（Rich 头判据在 fingerprint，强于字符串）。
TC_DELPHI = (b"Borland", b"Delphi")        # 两者同在才算——Borland C++Builder 只含前者
TC_MINGW = b"GCC: ("


def toolchain_hints(data, packed=None):
    """PE 工具链字符串提示。→ list[{toolchain, evidence, tier, scope}]；无证据返回 []。

    packed: 调用方已知的壳判据结果（bool/None）。True 时 scope 标注「文件级（可能属壳 stub）」。
    """
    if data[:2] != b"MZ":
        return []
    out = []
    scope = "file（文件已加壳：字符串可能属于壳 stub 而非原程序）" if packed else "file（字符串级）"
    if all(m in data for m in TC_DELPHI):
        out.append({"toolchain": "Delphi/Borland", "evidence": ["Borland x%d" % data.count(b"Borland"),
                                                              "Delphi x%d" % data.count(b"Delphi")],
                    "tier": "documented", "scope": scope})
    if TC_MINGW in data:
        vers = sorted({s.split(b"\x00")[0][:80].decode("latin-1")
                       for s in data.split(TC_MINGW)[1:]} - set())[:2]
        out.append({"toolchain": "Windows 上的 GCC 系（如 MinGW）", "evidence": ["GCC: ( x%d" % data.count(TC_MINGW)]
                    + ["%s%s" % ("GCC: (", v) for v in vers], "tier": "documented", "scope": scope})
    return out


def render_hints(hints):
    """工具链提示的文本渲染（CLI）：每条提示四行 + 末尾 R77 不完备声明；空表返回空串。"""
    lines = []
    for h in hints:
        lines.append("toolchain_hint: %s" % h["toolchain"])
        lines.append("  evidence   %s" % "; ".join(h["evidence"]))
        lines.append("  tier       %s" % h["tier"])
        lines.append("  scope      %s" % h["scope"])
    if hints:
        lines.append("  incompleteness: 字符串判据必要非充分、可剥离可伪造（R77）；未命中≠MSVC 也≠"
                     "无工具链；Visual Basic/.NET/其他编译器无判据——R77")
    return "\n".join(lines)


def analyze(path):
    """语言判定入口：Go 优先（magic 强判据），Rust 次之。返回 (lang, info)。"""
    data = open(path, "rb").read()
    g = go_info(path, data)
    if g:
        return "go", g
    r = rust_info(path, data)
    if r:
        return "rust", r
    return None, None


def render(res):
    """语言判据视图渲染：字段表 + modinfo 展开 + R77 不完备性声明。"""
    lang, info = res
    out = ["lang: %s" % lang]
    for k, v in info.items():
        if k == "modinfo":
            continue
        out.append("  %-22s %s" % (k, v))
    if "modinfo" in info:
        out.append("  modinfo:")
        for k, v in info["modinfo"].items():
            out.append("    %-20s %s" % (k, v))
    if lang == "rust":
        out.append("  incompleteness: .comment 可被 -C metadata/cargo 配置删；符号族"
                   "可 mangle 混淆；版本串≠完整工具链画像（目标三元组/依赖版本未取）——R77")
    else:
        out.append("  incompleteness: magic=必要非充分（可伪造，R43 分层）；不恢复函数名/"
                   "类型（深解析→GoReSym/redress）；buildinfo 可被 -ldflags -X 改写——R77")
    return "\n".join(out)


def main(argv=None):
    """`binowl lang <file>`：语言运行时判据。退出码 0/2/3（R30）。"""
    argv = sys.argv[2:] if argv is None else list(argv)
    ap = argparse.ArgumentParser(
        prog="binowl lang",
        description="语言运行时指纹：Go/Rust 判据层（magic+buildinfo+strip 态）")
    ap.add_argument("file", help="待分析的 ELF/PE 文件")
    ap.add_argument("--packed", default=None, action="store_true",
                    help="调用方已知文件已加壳：工具链字符串提示标注「可能属于壳 stub」")
    args = ap.parse_args(argv)
    if not os.path.exists(args.file):
        print("binowl lang: %s: 文件不存在" % args.file, file=sys.stderr)
        return 2
    try:
        lang, info = analyze(args.file)
    except Exception as e:  # noqa: BLE001
        print("binowl lang: %s: 解析失败(%s: %s)" % (
            args.file, type(e).__name__, e), file=sys.stderr)
        return 3
    if lang is None:
        # 非 Go/Rust：给出 PE 工具链字符串提示（B1）。有提示=exit 0（有可报告的结论），
        # 无提示仍是「未命中」exit 2——契约变更记 CHANGELOG [0.3.0]。
        # 壳状态由调用方告知（--packed）——lang 不得横向 import packers（MP-4，conformance 首跑即拦）
        d = open(args.file, "rb").read()
        hints = toolchain_hints(d, args.packed if args.packed is not None else None)
        if hints:
            print("lang: unknown（未见 Go/Rust 判据特征）")
            print(render_hints(hints))
            return 0
        print("lang: unknown（未见 Go/Rust 判据特征——非充分判定，见 limitations）")
        return 2
    print(render((lang, info)))
    return 0
