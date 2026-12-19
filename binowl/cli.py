#!/usr/bin/env python3
# binowl.cli — 统一命令行入口（2026-11-14 M1 收口日）
#
# 分诊规则（magic 字节，两级校验）：
#   ELF: 前 4 字节 \x7fELF
#   PE : 前 2 字节 MZ **且** e_lfanew(0x3C) 处 4 字节 PE\0\0
#        —— 双重校验防"MZ 开头但非 PE"的文件误入 pe 通道
# 分发：elf/pe 渲染通道直接复用各模块 main([path])，输出与模块直调逐字节一致。
# 失败语义（分诊工具的崩溃路径必须可控，禁止 traceback 直面用户）：
#   退出码 2 = 分诊失败（不认识/读不了的格式）
#   退出码 3 = 分诊通过但解析失败（截断/损坏等，一行报告异常类型）
import argparse
import os
import struct
import sys

from . import elf, pe


def detect_format(path):
    """返回 'elf' / 'pe' / None。文件级 OSError 由调用方统一处理。"""
    with open(path, "rb") as f:
        head = f.read(0x40)
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ" and len(head) >= 0x40:
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        with open(path, "rb") as f:
            f.seek(e_lfanew)
            if f.read(4) == b"PE\x00\x00":
                return "pe"
    return None


def resolve_format(path, label="binowl", fmt_override=None):
    """R30 文件级分诊共享段（2026-11-30 去冗余：cli/map 同体三段样板收编为一）：
    exists → 读取 → detect_format → 无法识别，失败即打印 stderr 一行并返回 None（调用方直接 return 2）。
    fmt_override 供 cli --format 覆写（非 auto 时跳过探测）；iat 的 pe-only 专属语义不走此 helper（消息不同构，保留原地）。"""
    if not os.path.exists(path):
        print("%s: %s: 文件不存在" % (label, path), file=sys.stderr)
        return None
    if fmt_override:
        return fmt_override
    try:
        fmt = detect_format(path)
    except OSError as e:
        print("%s: %s: 读取失败(%s)" % (label, path, e), file=sys.stderr)
        return None
    if fmt is None:
        print("%s: %s: 无法识别的格式（非 ELF / 非 PE）" % (label, path), file=sys.stderr)
    return fmt


def main(argv=None):
    """统一 CLI 入口：`binowl <file>` 分诊解析 / `binowl mcp` MCP 服务器 / `binowl <subcommand> <file>` 功能模块（registry 自动发现，PROTOCOL.md BMP v1）。返回进程退出码（0 成功 / 2 文件级 / 3 解析级，R30 语义分层）。"""
    # M1.5（2026-11-15）：`binowl mcp` 启动 MCP stdio 服务器（CLI+MCP 双身份，内核传输特例 MP-0）。
    # 手动短路而非 argparse subparsers——保持单文件位置参数行为与 58 断言逐字节兼容。
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "mcp":
        from . import mcp
        return mcp.serve()
    # B1（2026-12-16）：`binowl html` 聚合渲染门面——内核侧短路（mcp 同构：
    # JSON 聚合门面之后的 HTML 聚合门面，横向 import 豁免，MP-0 修订入 TASKLOG）。
    if argv and argv[0] == "html":
        from . import html
        return html.main(argv[1:])
    # BMP v1（2026-12-01，PROTOCOL.md MP-2）：功能子命令由 registry 自动发现分发——
    # 模块自带 MODULE_META 即接入（原 fp/map/iat 三个手工分发块收编），删模块即拆卸，内核零修改。
    if argv and not argv[0].startswith("-"):
        from .registry import resolve_subcommand
        entry = resolve_subcommand(argv[0])
        if entry is not None:
            return entry["_mod"].main(argv[1:])
    ap = argparse.ArgumentParser(
        prog="binowl.cli",
        description="binowl 统一入口：自动识别 ELF/PE 并输出分诊解析报告",
        epilog=("子命令（2026-12-19 可发现性修复：此前短路在 help 之前，对陌生人不可见）：\n"
                "  binowl html <file> [-o OUT] [--stdout]      聚合 HTML 报告（自包含零外链，默认 <file>.html）\n"
                "  binowl mcp                                 MCP stdio 服务器\n"
                "  功能子命令（fp/map/iat/packers/tail/entropy/lang…）自省：binowl modules"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", help="待分析的二进制文件")
    ap.add_argument("--format", choices=["auto", "elf", "pe"], default="auto",
                    help="强制指定格式（默认 auto：magic 字节自动识别）")
    args = ap.parse_args(argv)

    fmt = resolve_format(args.file,
                         fmt_override=args.format if args.format != "auto" else None)
    if fmt is None:
        return 2
    mod = {"elf": elf, "pe": pe}[fmt]
    try:
        mod.main([args.file])
    except Exception as e:  # 解析失败也要一行可读报告，退出码与分诊失败区分
        print("binowl: %s: 解析失败(%s: %s)" % (args.file, type(e).__name__, e),
              file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
