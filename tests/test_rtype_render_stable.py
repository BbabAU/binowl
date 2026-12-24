#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""重定位类型名不经过打印层转义的依据（2026-12-24 等价优化第二段）。

分诊输出的重定位行直接打印 rtype_name 的结果，不再过 _render.p——前提是：rtype_name 的任何可能输出都是
可打印 ASCII，p() 对它是恒等。rtype_name 只会返回类型表里的名字，或 "前缀?%d" / "R_mach%d_%d" 拼出的数字。
任一类型表值含不可打印字符时，直接打印与转义后就会不同——本测试守住这个前提。符号名不在其列，仍逐个转义。
"""
try:
    from binowl import elf, _render
except ImportError:  # 直接按模块路径跑测试时
    import elf
    import _render


def _all_possible_names():
    outs = set()
    for _mach, (prefix, tbl) in elf.R_TYPES_BY_MACH.items():
        outs.add(prefix + "?%d" % 0)
        outs.update(tbl.values())
    for m in (0, 3, 40, 62, 999, 65535):           # 已知机器与未知机器
        for t in (0, 1, 5, 6, 7, 8, 37, 255, 0xFFFFFFFF):   # 表内值与表外值
            outs.add(elf.rtype_name(m, t))
    return sorted(outs)


def test_rtype_names_are_render_stable():
    bad = [s for s in _all_possible_names() if _render.p(s) != s]
    assert not bad, bad


def test_symbol_names_still_escaped():
    """对照：攻击者可控的符号名仍须转义——p() 对含控制字符的串不是恒等。"""
    assert _render.p("a\x1b[0mb") == "a\\x1b[0mb" and _render.p("\x00") == "\\x00"
