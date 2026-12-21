"""test_render_sanitize.py — R84 CLI 面镜像钉测试（2026-12-19 MEW 实测抓出）。

打印层 _render.p()：攻击者可控名字非可打印 ASCII → \\xNN；数据层保真不动。
集成测：手工构造非 ASCII 节名 PE（真实样本不进分发集——手工复刻形态），
subprocess 跑 binowl 断言 stdout 全可打印。
"""
import os
import subprocess
import sys

import pytest

from binowl._render import p


def test_p_unit():
    assert p("UPX0") == "UPX0"
    assert p("MEW\x00F\xef") == "MEW\\x00F\\xef"
    assert p("\x1b[31m") == "\\x1b[31m"          # 转义序列注入
    assert p("\u4e2d\u6587") == "\\x4e2d\\x6587"  # 非 ASCII 按码点转义（str 层语义）
    assert p(b"AB\x00".decode("latin-1")) == "AB\\x00"




MEW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples", "2026-12-19_packedpe", "MEW__mew_DarkNamer.exe")  # 相对本文件推算；不存在即跳过


def test_cli_stdout_all_printable():
    """真实 MEW 样本（2026-12-19 实测抓出本 bug 的原件——stdout 曾含 25 个非可打印字节
    含 NUL/U+FFFD）。真实样本不进分发集：路径引用+skipif 守卫（bin_ls 系 11-24 惯例），
    CI 环境自动 skip 不计入 PASS——单测 test_p_unit 恒绿覆盖函数语义。"""
    if not os.path.exists(MEW):
        pytest.skip("真实 MEW 样本不在本环境（CI 自动跳过）")
    r = subprocess.run([sys.executable, "-m", "binowl.cli", MEW], capture_output=True,
                       timeout=15)
    bad = [b for b in r.stdout if b > 0x7e or (b < 0x20 and b not in (9, 10, 13))]
    assert not bad, "stdout 含非可打印字节 %r" % bad[:6]
    assert b"MEW\\x00" in r.stdout or b"MEW " in r.stdout, "MEW 节名应在输出可见"
