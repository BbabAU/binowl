"""PE 非 MSVC 工具链字符串提示（lang.toolchain_hints，校准回路 B1，2026-12-19）。

验收（TASK_calibration_loop B1）：提示命中 + 已加壳文件的归属降级 + 全部现有样本零误报
（除有字节证据的 5 个）+ CLI/MCP/HTML 三通道一致。
"""
import glob
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from binowl import lang as L  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
SAMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples")  # 相对本文件推算；不存在即跳过
THEZOO = os.path.join(SAMP, "2026-12-19_thezoo", "staging")
PACKEDPE = os.path.join(SAMP, "2026-12-19_packedpe")
DELPHI = ["bb8e52face5b076cc890bbfaaf4bb73e", "ca467e332368cbae652245faa4978aa4"]
MINGW = "not-packed__gspawn-win32-helper-console.exe"
ENIGMA = ["Enigma_Virtual_Box__enigmavb_WinList.exe", "Enigma_Virtual_Box__enigmavb_pythonw.exe"]


def _need(p):
    if not os.path.exists(p):
        pytest.skip("对照样本目录不在（非本机环境）")


def test_delphi_dlls_hit():
    for n in DELPHI:
        p = os.path.join(THEZOO, n)
        _need(p)
        h = L.toolchain_hints(open(p, "rb").read())
        assert [x["toolchain"] for x in h] == ["Delphi/Borland"]
        assert h[0]["tier"] == "documented" and "Borland x3" in h[0]["evidence"]


def test_mingw_hit_with_version_string():
    p = os.path.join(PACKEDPE, MINGW)
    _need(p)
    h = L.toolchain_hints(open(p, "rb").read())
    assert [x["toolchain"] for x in h] == ["Windows 上的 GCC 系（如 MinGW）"]   # 验收意见：只凭 "GCC: (" 分不出具体是哪种，写保守
    assert any(e.startswith("GCC: (") and len(e) > 10 for e in h[0]["evidence"])


def test_packed_file_scope_is_downgraded():
    """Enigma 加壳件也含 Borland/Delphi——壳本身是 Delphi 写的：字符串≠原程序工具链。"""
    p = os.path.join(PACKEDPE, ENIGMA[0])
    _need(p)
    d = open(p, "rb").read()
    assert "壳 stub" in L.toolchain_hints(d, True)[0]["scope"]
    assert "壳 stub" not in L.toolchain_hints(d, False)[0]["scope"]


def test_both_markers_required():
    assert L.toolchain_hints(b"MZ" + b"Borland\x00" * 5) == []        # 只有 Borland（C++Builder 形态）


def test_non_pe_and_empty():
    assert L.toolchain_hints(b"\x7fELF" + b"Borland Delphi") == []
    assert L.toolchain_hints(b"") == []


def test_zero_false_positive_on_all_other_samples():
    """全部现有 PE（fixture + 对照集）里，除 5 个有字节证据的外不得出现提示。"""
    if not os.path.isdir(PACKEDPE):
        pytest.skip("对照样本目录不在（非本机环境）")
    known = set(DELPHI) | {MINGW} | set(ENIGMA)
    files = (glob.glob(os.path.join(FIX, "*")) + glob.glob(os.path.join(HERE, "*.exe"))
             + glob.glob(os.path.join(HERE, "*.dll")) + glob.glob(os.path.join(PACKEDPE, "*"))
             + glob.glob(os.path.join(THEZOO, "*")))
    checked = 0
    for p in files:
        if not os.path.isfile(p) or os.path.basename(p) in known:
            continue
        d = open(p, "rb").read()
        if d[:2] != b"MZ":
            continue
        checked += 1
        assert L.toolchain_hints(d) == [], os.path.basename(p)
    assert checked >= 30


def test_cli_exit_codes():
    p = os.path.join(THEZOO, DELPHI[0])
    _need(p)
    assert L.main([p]) == 0                          # 有提示=有可报告结论（0.3.0 契约）
    assert L.main([os.path.join(FIX, "minipe.exe")]) == 2   # 无提示仍是未命中
    assert L.main([os.path.join(FIX, "fp_plain")]) == 2


def test_mcp_and_html_carry_hints():
    p = os.path.join(THEZOO, DELPHI[0])
    _need(p)
    from binowl import html, mcp
    out = mcp.tool_lang(p)
    assert out["lang"] is None and out["toolchain_hints"][0]["toolchain"] == "Delphi/Borland"
    assert any("壳 stub" in s for s in out["incompleteness"])
    assert "Delphi/Borland" in html.render_report(p)
    assert mcp.tool_lang(os.path.join(FIX, "fp_plain"))["toolchain_hints"] == []


def test_render_hints_declares_incompleteness():
    p = os.path.join(PACKEDPE, MINGW)
    _need(p)
    txt = L.render_hints(L.toolchain_hints(open(p, "rb").read()))
    assert "incompleteness" in txt and "R77" in txt
    assert L.render_hints([]) == ""
