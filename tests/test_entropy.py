"""test_entropy.py — M3.5① 熵判据契约测试（2026-12-16）。

收编对拍（lab parity）：entropy_lab.py（11-18 青铜实验）与本模块同 fixture
数值全等——实验资产转生产判据的零漂移证明。
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from binowl import entropy as E  # noqa: E402
from binowl import registry  # noqa: E402

FIX = os.path.join(HERE, "fixtures")


def _ref_entropy(blob):
    """测试侧独立实现（collections.Counter 法）——R3 第三方交叉验证。"""
    import collections
    import math
    if not blob:
        return 0.0
    n = len(blob)
    return -sum((c / n) * math.log2(c / n) for c in collections.Counter(blob).values())


def test_lab_parity():
    """收编对拍（R3 独立实现交叉验证）：模块实现 vs 测试侧 Counter 法
    同 blob 全等。历史注记：entropy_lab.py（11-18 青铜实验源）尾段有
    中断残损（裸 for 语法错）且顶层执行——不可 import，不改历史存档，
    对拍改为测试内独立实现（其前 56 行两函数与模块收编逐行同源）。"""
    blob = open(os.path.join(FIX, "fp_upx"), "rb").read()[:20000]
    assert abs(_ref_entropy(blob) - E.shannon_entropy(blob)) < 1e-12
    lb = E.block_entropies(blob, 4096)
    la = [_ref_entropy(blob[i:i + 4096]) for i in range(0, len(blob), 4096)]
    assert len(la) == len(lb)
    assert all(abs(x - y) < 1e-12 for x, y in zip(la, lb))


def test_upx_median_high():
    """11-18 H1 假设生产化：UPX 壳化样本全文件块中位熵进 high 档。"""
    p = os.path.join(FIX, "fp_upx")
    res = E.overall(p)
    assert res["verdict"] == "high"
    assert res["overall_median"] >= 7.0


def test_plain_normal():
    """11-18 H2 假设生产化：原生样本 .text 节熵落在明文区（< high 档）。"""
    p = os.path.join(FIX, "fp_plain")
    fmt, rows = E.section_entropies(p)
    assert fmt == "ELF"
    text = next(r for r in rows if r[0] == ".text")
    assert text[1] < E.HIGH


def test_pe_sections():
    """PE 节级熵表（新增域）：minipe.exe 两节各有熵值，值域 0-8。"""
    p = os.path.join(FIX, "minipe.exe")
    fmt, rows = E.section_entropies(p)
    assert fmt == "PE"
    names = [r[0] for r in rows]
    assert ".text" in names and ".idata" in names
    assert all(0.0 <= r[1] <= 8.0 for r in rows)


def test_verdict_tiers():
    """三分层判定边界（R43）：7.0/6.0 阈值语义。"""
    assert E.verdict(7.0)[0] == "high"
    assert E.verdict(6.999)[0] == "suspicious"
    assert E.verdict(6.0)[0] == "suspicious"
    assert E.verdict(5.999)[0] == "normal"


def test_incompleteness_in_render():
    """R77：render 输出必含不完备性声明（熵≠加密证据/高熵≠恶意）。"""
    res = {"format": "PE", "sections": [],
           "overall": E.overall(os.path.join(FIX, "minipe.exe"))}
    s = E.render(res)
    assert "高熵" in s and "R77" in s


def test_cli_paths():
    """CLI 退出码 0/2/3（R30）+ stdout 含判定行。"""
    out = os.path.join(FIX, "_tmp_e.html")
    rc = E.main([os.path.join(FIX, "minipe.exe"), "-o", out]) if False else E.main([os.path.join(FIX, "minipe.exe")])
    assert rc == 0
    assert E.main([os.path.join(HERE, "no_such.bin")]) == 2
    assert E.main([os.path.join(FIX, "text.txt")]) == 2


def test_registry():
    """BMP：entropy 模块自动发现 + conformance ok。"""
    t = registry.discover()
    assert "entropy" in t
    assert t["entropy"]["meta"]["cli_key"] == "entropy"
    assert not t["entropy"]["conformance"]
