"""test_lang.py — M2.6 语言运行时指纹契约测试（2026-12-16 加餐白银）。

验收对应 TASK_m26_go_rust_fp.md：A1 magic 权威 / A2 buildinfo 对拍 /
A3 strip 判定 / A5 负样本零误报 / R60 实证记录。
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from binowl import lang as L  # noqa: E402
from binowl import registry  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
GO = os.path.join(FIX, "go_stripped.elf")


def test_magic_authority():
    """A1：四代 magic vs go/src/debug/gosym/pclntab.go 源码级全等（R60：不靠背）。"""
    assert L.GO_PCLNTAB_MAGIC == {0xfffffffb: "go1.2-1.15", 0xfffffffa: "go1.16-1.17",
                                  0xfffffff0: "go1.18-1.19", 0xfffffff1: "go1.20+"}


@pytest.mark.skipif(not os.path.exists(GO), reason="go 样本未入库")
def test_go_stripped():
    """A3：strip 样本仍判 Go（pclntab 运行时必需字节仍在）+ stripped 态正确。"""
    g = L.go_info(GO)
    assert g is not None and g["lang"] == "go"
    assert g["pclntab_generation"] == "go1.20+"
    assert g["stripped"] is True  # 符号表空（.gopclntab 节 strip 后仍在——首版节名判据被真样本打脸）
    assert g["goversion"] == "go1.22.12"  # A2 字段（vs go version -m 实测 2026-12-16）


@pytest.mark.skipif(not os.path.exists(GO), reason="go 样本未入库")
def test_go_buildinfo_fields():
    """A2：buildinfo 逐字段 vs `go version -m` 权威输出（当日实测值锁死）。"""
    g = L.go_info(GO)
    assert g["goos"] == "linux"
    assert g["goarch"] == "amd64"
    assert g["cgo_enabled"] == "1"
    assert g["module_path"] == "command-line-arguments"
    build = g["modinfo"]["build"]
    assert "-buildmode=exe" in build and "-compiler=gc" in build
    assert len(build) == 7  # trimpath 重建（2026-12-18 分发卫生）后实测 7 行：-trimpath=true 自述行在，CGO 空 flags 行不再记录


@pytest.mark.skipif(not os.path.exists(GO), reason="go 样本未入库")
def test_header_validation_blocks_false_positive():
    """R16 同族实证：裸 magic find 在 go1.22 样本有两处巧合命中（fa@12309/f1@262955），
    header 校验（00 00+quantum+ptrsize）定位真身——offset 必须是 header-valid 处。"""
    data = open(GO, "rb").read()
    g = L.go_info(GO)
    off = g["pclntab_offset"]
    assert data[off + 4] == 0 and data[off + 5] == 0
    assert data[off + 6] in (1, 2, 4) and data[off + 7] in (4, 8)
    # 巧合命中处（历史实证位）header 必非法——防回归
    assert not (data[12309 + 4] == 0 and data[12309 + 5] == 0)


@pytest.mark.parametrize("neg", ["fp_plain", "fp_static", "fp_upx", "minipe.exe", "text.txt"])
def test_negative_no_false_positive(neg):
    """A5：非 Go/Rust 样本零误报（C 程序/PE/UPX 壳/文本不判 Go/Rust）。"""
    p = os.path.join(FIX, neg)
    if not os.path.exists(p):
        pytest.skip("不分发样本")
    assert L.analyze(p) == (None, None)


def test_rust_markers_negative_on_c():
    """A5 附加：Rust 判据源路径串在 C 样本不出现（负样本面）。"""
    data = open(os.path.join(FIX, "fp_plain"), "rb").read()
    assert b"library/std/src/" not in data
    assert L.rust_info(os.path.join(FIX, "fp_plain"), data) is None


def test_cli_exit_codes():
    """R30：CLI 0（命中）/2（未命中或不存在）。"""
    assert L.main([GO]) == 0
    assert L.main([os.path.join(FIX, "fp_plain")]) == 2
    assert L.main([os.path.join(HERE, "no_such.bin")]) == 2


def test_registry():
    """BMP 零注册接入 + conformance ok。"""
    t = registry.discover()
    assert "lang" in t
    assert t["lang"]["meta"]["cli_key"] == "lang"
    assert not t["lang"]["conformance"]


@pytest.mark.skipif(not os.path.exists(os.path.join(FIX, "rust_stripped.elf")),
                    reason="rust 样本未入库")
def test_rust_stripped():
    """A4：strip 后 .comment 版本串+源路径残留仍在（-C strip 不去 .comment
    与 .rodata panic 路径——R89 同构实证）。"""
    r = L.rust_info(os.path.join(FIX, "rust_stripped.elf"))
    assert r is not None and r["lang"] == "rust"
    assert r["rustc_version"] == "rustc version 1.100.1 (20ddd0171 2026-11-25)"  # rustc --version 实测
    assert "library/std/src/" in r["src_paths"]
    assert "__rust_" in r["symbol_family"]
    lang, info = L.analyze(os.path.join(FIX, "rust_stripped.elf"))
    assert lang == "rust"
