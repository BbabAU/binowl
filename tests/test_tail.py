"""test_tail.py — M3.4② 容器尾部 blob 判据库测试（2026-12-14）。

判据可证伪面：三格式正样本（blob start/length 与构造器预演算逐值相等）、
清洁对照、cert 合法居民排除、未知 ggml type 降级、截断 PNG 降级、CLI 三态。
"""
FOLLOWS_MODULE = "tail"

import os
import struct
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(ROOT, "tests", "fixtures")
sys.path.insert(0, ROOT)

from binowl import tail as t  # noqa: E402


def _f(name):
    return os.path.join(FIX, name)


def _read(name):
    return open(_f(name), "rb").read()


# ---- PNG：IEND 后 blob（火绒 ComfyUI 谱系；构造器预演算 67/190） ----

def test_png_tail_detected():
    res = t.png_tail(_read("png_tail.png"))
    assert res["container_end"] == 67
    assert res["segments"] == [{"start": 67, "length": 190}]
    assert res["limitations"] == []


def test_png_clean():
    res = t.png_tail(_read("png_clean.png"))
    assert res["container_end"] == 67
    assert res["segments"] is None


def test_png_truncated_no_iend():
    data = _read("png_tail.png")[:30]
    res = t.png_tail(data)
    assert res["segments"] is None
    codes = [l["code"] for l in res["limitations"]]
    assert any(c in ("chunk-overrun", "no-iend", "truncated-chunk") for c in codes)


# ---- PE overlay：银狐 MuMu 190B 配置区谱系 ----

def test_pe_tail_detected():
    res = t.pe_tail(_read("pe_tail.exe"))
    assert res["container_end"] == 2048  # minipe 节表 RAW 终点
    assert res["segments"] == [{"start": 2048, "length": 190}]
    assert res["known_tail"] is None


def test_pe_clean_minipe():
    res = t.pe_tail(_read("minipe.exe"))
    assert res["segments"] is None or res["segments"] == []
    assert res["known_tail"] is None


def test_pe_cert_known_tail():
    res = t.pe_tail(_read("pe_cert.exe"))
    assert not res["segments"]
    assert res["known_tail"]["kind"] == "certificate"
    assert res["known_tail"]["start"] == 2048
    assert res["known_tail"]["length"] == 8
    codes = [l["code"] for l in res["limitations"]]
    assert "cert-unverified" in codes  # 内容真伪不验证的诚实降级


def test_pe_cert_partial_blob():
    """cert 区间只覆盖 overlay 前段 → 前后残余仍报 blob（区间减法）。"""
    d = bytearray(_read("pe_cert.exe")) + b"\xAA" * 16  # cert 之后的追加
    res = t.pe_tail(bytes(d))
    assert res["known_tail"]["kind"] == "certificate"
    assert res["segments"] == [{"start": 2056, "length": 16}]


# ---- GGUF：Mir2k 末张量后 RAT 谱系 ----

def test_gguf_tail_detected():
    res = t.gguf_tail(_read("gguf_tail.gguf"))
    assert res["container_end"] == 136  # 构造器预演算：data_start=128+off0+8B 张量
    assert res["segments"] == [{"start": 136, "length": 190}]
    assert res["limitations"] == []


def test_gguf_clean():
    res = t.gguf_tail(_read("gguf_clean.gguf"))
    assert res["container_end"] == 136
    assert res["segments"] is None


def test_gguf_unknown_ggml_type_degrades():
    """未知 ggml type（Q_K 系未标定）→ 张量区终点不可定 → 不猜（R70）。"""
    import io

    def u64(v):
        return struct.pack("<Q", v)

    def s_(b):
        return u64(len(b)) + b

    head = b"GGUF" + struct.pack("<I", 3) + u64(1) + u64(0)  # 1 张量 0 KV
    tinfo = s_(b"T") + struct.pack("<I", 1) + u64(2) + \
        struct.pack("<I", 14) + u64(0)                          # type 14=Q8_K 未标定
    res = t.gguf_tail(head + tinfo + b"\x00" * 64 + b"JUNK")
    assert res["segments"] is None
    codes = [l["code"] for l in res["limitations"]]
    assert any(c.startswith("ggml-type-14") for c in codes)


# ---- 分诊与 CLI（R30 三态） ----

def test_detect_tail_dispatch():
    assert t.detect_tail(_read("png_clean.png"))["format"] == "png"
    assert t.detect_tail(_read("pe_tail.exe"))["format"] == "pe"
    assert t.detect_tail(_read("gguf_clean.gguf"))["format"] == "gguf"
    with open(os.path.join(FIX, "dyn_pie"), "rb") as f:  # ELF → unsupported
        assert t.detect_tail(f.read())["format"] is None


def _cli(*args):
    r = subprocess.run([sys.executable, "-m", "binowl.cli", "tail"] + list(args),
                       capture_output=True, text=True, cwd=ROOT)
    return r.returncode, r.stdout + r.stderr


def test_cli_tail_states():
    rc, out = _cli(_f("png_tail.png"))
    assert rc == 0 and "190 bytes at 0x43" in out
    rc, out = _cli(_f("pe_cert.exe"))
    assert rc == 0 and "known-tail: certificate" in out
    rc, out = _cli("/nonexistent-file")
    assert rc == 2
    rc, out = _cli(__file__)           # 测试自身=非三格式容器
    assert rc == 2
    trunc = _f("png_tail.png")
    data = open(trunc, "rb").read()[:30]
    p = os.path.join("/tmp", "trunc_test.png")
    open(p, "wb").write(data)
    rc, out = _cli(p)
    assert rc == 3 and "no-iend" in out


def test_render_incompleteness_present():
    res = t.detect_tail(_read("png_clean.png"))
    out = t.render(res)
    assert "incompleteness" in out and "R77" in out
