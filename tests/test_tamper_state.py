"""UPX 篡改态标记（TASK_calibration_b3.md 的 R3，选做，2026-12-19）。

要求只有两条，依据只用已有的校验值复算，不新增判据：
  R3.1 官方工具加壳、未改动的样本不得标「已修改」；改动主块 1 字节的样本必须标出。
  R3.2 与 DiE 的「UPX [modified]」口径对照但不照搬（对照结果记在任务卡里，不进代码）。
结果是一个 tamper 字段：intact（复算相符）/ modified（复算不符）/ unknown（本文件上无法复算）。
PE 这一侧自 2026-12-24（队列批次 D，upx 5.0.2 源码定标，TASK_upx_pe_adler.md）起同样复算；
「节起点先跟一段再接压缩流」的形态只按源码规则实现，没有真实样本实证。
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
from binowl import packers as P  # noqa: E402
import bench_score as bs  # noqa: E402

SAMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples")  # 相对本文件推算；不存在即跳过
REAL = os.path.join(SAMP, "2026-12-19_elfmalware")
FIX = os.path.join(HERE, "fixtures")


def _need(p):
    if not os.path.exists(p):
        pytest.skip("样本不在（非本机环境）")


def test_untouched_official_packing_is_intact_and_one_changed_byte_is_modified():
    """官方 upx 加壳的真实 ELF：未改动 → intact；主块压缩数据改 1 字节（头不动）→ modified。"""
    p = os.path.join(REAL, "Encoder1__i386_exe_static.elf")
    _need(p)
    d = bytearray(open(p, "rb").read())
    r = P.detect_packer_family(bytes(d))
    assert r["family"] == "UPX" and r["tamper"]["state"] == "intact"
    main = max(r["adler_check"]["blocks"], key=lambda b: b["sz_unc"])
    d[main["offset"] + 12 + 5] ^= 0xFF
    r2 = P.detect_packer_family(bytes(d))
    assert r2["family"] == "UPX" and r2["tamper"]["state"] == "modified"   # 结构判据仍命中，但标出被改
    assert "tamper: modified" in P.render(r2)


def test_unrecomputable_header_version_says_unknown_not_intact():
    """upx 5.x（头版本 14）的自构造样本：主块未定位、无法复算 → 必须是 unknown，不能冒充 intact。"""
    p = os.path.join(FIX, "fp_upx")
    _need(p)
    r = P.detect_packer_family(open(p, "rb").read())
    assert r["family"] == "UPX" and r["tamper"]["state"] == "unknown"


def test_pe_untouched_is_intact_even_with_names_erased():
    """PE 侧抹掉节名、清零入口点字节，逼它走头部结构这一层：校验值复算照常给出 intact（队列批次 D）。"""
    p = os.path.join(FIX, "cli64_upx.exe")
    _need(p)
    d = bytearray(bs.ablate_section_names(open(p, "rb").read()))
    ep = P._pe_entry_offset(bytes(d))
    d[ep:ep + 96] = b"\x00" * 96
    r = P.detect_packer_family(bytes(d))
    assert r["family"] == "UPX" and r["packheader"]["format"] == 36
    assert r["tamper"]["state"] == "intact" and r["adler_check"]["match"] is True
    txt = P.render(r)
    assert "tamper: intact" in txt and "evidence: 头部结构命中" in txt


def test_pe_official_packings_are_intact_and_stream_starts_at_section_data():
    """两个真实 PE 样本（cli64_upx.exe 头版本 13 带 ctok 过滤器；upx502_pe32.exe 官方 5.0.2 打包）：
    未改动 → intact，且压缩流起点 = 节数据区起点（pefile.cpp pack0 的节布局）。"""
    for name in ("cli64_upx.exe", "upx502_pe32.exe"):
        p = os.path.join(FIX, name)
        _need(p)
        d = open(p, "rb").read()
        r = P.detect_packer_family(d)
        assert r["family"] == "UPX" and r["tamper"]["state"] == "intact", name
        ac = r["adler_check"]
        assert ac["match"] is True and ac["form"].startswith("节数据区起点"), name
        assert ac["stream_offset"] == [x for x in P._pe_section_rows(d) if x[2] >= 64][0][3], name


def test_pe_one_changed_byte_in_stream_is_modified():
    """压缩流内翻 1 字节（头部不动）→ modified；结构判据仍命中。两个样本各验一次。"""
    for name in ("cli64_upx.exe", "upx502_pe32.exe"):
        p = os.path.join(FIX, name)
        _need(p)
        d = bytearray(open(p, "rb").read())
        s = P.detect_packer_family(bytes(d))["adler_check"]["stream_offset"]
        d[s + 7] ^= 0xFF
        r2 = P.detect_packer_family(bytes(d))
        assert r2["family"] == "UPX" and r2["tamper"]["state"] == "modified", name
        assert r2["adler_check"]["match"] is False and "tamper: modified" in P.render(r2), name


def test_pe_stream_that_fits_nowhere_says_unknown():
    """声称的压缩流放不进任何节数据区 → 无法复算 → unknown，不冒充 intact / modified。"""
    p = os.path.join(FIX, "cli64_upx.exe")
    _need(p)
    d = bytearray(open(p, "rb").read())
    t = P.upx_pe_packheader(bytes(d))["packheader"]["offset"]
    d[t + 20:t + 24] = (len(d) - 700).to_bytes(4, "little")     # c_len 大于任何节数据区
    d[t + 31] = sum(d[t + 4:t + 31]) % 251                      # 重算头部校验和，头部自身仍自洽
    r = P.detect_packer_family(bytes(d))
    assert r["family"] == "UPX" and r["tamper"]["state"] == "unknown", r
    assert r["adler_check"]["match"] is None


def test_cli_evidence_names_the_layer_that_matched():
    """输出的证据要写明是哪一层命中的（此前入口点 / 节表结构命中也被标成「节名命中」）。"""
    p = os.path.join(FIX, "minipe32.exe")
    _need(p)
    d = bytearray(bs.ablate_section_names(open(p, "rb").read()))
    ep = P._pe_entry_offset(bytes(d))
    d[ep:ep + 32] = bytes.fromhex("e84b0100005389e3538b73088b7b10fcb2808a0646880747bb0200000000d275")
    r = P.detect_packer_family(bytes(d))
    assert r["family"] == "Themida" and "evidence: 入口点字节命中" in P.render(r)
