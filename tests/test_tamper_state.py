"""UPX 篡改态标记（TASK_calibration_b3.md 的 R3，选做，2026-12-19）。

要求只有两条，依据只用已有的校验值复算，不新增判据：
  R3.1 官方工具加壳、未改动的样本不得标「已修改」；改动主块 1 字节的样本必须标出。
  R3.2 与 DiE 的「UPX [modified]」口径对照但不照搬（对照结果记在任务卡里，不进代码）。
结果是一个 tamper 字段：intact（复算相符）/ modified（复算不符）/ unknown（本文件上无法复算）。
PE 这一侧如实写 unknown：PE 的校验值复算尚未实现。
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


def test_pe_says_unknown_and_explains_why():
    """PE 侧没有实现校验值复算 → unknown，并写明原因。抹掉节名、清零入口点字节，逼它走头部结构这一层。"""
    p = os.path.join(FIX, "cli64_upx.exe")
    _need(p)
    d = bytearray(bs.ablate_section_names(open(p, "rb").read()))
    ep = P._pe_entry_offset(bytes(d))
    d[ep:ep + 96] = b"\x00" * 96
    r = P.detect_packer_family(bytes(d))
    assert r["family"] == "UPX" and r["packheader"]["format"] == 36
    assert r["tamper"]["state"] == "unknown" and "未实现" in r["tamper"]["basis"]
    txt = P.render(r)
    assert "tamper: unknown" in txt and "evidence: 头部结构命中" in txt


def test_cli_evidence_names_the_layer_that_matched():
    """输出的证据要写明是哪一层命中的（此前入口点 / 节表结构命中也被标成「节名命中」）。"""
    p = os.path.join(FIX, "minipe32.exe")
    _need(p)
    d = bytearray(bs.ablate_section_names(open(p, "rb").read()))
    ep = P._pe_entry_offset(bytes(d))
    d[ep:ep + 32] = bytes.fromhex("e84b0100005389e3538b73088b7b10fcb2808a0646880747bb0200000000d275")
    r = P.detect_packer_family(bytes(d))
    assert r["family"] == "Themida" and "evidence: 入口点字节命中" in P.render(r)
