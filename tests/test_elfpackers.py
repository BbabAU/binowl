#!/usr/bin/env python3
# test_elfpackers.py — packers 模块 ELF 结构层回归（2026-12-19 M3.4③，TASK_elfpackers.md）
# 背景：真实恶意 ELF 主流形态是 UPX 加壳（Linux.Encoder.1），packers 此前对 ELF 无判据；
#       fp._elf_shnum 的 ELF32 偏移写错（0x2C=e_phnum）致 i386 加壳样本漏报。
# 布局权威 = upx 源码（src/packhead.cpp 等，见 packers.py 常量注释）；第二权威 = 官方 upx --fileinfo。
# 分发边界：自构造 fixture（官方 upx 5.0.2 产出）常驻；真实样本路径引用 + skipif。
import os
import re
import shutil
import subprocess
import sys

import pytest

from conftest import SKIP_CLI
from binowl import fingerprint as fp
from binowl import html as bhtml
from binowl import mcp as bmcp
from binowl import packers as pk

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
REAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples", "2026-12-19_elfmalware")  # 相对本文件推算；不存在即跳过
UPX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "tools", "upx", "upx-5.0.2-amd64_linux", "upx")  # 相对本文件推算；不存在即跳过


def _d(name, base=FIX):
    with open(os.path.join(base, name), "rb") as fh:
        return fh.read()


def _five(res):
    ph = res["packheader"]
    return (ph["version"], ph["method"], ph["level"], ph["filter"], ph["filter_cto"])


# ---- A1/A2 真实样本：检出 + 字段 + 结构自校验 ----
REAL_CASES = {   # 文件 → (五字段, e_machine, 格式号, 配对原始文件, u_file_size)
    "Encoder1__i386_exe_static.elf": ((13, 2, 9, 0x49, 0x0d), 3, 12,
                                      "Encoder1__i386_exe_static.elf.v1", 278198),
    "Encoder1__x64_exe_static.elf": ((13, 2, 9, 0x49, 0x0b), 62, 22,
                                      "Encoder1__x64_exe_static.elf.v1", 317530),
}


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Encoder1__i386_exe_static.elf")), reason=SKIP_CLI)
@pytest.mark.parametrize("name", sorted(REAL_CASES))
def test_real_encoder_upx_packheader(name):
    five, machine, fmt, orig, ufs = REAL_CASES[name]
    data = _d(name, REAL)
    r = pk.detect_packer_family(data)
    assert r["format"] == "ELF" and r["family"] == "UPX"
    assert r["criteria_tier"] == "verified" and r["semantic"] == "in-known-list"
    assert _five(r) == five                          # 官方 upx --fileinfo 实测同值
    ph = r["packheader"]
    assert ph["format"] == fmt and r["format_matches_machine"] is True
    assert ph["method_name"] == "M_NRV2B_LE32" and ph["format_name"].endswith("i386" if machine == 3 else "AMD64")
    # 结构自校验：校验和 mod 251、位置 EOF-36
    t = ph["offset"]
    assert t == len(data) - 36 and data[t:t + 4] == b"UPX!"
    assert data[t + 31] == sum(data[t + 4:t + 31]) % 251 == ph["header_checksum"]
    # u_file_size 语义：等于配对原始（未加壳）文件大小——.v1 即原始件
    assert ph["u_file_size"] == ufs == len(_d(orig, REAL))
    assert r["l_info"] and r["l_info"]["consistent"] is True     # 头版本 13：l_info 紧随程序头表成立
    assert r["l_info"]["offset"] == {3: 116, 62: 176}[machine]
    assert r["stub_version"] == "3.91"
    # 声明值与已验证语义分列（B 刀后：c_adler 在 v13 真实样本上可凭打包文件复算 → 已验证，移出声明值）
    assert r["declared_not_verified"] == ["u_len", "c_len", "u_adler"]
    assert r["adler_check"]["match"] is True
    assert (ph["u_len"], ph["c_len"]) == {3: (43766, 15702), 62: (55042, 16674)}[machine]


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Encoder1__i386_exe_static.elf")), reason=SKIP_CLI)
def test_real_fp_elf32_upx_miss_fixed():
    """i386 漏报根因 = fp._elf_shnum ELF32 偏移 0x2C（实为 e_phnum）→ 0x30 修正。"""
    assert fp.fingerprint(os.path.join(REAL, "Encoder1__i386_exe_static.elf"))["family"] == "UPX"
    assert fp.fingerprint(os.path.join(REAL, "Encoder1__x64_exe_static.elf"))["packer_version"] == "3.91"


# ---- A3 自构造三件（官方 upx 5.0.2，头版本 14）+ 第二权威对拍 ----
FIX_CASES = {   # 文件 → (五字段, 方法名, stub 版本)
    "fp_upx": ((14, 2, 8, 0x00, 0x00), "M_NRV2B_LE32", "5.02"),
    "fp_upx_static": ((14, 8, 7, 0x49, 0x17), "M_NRV2E_LE32", "5.02"),
    "fp_upx_lzma": ((14, 14, 8, 0x00, 0x00), "M_LZMA", "5.02"),
}


@pytest.mark.parametrize("name", sorted(FIX_CASES))
def test_fixture_upx_packed_elf(name):
    five, meth, stub = FIX_CASES[name]
    data = _d(name)
    r = pk.detect_packer_family(data)
    assert r["family"] == "UPX" and _five(r) == five
    assert r["packheader"]["method_name"] == meth and r["stub_version"] == stub
    assert r["packheader"]["format"] == 22 and r["format_matches_machine"] is True
    assert r["packheader"]["u_file_size"] == len(_d("fp_plain" if name != "fp_upx_static" else "fp_static"))
    assert r["l_info"]["consistent"] is None            # v14：l_info 规则未定标 → 不评估
    assert ">=14" in r["l_info"]["note"]
    assert "known_families" in r                       # HTML/MCP 消费键（命中态曾缺失）


@pytest.mark.skipif(not os.path.exists(UPX), reason="官方 upx 5.0.2 未入库")
@pytest.mark.parametrize("name,base", [(n, FIX) for n in FIX_CASES] + [(n, REAL) for n in REAL_CASES])
def test_cross_validate_with_official_upx(name, base):
    """第二权威：官方 upx --fileinfo「UPX <ver>, method <m>, level <l>, filter 0x<hh>/0x<hh>」逐项相等。"""
    path = os.path.join(base, name)
    out = subprocess.run([UPX, "--fileinfo", path], capture_output=True).stdout
    m = re.search(rb"UPX (\d+), method (\d+), level (\d+), filter 0x([0-9a-f]+)/0x([0-9a-f]+)", out)
    assert m, out
    assert _five(pk.detect_packer_family(open(path, "rb").read())) == (
        int(m[1]), int(m[2]), int(m[3]), int(m[4], 16), int(m[5], 16))


# ---- A4 负样本零误报 ----
@pytest.mark.parametrize("name", ["fp_plain", "fp_static", "fp_stripped", "dyn_ls", "dyn_pie",
                                  "minelf32_i386.elf", "minelf32_arm.elf", "minelf32_arm_be.elf"])
def test_unpacked_elf_no_false_positive(name):
    r = pk.detect_packer_family(_d(name))
    assert r["format"] == "ELF" and r["family"] is None
    # 2026-12-22 起 ELF 的已知家族含入口点层三族（MidgetPack / Pakkero / Ward），未加壳的仍一个都不报
    assert r["semantic"] == "not-in-known-list" and r["known_families"] == list(pk.ELF_KNOWN_FAMILIES)
    assert "未命中≠未加壳" in r["incompleteness"] and "头版本<10 不解析" in r["incompleteness"]


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Wirenet__i386_exe_dyn.elf")), reason=SKIP_CLI)
@pytest.mark.parametrize("name", ["Wirenet__i386_exe_dyn.elf", "MiraiB__arm_exe_static.elf",
                                  "Chapros__x64_so_dyn.elf", "Encoder1__x64_exe_staticfreebsd.elf",
                                  "Encoder1__i386_exe_static.elf.v1", "Encoder1__x64_exe_static.elf.v1"])
def test_real_unpacked_no_false_positive(name):
    r = pk.detect_packer_family(_d(name, REAL))
    assert r["family"] is None and r["semantic"] == "not-in-known-list"


# ---- A5 边界诚实：校验和是真判据；版本/格式越界不解析；非 PE·ELF out-of-scope ----
def _fix_checksum(buf):
    t = len(buf) - 36
    buf[t + 31] = sum(buf[t + 4:t + 31]) % 251
    return bytes(buf)


def test_tampered_header_is_not_a_hit():
    base = bytearray(_d("fp_upx"))
    t = len(base) - 36
    bad = bytearray(base); bad[t + 7] ^= 0x01                # 改 level 不修校验和
    assert pk.detect_packer_family(bytes(bad))["family"] is None
    bad = bytearray(base); bad[t + 5] = 1                    # 格式号改非 ELF 族，校验和修好
    assert pk.detect_packer_family(_fix_checksum(bad))["family"] is None
    bad = bytearray(base); bad[t + 4] = 9                    # 头版本 9（<10，布局未验证）
    r = pk.detect_packer_family(_fix_checksum(bad))
    assert r["family"] is None and "头版本<10 不解析" in r["incompleteness"]
    assert pk.detect_packer_family(bytes(base[:-4]))["family"] is None    # 截断 4 字节 → 头位移


def test_non_pe_elf_out_of_scope_unchanged():
    assert pk.detect_packer_family(b"GIF89a" + b"\x00" * 100)["semantic"] == "out-of-scope"
    assert pk.detect_packer_family(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)["semantic"] == "out-of-scope"
    # MZ 无合法 PE 头 / 截断 MZ：库函数不抛，返回 semantic=unparseable（未做判定，2026-12-19 模糊测试
    # 抓出短 MZ 抛 struct.error 后修）；CLI → exit 3（R30 解析级），见 test_cli_packers_error_paths
    for blob in (b"MZ" + b"\x00" * 60, b"MZ" + b"\x00" * 10):
        r = pk.detect_packer_family(blob)
        assert r["family"] is None and r["semantic"] == "unparseable" and r.get("error")


# ---- A6 入口一致：MCP / CLI 渲染 / HTML ----
def test_mcp_and_cli_consistent():
    data = _d("fp_upx")
    assert bmcp.tool_packers(os.path.join(FIX, "fp_upx")) == pk.detect_packer_family(data)
    text = pk.render(pk.detect_packer_family(data))
    for needle in ("family: UPX", "packheader: version 14", "M_NRV2B_LE32",
                   "declared_not_verified: u_len, c_len, u_adler, c_adler", "in-known-list"):
        assert needle in text
    assert "not-in-known-list" in pk.render(pk.detect_packer_family(_d("fp_plain")))


def test_html_packer_hit_no_crash(tmp_path):
    """12-16 潜伏 bug：命中态缺 known_families → HTML 对任何壳命中样本 KeyError（PE/ELF 皆崩）。"""
    # cli64_upx.exe 是真实样本，不随仓库分发（12-18 边界）：在本机跑全量，别的环境跑能找到的那几个
    names = [n for n in ("fp_upx", "cli64_upx.exe", "packer_vmp.exe")
             if os.path.exists(os.path.join(FIX, n)) or os.path.exists(os.path.join(HERE, n))]
    if not names:
        pytest.skip("可用的 fixture 不在（非本机环境）")
    for name in names:
        src = os.path.join(FIX, name) if os.path.exists(os.path.join(FIX, name)) else os.path.join(HERE, name)
        out = tmp_path / (name + ".html")
        assert bhtml.main([src, "-o", str(out)]) == 0
        s = out.read_text(encoding="utf-8")
        assert "in-known-list" in s and "UPX" in s
        if name == "fp_upx":
            assert "UPX_F_LINUX_ELF64_AMD64" in s and "已独立验证语义" in s and "声明值" in s


# ---- fp 偏移修正的结构断言（ELF32 e_shnum@0x30；e_phnum@0x2C）----
def test_fp_elf_shnum_elf32_offset():
    d = _d("minelf32_i386.elf")                       # 10 节 / 2 段（make_minelf32.py 构造事实）
    assert fp._elf_shnum(d) == 10 and d[0x2C:0x2E] == b"\x02\x00"      # 0x2C 是 e_phnum=2，非 e_shnum
    d64 = _d("dyn_ls")                                                  # ELF64：e_shnum@0x3C（原值即对）
    assert fp._elf_shnum(d64) == pk.struct.unpack_from("<H", d64, 0x3C)[0]


# ---- B 刀（2026-12-19 下午，用户「做吧」）：声明值语义定标 ----
# 语义实证（源码 p_unix.cpp packExtent/unpackExtent + 真实样本计算）：
#   c_adler = 全部块【压缩】字节按文件块序拼接的 adler32（块间无分隔，块可不连续）
#   u_adler = 全部块【解压内容】按同一块序拼接的 adler32
#   头后 4 字节 = overlay_offset（压缩数据起始偏移）
def _orig(name):
    with open(os.path.join(REAL, name), "rb") as fh:
        return fh.read()


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Encoder1__i386_exe_static.elf")), reason=SKIP_CLI)
def test_real_v13_c_adler_recomputed_from_packed_file():
    """v13 两件：仅凭打包文件重算 c_adler == 头值；块平铺量 == 原始文件大小。"""
    for name, nblk in (("Encoder1__i386_exe_static.elf", 4), ("Encoder1__x64_exe_static.elf", 5)):
        r = pk.detect_packer_family(_d(name, REAL))
        ac = r["adler_check"]
        assert ac["match"] is True and ac["blocks_found"] == nblk and ac["tiles"] is True, (name, ac)
        assert ac["recomputed"] == r["packheader"]["c_adler"]
        assert ac["overlay_offset"] == r["l_info"]["offset"] + 12          # overlay_offset == l_info+12（2/2）
        assert "c_adler" not in r["declared_not_verified"]                 # 已复算 → 不再是声明值


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Encoder1__x64_exe_static.elf.v1")), reason=SKIP_CLI)
def test_real_v13_u_adler_over_uncompressed_blocks():
    """u_adler：解压内容按【打包文件里的块序】拼接。块在原始文件中的排布 ≠ 块序：
    i386 恰为文件序 (0,1,2,3)（= 整文件 adler）；x64 为 (0,1,3,2,4)——与程序头吻合
    （LOAD#0=232+260980、LOAD#1=344、段间空隙 932、尾部 55042）。"""
    import zlib
    for packed, orig, layout in (("Encoder1__i386_exe_static.elf", "Encoder1__i386_exe_static.elf.v1", (0, 1, 2, 3)),
                                 ("Encoder1__x64_exe_static.elf", "Encoder1__x64_exe_static.elf.v1", (0, 1, 3, 2, 4))):
        r = pk.detect_packer_family(_d(packed, REAL))
        o = _orig(orig)
        sizes = [b["sz_unc"] for b in r["adler_check"]["blocks"]]
        assert sum(sizes) == len(o) == r["packheader"]["u_file_size"]
        off, pos = 0, {}
        for k in layout:
            pos[k] = off
            off += sizes[k]
        a = 1
        for k in range(len(sizes)):
            a = zlib.adler32(o[pos[k]:pos[k] + sizes[k]], a)
        assert a == r["packheader"]["u_adler"], (packed, hex(a))


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Encoder1__i386_exe_static.elf")), reason=SKIP_CLI)
def test_real_v13_tampered_block_breaks_c_adler():
    """防篡改价值：改动主块压缩数据 1 字节（头不动）→ c_adler 复算 MISMATCH，头部校验和仍通过。"""
    d = bytearray(_d("Encoder1__i386_exe_static.elf", REAL))
    blocks = pk.detect_packer_family(bytes(d))["adler_check"]["blocks"]
    main = max(blocks, key=lambda b: b["sz_unc"])
    d[main["offset"] + 12 + 5] ^= 0xFF
    r = pk.detect_packer_family(bytes(d))
    assert r["family"] == "UPX"                          # 结构判据（魔数/校验和）仍命中
    assert r["adler_check"]["match"] is False and "c_adler" in r["declared_not_verified"]


@pytest.mark.parametrize("name", ["fp_upx", "fp_upx_static", "fp_upx_lzma"])
def test_v14_adler_not_recomputed_is_explicit(name):
    """v14（upx 5.x）：主块未定位 → match=None、c_adler 留在声明值、overlay_offset ≠ l_info+12，不冒充。"""
    r = pk.detect_packer_family(_d(name))
    ac = r["adler_check"]
    assert ac["match"] is None and ac["recomputed"] is None and "v14" in ac["note"]
    assert "c_adler" in r["declared_not_verified"]
    assert ac["overlay_offset"] != r["l_info"]["offset"] + 12
    assert r["packheader"]["u_len"] == r["packheader"]["u_file_size"]   # v14：头记总量（3/3）


# ---- MCP 声明同步（2026-12-19 审计裁决 ②条件）：info/map 载荷携带壳判据的结论边界 ----
def _codes(res):
    return [l["code"] for l in res["limitations"]]


def test_mcp_limitations_sync_with_elf_packer_layer():
    """命中 → packer-hit（含复算状态）；未命中 → not-in-known-list（≠未加壳）；map 同步。"""
    hit = bmcp.tool_info(os.path.join(FIX, "fp_upx"))
    ph = next(l for l in hit["limitations"] if l["code"] == "packer-hit")
    assert "not evaluated" in ph["detail"] and "binowl_packers" in ph["detail"]
    assert _codes(bmcp.tool_map(os.path.join(FIX, "fp_upx"))).count("packer-hit") == 1
    miss = bmcp.tool_info(os.path.join(FIX, "fp_plain"))
    nk = next(l for l in miss["limitations"] if l["code"] == "not-in-known-list")
    assert "is not 'not packed'" in nk["detail"]
    pe = bmcp.tool_info(os.path.join(FIX, "minipe.exe"))          # PE 载荷不受影响
    assert "packer-hit" not in _codes(pe) and "not-in-known-list" not in _codes(pe)


@pytest.mark.skipif(not os.path.exists(os.path.join(REAL, "Encoder1__i386_exe_static.elf")), reason=SKIP_CLI)
def test_mcp_limitations_report_adler_status_on_real_sample():
    ph = next(l for l in bmcp.tool_info(os.path.join(REAL, "Encoder1__i386_exe_static.elf"))["limitations"]
              if l["code"] == "packer-hit")
    assert "c_adler recompute: MATCH" in ph["detail"]


def test_version_is_0_3_0():
    import binowl
    assert binowl.__version__ == "0.3.0"
