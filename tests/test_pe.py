#!/usr/bin/env python3
# binowl PE 回归测试套件 — 2026-11-07 落地（防退化锚点：minipe.exe）
# 期望值 = make_minipe.py 构造参数（2026-11-07 基线 B 三方验证 PASS）
# 2026-11-12 白银#1：+Rich 头断言（期望值 = pefile 源码级+手动 dump 双重定标）
# 2026-11-13 白银#2：+导出表断言（期望值 = make_minidll.py 构造参数，objdump 三方全等 PASS）
import os
HERE = os.path.dirname(os.path.abspath(__file__))          # tests/
REPO = os.path.dirname(HERE)                               # repo root

import re
import subprocess
import sys

import pytest

sys.path.insert(0, REPO)
from conftest import SKIP_BIN_LS, SKIP_CLI, has_sample
from binowl.pe import parse  # noqa: E402

MINIPE = os.path.join(HERE, "fixtures", "minipe.exe")
FAKERICH = os.path.join(HERE, "fixtures", "minipe_fakerich.exe")
CLI64 = os.path.join(HERE, "fixtures", "cli-64.exe")
MINIDLL = os.path.join(HERE, "fixtures", "minidll.dll")


@pytest.fixture(scope="module")
def pe():
    return parse(MINIPE)


def test_coff_and_opt_header(pe):
    assert pe["machine"] == "AMD64"
    assert pe["magic"] == 0x20B
    assert pe["entry"] == 0x1000
    assert pe["image_base"] == 0x140000000
    assert pe["subsystem"] == "Console"
    assert pe["size_image"] == 0x3000
    assert pe["size_headers"] == 0x200


def test_section_table(pe):
    secs = {nm: (va, vs, rp, rs) for (va, vs, rp, rs, nm) in pe["sections"]}
    assert set(secs) == {".text", ".idata"}
    assert secs[".text"] == (0x1000, 0x100, 0x400, 0x200)
    assert secs[".idata"] == (0x2000, 0x140, 0x600, 0x200)


def test_import_directory_and_table(pe):
    assert pe["import_dir"] == (0x2000, 0x50)
    assert pe["imports"] == [("KERNEL32.dll", ["ExitProcess"])]


# ---- Rich 头（2026-11-12 白银#1）----

@pytest.fixture(scope="module")
def rich64():
    if not has_sample("cli-64.exe"):
        pytest.skip(SKIP_CLI)
    return parse(CLI64)["rich"]


def test_rich_key_and_offsets(rich64):
    """key 与两锚偏移（pefile 源码级+手动 dump 定标，2026-11-12）"""
    assert rich64["key"] == 0x31A563A3
    assert rich64["dans_off"] == 0x80
    assert rich64["rich_off"] == 0xE8


def test_rich_pair_count_and_first_last(rich64):
    """11 对（修正 11-11 日志'9 对'误读），首对/尾对锚定"""
    assert len(rich64["pairs"]) == 11
    assert rich64["pairs"][0] == (0x00937809, 16)
    assert rich64["pairs"][-1] == (0x01027F14, 1)   # 真实第 11 对，非 Rich^key 尾


def test_rich_all_pairs_full_list(rich64):
    """全 11 对逐项（与 pefile values 配对全等的固化快照）"""
    assert rich64["pairs"] == [
        (0x00937809, 16), (0x01017EA4, 2), (0x00FD7EA4, 4), (0x01057EA4, 19),
        (0x01047EA4, 10), (0x01037EA4, 3), (0x0101784B, 3), (0x00010000, 69),
        (0x01047F14, 1), (0x00FF7F14, 1), (0x01027F14, 1)]


def test_rich_none_for_minipe(pe):
    """负样本：自构造最小 PE 无 Rich → None"""
    assert pe["rich"] is None


def test_rich_fakerich_traps():
    """负样本：stub 区 Rich+key（无 DanS 锚）与 .text 深处 Rich 双陷阱 → None（双向锚定+限界）"""
    assert parse(FAKERICH)["rich"] is None


def test_rich_crosscheck_pefile(rich64):
    """交叉验证：与 pefile values 两两配对逐项全等（pefile 缺失则跳过）"""
    pefile = pytest.importorskip("pefile")
    pv = pefile.PE(CLI64, fast_load=True).parse_rich_header()["values"]
    ppairs = [(pv[i], pv[i + 1]) for i in range(0, len(pv), 2)]
    assert rich64["pairs"] == ppairs


# ============ 2026-11-13 白银#2：导出表 ============

@pytest.fixture(scope="module")
def minidll():
    return parse(MINIDLL)


def test_minidll_dll_chars(minidll):
    """DLL 特征位 IMAGE_FILE_DLL(0x2000) 生效 + 2 节布局"""
    assert minidll["chars"] == "0x2022"
    assert [s[4] for s in minidll["sections"]] == [".text", ".edata"]


def test_minidll_export_dir(minidll):
    """数据目录[0] 指向 .edata 导出表（RVA 0x2000，size 覆盖到名字串末尾 0x7C）"""
    assert minidll["export_dir"] == (0x2000, 0x7C)


def test_minidll_export_summary(minidll):
    """DLL 名 / 序号基址 / 函数总数"""
    ex = minidll["exports"]
    assert (ex["dll"], ex["base"], ex["nfuncs"]) == ("minidll.dll", 1, 4)


def test_minidll_export_full_table(minidll):
    """EAT 全表逐项（含纯序号项 (None, 4, 0x1040)）——期望值 = 构造参数"""
    assert minidll["exports"]["exports"] == [
        ("Add", 1, 0x1010), ("Sub", 2, 0x1020),
        ("Mul", 3, 0x1030), (None, 4, 0x1040)]


def test_minidll_ordinal_mapping_trap(minidll):
    """反陷阱：名字表字母序 [Add,Mul,Sub] ≠ EAT 序 [Add,Sub,Mul]——
    Mul 须映射 ord3@0x1030、Sub 须映射 ord2@0x1020（经 AddressOfNameOrdinals 换算）"""
    nm = {e[0]: (e[1], e[2]) for e in minidll["exports"]["exports"] if e[0]}
    assert nm == {"Add": (1, 0x1010), "Sub": (2, 0x1020), "Mul": (3, 0x1030)}


def test_minidll_ordinal_only(minidll):
    """纯序号导出：不在名字表但占据 EAT 槽位，ordinal = Base+idx = 4"""
    assert (None, 4, 0x1040) in minidll["exports"]["exports"]


def test_export_none_for_minipe(pe):
    """负样本：ExportDir RVA=0 → None，不崩溃"""
    assert pe["exports"] is None
    assert pe["export_dir"] == (0, 0)


@pytest.mark.skipif(not has_sample("cli-64.exe"), reason=SKIP_CLI)
def test_export_none_for_cli64():
    """负样本：真实 EXE（cli-64.exe）无导出表 → None"""
    r = parse(CLI64)
    assert r["exports"] is None


def test_minidll_crosscheck_objdump(minidll):
    r"""交叉验证：EAT 逐项 + 名字→ordinal 映射 vs objdump -p 全等
    （锚点唯一化+列宽 \s+，2026-11-13 验证脚本三板斧 R25–R27）"""
    out = subprocess.run(["objdump", "-p", MINIDLL], capture_output=True,
                         text=True, check=True).stdout
    eat_part = out.split("Export Address Table -- Ordinal Base")[1] \
                 .split("[Ordinal/Name Pointer] Table")[0]
    name_part = out.split("[Ordinal/Name Pointer] Table")[1]
    rk_eat = {e[1]: e[2] for e in minidll["exports"]["exports"]}
    rk_named = {e[0]: e[1] for e in minidll["exports"]["exports"] if e[0]}
    # EAT 逐项：RVA 打印宽度随 objdump 版本不同（2.38 = 4 位裸值 1010 / 2.44 =
    # 8 位零填充 00001010）——2026-11-22 O3 首次 CI 实测抓出（run #2/#3），
    # 正则弹性化双版本兼容（R54）
    obj_eat = {int(m.group(1)): int(m.group(2), 16)
               for m in re.finditer(r"\[\s*\d+\] \+base\[\s*(\d+)\]\s+([0-9a-f]+)\s+Export RVA", eat_part)}
    assert obj_eat == rk_eat
    # name→ordinal 映射：行格式随版本分叉（R54，run #5–#7 抓出）：
    #   ≥2.43: [   0] +base[   1]  0000 Add —— 带 ordinal+hint，全量对拍
    #   2.38 : [   0] Add                   —— 无 ordinal 数据源，降级为名字集对拍
    obj_named = {}
    for m in re.finditer(r"\[\s*\d+\]\s*\+base\[\s*(\d+)\]\s+[0-9a-f]+\s+(\w+)", name_part):
        obj_named[m.group(2)] = int(m.group(1))
    if obj_named:
        assert obj_named == rk_named, (obj_named, rk_named)
    else:
        names = set(re.findall(r"\[\s*\d+\]\s+(\w+)", name_part))
        assert names == set(rk_named), (names, set(rk_named))


def test_lying_section_rawsize_import_oob(tmp_path):
    """2026-12-19 真实样本校准钉测试（dataset-packed-pe MEW 形态手工复刻——真实样本不进分发集）：
    壳压缩后节表 rawsize 声明远超实际文件，import 目录 RVA 换算落文件末尾/之外——
    修复前 while 循环 data[off:off+20]=b"" ≠ 20 零字节 → 越界 unpack 抛异常拖垮
    entropy/map 全链（rc=3）；修复后边界检查 → imports=[] 安全降级。"""
    import struct
    import make_packer_samples as mk
    p = tmp_path / "lying_rawsize.exe"
    mk.build([".text"], str(p))
    buf = bytearray(open(p, "rb").read())
    struct.pack_into("<I", buf, 0x148 + 16, 0x100000)      # 节表 rawsize 撒谎（实际 0x800）
    struct.pack_into("<II", buf, 0xC8 + 8, 0x2000, 0x14)   # DataDirs[1] rva=0x2000 → raw 0x1400 越界
    p2 = tmp_path / "lying_rawsize_patched.exe"
    open(p2, "wb").write(bytes(buf))
    r = parse(str(p2))                                       # 修复前此处 struct.error
    assert r["imports"] == []                                 # 安全降级：空导入而非崩溃
    assert r["sections"][0][3] == 0x100000                   # 声明如实保留（不篡改解析值）


def test_cstr_none_and_no_nul_safety():
    """2026-12-19 MEW 校准：cstr(None)/越界/无 NUL 结尾三形态均不抛异常（R70 不可读→声明）。"""
    from binowl.pe import cstr
    assert cstr(b"abc\x00def", None) == ""            # rva 无文件背衬
    assert cstr(b"abc\x00def", 100) == ""             # 越界
    assert cstr(b"abc", 1) == "bc"                    # 无 NUL 结尾→到文件末尾
