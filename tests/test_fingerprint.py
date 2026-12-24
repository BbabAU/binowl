"""test_fingerprint.py — M2.1 净室指纹回归（2026-11-16）

断言来源：tests/fixtures/m2_manifest.json（build_samples.py 构造时刻权威锁定）
+ 专项锚点（UPX 副作用降级 / fakerich 陷阱 / elf.parse 无节表修复回归）。
"""
import json
import os

FOLLOWS_MODULE = "fingerprint"  # BMP v1 MP-3④：模块与测试同进退（拆卸 fingerprint 时本文件整体跳过）
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(ROOT, "tests", "fixtures")
sys.path.insert(0, ROOT)

from conftest import SKIP_CLI, has_sample
from binowl import elf, fingerprint  # noqa: E402

MAN = json.load(open(os.path.join(HERE, "m2_manifest.json")))
BY = {s["name"]: s for s in MAN["samples"]}


def _fp(name):
    return fingerprint.fingerprint(os.path.join(FIX, name))


# ---- 参数化：样本三元组全量对拍（F2+F3 固化） ----
# 分发边界：不可再生产物（bin_ls/cli-64/cli64_upx）本地全测，公开克隆环境自动剔除
# 域过滤（M3.5③ 2026-12-23）：fingerprint 域=ELF/PE 样本（kind 以 elf 开头或 == pe）；
# manifest 内容器/常量样本（crypto_sig.blob 等）不在指纹判据域，不做三元组对拍——
# 它们的域内对拍在 test_cryptolib.py（判据与 fixture 一致性）。
@pytest.mark.parametrize("s", [m for m in MAN["samples"]
                               if has_sample(m["name"])
                               and (m["kind"].startswith("elf") or m["kind"] == "pe")],
                         ids=[s["name"] for s in MAN["samples"]
                              if has_sample(s["name"])
                              and (s["kind"].startswith("elf") or s["kind"] == "pe")])
def test_manifest_triplet(s):
    got = _fp(s["name"])
    exp = s["expect"]
    assert got["family"] == exp["family"]
    assert got["packer_version"] == exp["packer_version"]
    assert got["compiler"] == exp["compiler"]
    assert got["stripped"] == exp["stripped"]


# ---- 专项锚点 ----
def test_upx_elf_version_extraction():
    """UPX-ELF 版本 5.02 ↔ upx 5.0.2（$Id 串提取）"""
    fp = _fp("fp_upx")
    assert fp["family"] == "UPX" and fp["packer_version"] == "5.02"
    assert any("e_shnum==0" in e for e in fp["evidence"])


def test_upx_side_effect_honest_degrade():
    """UPX 副作用：节表消失 → compiler/stripped 双 None（诚实降级，不猜）"""
    for n in ("fp_upx", "fp_upx_static"):
        fp = _fp(n)
        assert fp["compiler"] is None and fp["stripped"] is None


@pytest.mark.skipif(not has_sample("cli-64.exe"), reason=SKIP_CLI)
def test_upx_pe_rich_survives():
    """UPX 保留 DOS stub → Rich 跨壳幸存（cli64_upx vs cli-64 全等 11 对）。
    期望表演进：M2.2（2026-11-17）MSVC(Rich) → MSVC(modern, b30729)；
    O1 权威精化（2026-12-05）b30729 → b32420——顶层 b 从 implib 误导值
    （0x93=Implib900，VS2008 SP1 导入库）修正为编译器条目
    （0x105=Utc1900_CPP count=19，b32420）。"""
    assert _fp("cli64_upx.exe")["compiler"] == "MSVC(modern, b32532)"
    assert _fp("cli-64.exe")["compiler"] == "MSVC(modern, b32532)"


@pytest.mark.skipif(not has_sample("cli-64.exe"), reason=SKIP_CLI)
def test_decode_rich_compiler_structure():
    """M2.2 F1：结构解码 11 对 → (prodid, build, count) 与 parse_rich_header 同源一致"""
    import struct
    from binowl import pe, fingerprint
    d = open(os.path.join(FIX, "cli-64.exe"), "rb").read()
    e = struct.unpack_from("<I", d, 0x3C)[0]
    rich = pe.parse_rich_header(d, e)
    fam, comp, entries = fingerprint.decode_rich_compiler(rich["pairs"])
    assert fam == "msvc_modern" and comp == "MSVC(modern, b32532)"
    assert len(entries) == 11
    e0 = entries[0]
    assert (e0["prodid"], e0["build"], e0["count"]) == (0x93, 30729, 16)
    assert sum(x["count"] for x in entries) > 100  # Import0×69 在内


@pytest.mark.skipif(not has_sample("cli-64.exe"), reason=SKIP_CLI)
def test_rich_prodid_authority():
    """O1 关单对拍（2026-12-05）：cli-64 11 对 comp.id 全部命中 msobj140
    CodeView PRODID 权威枚举，关键命名逐对锁定（R16：常量表对拍才可用）。"""
    import struct
    from binowl import pe, fingerprint
    d = open(os.path.join(FIX, "cli-64.exe"), "rb").read()
    rich = pe.parse_rich_header(d, struct.unpack_from("<I", d, 0x3C)[0])
    _fam, _comp, entries = fingerprint.decode_rich_compiler(rich["pairs"])
    # 11 对无一脱表（诚实降级仅对表外新值开放）
    assert all(e["name"] is not None for e in entries)
    # 关键命名锚点（微软 prodids.h 枚举值，提取证据 artifacts/2026-12-05/O1_msobj/）
    by_pid = {(e["prodid"], e["build"]): e for e in entries}
    assert by_pid[(0x93, 30729)]["name"] == "Implib900"       # VS2008 SP1 导入库
    assert by_pid[(0x93, 30729)]["role"] == "implib"
    assert by_pid[(0x105, 32420)]["name"] == "Utc1900_CPP"    # VS2015+ 系编译器（count=19 主力）
    assert by_pid[(0x105, 32420)]["role"] == "compiler"
    assert by_pid[(0x104, 32420)]["name"] == "Utc1900_C"
    assert by_pid[(0x102, 32532)]["name"] == "Linker1400"
    assert by_pid[(0xFF, 32532)]["name"] == "Cvtres1400"
    assert by_pid[(1, 0)]["name"] == "Import0"                # Import0×count69
    # 表外新值诚实降级：name/role 双 None
    _f2, _c2, ents2 = fingerprint.decode_rich_compiler([(0x9999 << 16 | 5, 1)])
    assert ents2[0]["name"] is None and ents2[0]["role"] is None


def test_decode_rich_compiler_legacy_and_unknown():
    """M2.2 F2 分支：legacy 表内旧时代条目 → msvc_legacy；空/野值 → unknown"""
    fam, comp, _ = fingerprint.decode_rich_compiler([(11 << 16 | 1234, 5)])
    assert fam == "msvc_legacy" and "legacy" in comp
    fam2, comp2, _ = fingerprint.decode_rich_compiler([(0xF000 << 16 | 9, 1)])
    assert fam2 == "unknown" and comp2 is None


def test_rich_vs2012_update3_legacy_not_unknown():
    """2026-12-19 真实样本钉测试（theZoo CryptoLocker 形态手工复刻——真实样本不进分发集）：
    VS2012 Update 3 的 build=60610=0xECC2 >0x8000，旧 legacy 门 build<0x8000 误判 unknown；
    修正后 prodid≤216 即 legacy，compiler 串由 linker 条目锚定本次构建。"""
    pairs = [(0x84 << 16 | 30729, 1), (0x83 << 16 | 30729, 1),   # VS2008 SP1 系
             (0x95 << 16 | 30729, 3), (0x01 << 16 | 0, 316),
             (0x93 << 16 | 30729, 33),
             (0xD3 << 16 | 60610, 67), (0xC9 << 16 | 60610, 1),   # VS2012 U3 系
             (0x97 << 16 | 0, 1), (0xCC << 16 | 60610, 1)]        # Linker1100
    fam, comp, entries = fingerprint.decode_rich_compiler(pairs)
    assert fam == "msvc_legacy"
    assert comp == "MSVC(legacy, b60610)"  # linker 条目锚本次构建（VS2012 U3 链接器）
    roles = [e["role"] for e in entries if e["name"] == "Utc1700_LTCG_CPP"]
    assert roles == ["compiler"]  # legacy 分支 compiler 角色条目可见（不再被 None 拼接掩盖）


def test_rich_vs2017_modern_not_unknown():
    """2026-12-19 真实样本钉测试（theZoo ElectroRAT 形态手工复刻）：
    VS2017 时代 build 26213/28427/28612 全 <0x7000，旧 modern 门 build≥0x7000 误伤
    VS2015/VS2017 全系为 unknown；修正后 prodid∈[0xFD,0x10E] 即 modern。
    三段 build 并存（CRT 静态库多代并入）——顶层 b 必须锚 linker 条目（本次构建）。"""
    pairs = [(0x103 << 16 | 26213, 10), (0x105 << 16 | 26213, 140),  # Masm1400/Utc1900_CPP
             (0x104 << 16 | 26213, 18), (0x105 << 16 | 28427, 37),
             (0x104 << 16 | 28427, 17), (0x103 << 16 | 28427, 17),
             (0x101 << 16 | 26213, 5), (0x01 << 16 | 0, 97),
             (0x109 << 16 | 28612, 2), (0xFF << 16 | 28612, 1),       # Cvtres1400
             (0x97 << 16 | 0, 1), (0x102 << 16 | 28612, 1)]         # Linker1400
    fam, comp, entries = fingerprint.decode_rich_compiler(pairs)
    assert fam == "msvc_modern"
    assert comp == "MSVC(modern, b28612)"  # 唯一 linker 条目 build=28612（count 最大的 Utc1900_CPP b26213=140 是 CRT 时代，不得上顶层）
    assert entries[8]["name"] == "Utc1900_LTCG_CPP" and entries[8]["role"] == "compiler"


def test_fakerich_trap():
    """伪 Rich 负样本（有 Rich^key 字节无 DanS 锚）不得误报 MSVC"""
    fp = _fp("minipe_fakerich.exe")
    assert fp["family"] is None and fp["compiler"] is None


def test_binls_no_comment_trap():
    """dyn_ls 经 objcopy -R .comment（复刻发行版构建）——单特征缺失 ≠ 加壳，family 仍 None"""
    fp = _fp("dyn_ls")
    assert fp["family"] is None and fp["compiler"] is None and fp["stripped"] is True


def test_strip_keeps_comment():
    """strip 保留 .comment（fp_stripped 实测锚点）"""
    fp = _fp("fp_stripped")
    assert fp["compiler"] == BY["fp_stripped"]["expect"]["compiler"]
    assert fp["stripped"] is True


def test_elf_parse_zero_shnum_regression():
    """M1 缺口修复回归：无节表 ELF（UPX）不再 IndexError，sections 置空"""
    r = elf.parse(os.path.join(FIX, "fp_upx"))
    assert r["sections"] == [] and r["symbols"]["symtab"] is None


def test_cli_fp_subcommand():
    """CLI `binowl fp` 3 正样本 exit 0 + 非法输入 exit 码分层（R30）"""
    for n in ("fp_upx", "fp_upx_static", "cli64_upx.exe"):
        if not has_sample(n):
            continue  # cli64_upx.exe provenance audit pending M2.5d (CHARTER #4)
        r = subprocess.run([sys.executable, "-m", "binowl.cli", "fp", os.path.join(FIX, n)],
                           capture_output=True, text=True, cwd=ROOT)
        assert r.returncode == 0, r.stderr
        assert "fingerprint: UPX" in r.stdout
    r = subprocess.run([sys.executable, "-m", "binowl.cli", "fp", "/nonexistent"],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 2
