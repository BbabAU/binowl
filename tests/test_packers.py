"""M3.4 PE 壳家族节名判据回归（双层判据表 / not-in-known-list 语义 / 负样本矩阵 / CLI 三态）。

自构造家族样本：packer_vmp.exe / packer_themida.exe / packer_enigma.exe / packer_plain.exe
（再生：tests/make_packer_samples.py，minipe 布局同 make_minipe.py）。
UPX verified 通道用真实样本 cli64_upx.exe（M2.1 定标遗产）。
"""
import os

FOLLOWS_MODULE = "packers"  # BMP v1 MP-3④：模块与测试同进退（拆卸 packers 时本文件整体跳过）
import subprocess
import sys

import pytest

from binowl import packers

from conftest import SKIP_CLI, has_sample  # 分发边界自检（11-24 降档巩固纪律：不分发样本必 skipif 且理由明示）

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def _p(name):
    return os.path.join(FIX, name)


def _data(name):
    return open(_p(name), "rb").read()


# ---- A1 正样本检出（自构造 matcher ground truth + UPX 真实样本 verified 通道） ----

def test_vmp_two_sections_hit():
    """packer_vmp.exe：.vmp0+.vmp1 双节命中 → VMProtect（documented 层，≥2 门槛防单节巧合）。"""
    r = packers.detect_packer_family(_data("packer_vmp.exe"))
    assert r["family"] == "VMProtect"
    assert r["criteria_tier"] == "documented"
    assert r["evidence"] == [".vmp0", ".vmp1"]
    assert r["semantic"] == "in-known-list"


def test_themida_single_section_hit():
    """packer_themida.exe：.themida 单节命中（≥1 门槛——节名本身无歧义）。"""
    r = packers.detect_packer_family(_data("packer_themida.exe"))
    assert r["family"] == "Themida" and r["criteria_tier"] == "documented"
    assert r["evidence"] == [".themida"]


def test_enigma_hit():
    """packer_enigma.exe：.enigma1+.enigma2 命中（可分发自构造样本）。"""
    r = packers.detect_packer_family(_data("packer_enigma.exe"))
    assert r["family"] == "Enigma" and r["evidence"] == [".enigma1", ".enigma2"]


@pytest.mark.skipif(not has_sample("cli64_upx.exe"), reason=SKIP_CLI)
def test_upx_verified_channel():
    """cli64_upx.exe：UPX 走 verified 层（真实样本实证等级——M2.1 定标遗产）。"""
    u = packers.detect_packer_family(_data("cli64_upx.exe"))
    assert u["family"] == "UPX" and u["criteria_tier"] == "verified"
    assert u["evidence"] == ["UPX0", "UPX1"]


def test_signature_table_shape():
    """判据表形状：6 家族 / known_families 同源 / verified 恰 1 家（UPX）——证据分层永不混写。"""
    assert len(packers.PACKER_SECTION_SIGS) == 6
    tiers = {t for _, _, _, t in packers.PACKER_SECTION_SIGS}
    assert tiers == {"verified", "documented"}
    assert list(packers.KNOWN_FAMILIES)[0] == "UPX"  # verified 家族表首（确定性序）


# ---- A2 负样本 0 误报（现有 PE fixtures 全集 + 构造普通节名对照） ----

PE_FIXTURES = ["minipe.exe", "minidll.dll", "minipe_fakerich.exe", "minipe32.exe",
               "iat_bound.exe", "iat_hijack.exe", "iat_noilt.exe", "iat32_hijack.exe",
               "packer_plain.exe"] + (["cli-64.exe"] if has_sample("cli-64.exe") else [])


@pytest.mark.parametrize("name", PE_FIXTURES)
def test_no_false_positive(name):
    """普通 PE 全集 family=None + not-in-known-list（.text/.idata/.rsrc 等节名不撞表）。"""
    r = packers.detect_packer_family(_data(name))
    assert r["family"] is None
    assert r["semantic"] == "not-in-known-list"
    assert r["evidence"] == []


# ---- A3 R77 语义断言（黑名单判据必须声明不完备性） ----

def test_not_in_known_list_semantics():
    """未命中输出：known_families 完整 + incompleteness 非空且含「≠」语义——未命中≠未加壳。"""
    r = packers.detect_packer_family(_data("minipe.exe"))
    assert r["known_families"] == ["UPX", "VMProtect", "Themida", "Enigma", "ASPack", "MPRESS"]
    assert r["incompleteness"] and "≠" in r["incompleteness"]
    assert "未加壳" in r["incompleteness"]  # 语义钉死：绝不断言无壳


def test_in_known_list_semantics():
    """命中输出：family + criteria_tier + evidence + semantic 四键齐——判据实证等级随行走。"""
    r = packers.detect_packer_family(_data("packer_vmp.exe"))
    for k in ("family", "criteria_tier", "evidence", "semantic"):
        assert k in r


# ---- A5 CLI 三态（registry 分发通道 + 退出码语义分层 R30） ----

def test_cli_packers_hit_and_miss():
    """`binowl packers`：命中 exit 0 渲染 family；未命中 exit 0 渲染 incompleteness。"""
    out = subprocess.run([sys.executable, "-m", "binowl.cli", "packers",
                          _p("packer_vmp.exe")], capture_output=True, text=True)
    assert out.returncode == 0 and "VMProtect" in out.stdout and "in-known-list" in out.stdout
    out2 = subprocess.run([sys.executable, "-m", "binowl.cli", "packers",
                            _p("minipe.exe")], capture_output=True, text=True)
    assert out2.returncode == 0 and "not-in-known-list" in out2.stdout
    assert "未命中≠未加壳" in out2.stdout


def test_cli_packers_error_paths():
    """ELF 输入 exit 2（PE 专属降级）；不存在 exit 2；MZ 无 PE 头 exit 3。"""
    elf = subprocess.run([sys.executable, "-m", "binowl.cli", "packers",
                          _p("dyn_pie")], capture_output=True, text=True)
    assert elf.returncode == 2 and "非 PE" in elf.stderr
    miss = subprocess.run([sys.executable, "-m", "binowl.cli", "packers",
                           _p("__no_such__")], capture_output=True, text=True)
    assert miss.returncode == 2 and "不存在" in miss.stderr
    bad = os.path.join(HERE, "packer_badpe.exe")
    with open(bad, "wb") as f:
        f.write(b"MZ" + b"\x00" * 62 + b"\x00\x00\x00\x00")  # e_lfanew=0 → 无 PE sig
    try:
        out = subprocess.run([sys.executable, "-m", "binowl.cli", "packers", bad],
                             capture_output=True, text=True)
        assert out.returncode == 3 and "无合法 PE 头" in out.stderr
    finally:
        os.unlink(bad)
