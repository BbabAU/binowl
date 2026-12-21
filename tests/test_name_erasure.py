"""节名被抹掉之后还认不认得出（TASK_calibration_b3.md 的 R1，2026-12-19）。

背景：第二批之后留出集里节名抹掉只认得 21/28，认不出的 7 个 = NSPack ×2、Themida ×2、Enigma ×2、UPX 遗留 ×1。
这一批给它们补「不看节名」的判据，每条的依据都来自真实开发样本：
  Themida  — 入口点前 32 字节在 4 个开发样本里完全一致 → 入口点字节判据。
  Enigma   — 入口点字节不一致，但节表末两节的形态在 5 个开发样本里完全一致 → 节表结构判据。
  NSPack   — 入口点处是数据；但恰好两节、属性相同、入口点在首节起 0x1B 处（5 个开发样本一致）→ 节表结构判据。
  UPX      — 头部区末尾的 PackHeader（魔数 + 带校验的头）→ 既不看节名也不看入口点字节的结构判据。
留出集 v4 里对应的样本在判据写入之前封存（见 TASK_calibration_b3.md / HANDOFF 并发协调条），这里不读它们。
"""
import glob
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
from binowl import packers as P  # noqa: E402
import bench_score as bs  # noqa: E402

SAMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples")  # 相对本文件推算；不存在即跳过
PP = os.path.join(SAMP, "2026-12-19_packedpe")
DEV = os.path.join(SAMP, "2026-12-19_newfam_dev")


def _need(*ps):
    for p in ps:
        if not os.path.exists(p):
            pytest.skip("开发样本目录不在（非本机环境）")


def _erased(p):
    """读开发样本并抹掉节名——只用于开发样本，不用于留出集。"""
    return bs.ablate_section_names(open(p, "rb").read())


def test_themida_recognised_after_erasing_names():
    fs = glob.glob(os.path.join(PP, "Themida__*.exe")) + glob.glob(os.path.join(DEV, "Themida_2__*.exe"))
    if not fs:
        pytest.skip("开发样本目录不在（非本机环境）")   # _need(*[]) 什么都不查——空列表时必须显式跳过（12-22 推送前模拟抓到）
    assert len(fs) >= 4
    for p in fs:
        r = P.detect_packer_family(_erased(p))
        assert r["family"] == "Themida", os.path.basename(p)
        assert r["evidence"][0].startswith("EP stub pattern")


def test_enigma_recognised_after_erasing_names():
    fs = glob.glob(os.path.join(PP, "Enigma_Virtual_Box__*.exe")) + glob.glob(os.path.join(DEV, "Enigma_2__*.exe"))
    if not fs:
        pytest.skip("开发样本目录不在（非本机环境）")
    assert len(fs) >= 5
    for p in fs:
        r = P.detect_packer_family(_erased(p))
        assert r["family"] == "Enigma", os.path.basename(p)
        assert "section structure" in r["evidence"][0] and r["struct_samples"] >= 5


def test_nspack_recognised_after_erasing_names():
    fs = glob.glob(os.path.join(DEV, "NSPack__*.exe")) + glob.glob(os.path.join(DEV, "NSPack_2__*.exe"))
    if not fs:
        pytest.skip("开发样本目录不在（非本机环境）")
    assert len(fs) >= 5
    for p in fs:
        r = P.detect_packer_family(_erased(p))
        assert r["family"] == "NSPack", os.path.basename(p)
        assert "nspack_two_sections" in r["evidence"][0]


def _dev_upx_pes():
    # 只依赖仓库内文件：fixtures/upx502_pe32.exe（官方 upx 5.0.2 打包的 packer_plain.exe，1536 字节，
    # UPX_F_W64PE_AMD64）+ 开发机上留出集外的样本副本。不再读 /tmp 探针——CI #29 的教训：
    # 模拟环境因 /tmp 残留而失真，测试对仓库之外文件的可得性必须可预期。
    fs = glob.glob(os.path.join(PP, "UPX__*.exe")) + [os.path.join(HERE, "fixtures", "upx502_pe32.exe")]
    return [p for p in fs if os.path.isfile(p)]


def test_upx_header_layer_needs_neither_names_nor_entry_bytes():
    """把节名抹掉、再把入口点处的 96 个字节清零——节名判据和入口点判据都失效，仍要凭头部结构认出 UPX。"""
    fs = _dev_upx_pes()
    if not fs:
        pytest.skip("UPX 加壳样本不在（非本机环境；cli64_upx.exe 不随仓库分发）")
    without_header = []
    for p in fs:
        d = bytearray(_erased(p))
        if P.upx_pe_packheader(bytes(d)) is None:
            # 老版本 upx 件可能根本没有 PackHeader（folrep：全文没有 "UPX!"）——这一层管不了它，
            # 如实记下；它在节名原样时仍必须认得出
            without_header.append(os.path.basename(p))
            assert P.detect_packer_family(open(p, "rb").read())["family"] == "UPX"
            continue
        ep = P._pe_entry_offset(bytes(d))
        if ep is not None:
            d[ep:ep + 96] = b"\x00" * 96
        r = P.detect_packer_family(bytes(d))
        assert r["family"] == "UPX", os.path.basename(p)
        assert r["packheader"]["format"] in (9, 36) and r["packheader"]["version"] >= 10
    # ≥4 是入表时的证据标准（真实样本个数）；测试本身只要求至少一个可跑的加壳样本
    assert len(fs) - len(without_header) >= 1, without_header


def test_upx_header_layer_rejects_damaged_header():
    fs = _dev_upx_pes()
    if not fs:
        pytest.skip("UPX 加壳样本不在（非本机环境；cli64_upx.exe 不随仓库分发）——CI #29 抓到的漏修护栏")
    d = bytearray(open(fs[0], "rb").read())
    t = P.upx_pe_packheader(bytes(d))["packheader"]["offset"]
    d[t + 12] ^= 1                                   # 改头部里一个字节 → 校验不再成立
    assert P.upx_pe_packheader(bytes(d)) is None
    for junk in (b"", b"MZ" + bytes(200), b"\x7fELF" + bytes(200), open(os.path.join(HERE, "minipe32.exe"), "rb").read()):
        assert P.upx_pe_packheader(junk) is None


# ---- 钉测试：自构造形态 ----

def _table(d):
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    n = struct.unpack_from("<H", d, lf + 6)[0]
    off = lf + 24 + struct.unpack_from("<H", d, lf + 20)[0]
    return lf, n, off


def test_pinned_themida_entry_bytes():
    src = os.path.join(HERE, "minipe32.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read()) + bytearray(64)
    ep = P._pe_entry_offset(bytes(d))
    b = bytes.fromhex("e84b0100005389e3538b73088b7b10fcb2808a0646880747bb0200000000d275")
    d[ep:ep + len(b)] = b
    assert P.detect_ep_family(bytes(d))["family"] == "Themida"
    d[ep] ^= 1
    assert P.detect_ep_family(bytes(d)) is None


def test_pinned_enigma_section_structure():
    src = os.path.join(HERE, "minipe.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read())
    lf, n, off = _table(bytes(d))
    assert n >= 2
    a, b = off + (n - 2) * 40, off + (n - 1) * 40
    assert P.detect_section_struct_family(bytes(d)) is None       # 原样不是 Enigma
    struct.pack_into("<II", d, a + 8, 0x1000, struct.unpack_from("<I", d, a + 12)[0])
    struct.pack_into("<I", d, a + 16, 0x1D000)
    struct.pack_into("<I", d, a + 36, 0xE0000040)
    struct.pack_into("<II", d, b + 8, 0x42000, struct.unpack_from("<I", d, b + 12)[0])
    struct.pack_into("<I", d, b + 16, 0x42000)
    struct.pack_into("<I", d, b + 36, 0xE00000E0)
    assert P.detect_section_struct_family(bytes(d))["family"] == "Enigma"
    d[b + 36] ^= 1                                                # 改末节属性 → 不再命中
    assert P.detect_section_struct_family(bytes(d)) is None


def test_pinned_nspack_section_structure():
    src = os.path.join(HERE, "minipe.exe")
    if not os.path.exists(src):
        pytest.skip("不分发样本")
    d = bytearray(open(src, "rb").read())
    lf, n, off = _table(bytes(d))
    struct.pack_into("<H", d, lf + 6, 2)                          # 恰好两节
    for i, va in ((0, 0x1000), (1, 0x2000)):
        a = off + i * 40
        struct.pack_into("<II", d, a + 8, 0x10000, va)
        struct.pack_into("<II", d, a + 16, 0x200, 0x400 + i * 0x200)
        struct.pack_into("<I", d, a + 36, 0xE0000060)
    struct.pack_into("<I", d, lf + 24 + 16, 0x101B)               # 入口点 = 首节虚拟地址 + 0x1B
    assert P.detect_section_struct_family(bytes(d))["family"] == "NSPack"
    struct.pack_into("<I", d, lf + 24 + 16, 0x1020)               # 入口点偏移不对 → 不命中
    assert P.detect_section_struct_family(bytes(d)) is None


def test_cross_version_upx_samples_are_all_recognised():
    """跨版本检验的样本（官方 upx 3.96 / 4.2.4 / 5.0.2 对四种良性输入加壳，tests/bench/xver_check.py 生成）：
    节名原样与抹除后都必须认出是 UPX。"""
    d = os.path.join(SAMP, "2026-12-19_xver")
    if not os.path.isdir(d):
        pytest.skip("跨版本样本目录不在（非本机环境）")
    names = [n for n in sorted(os.listdir(d)) if n.startswith("xver__")]
    assert len(names) == 12
    for n in names:
        raw = open(os.path.join(d, n), "rb").read()
        assert P.detect_packer_family(raw)["family"] == "UPX", n
        assert P.detect_packer_family(bs.ablate_section_names(raw))["family"] == "UPX", n
