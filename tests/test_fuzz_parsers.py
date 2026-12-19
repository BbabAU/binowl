#!/usr/bin/env python3
# test_fuzz_parsers.py — 按字节解析不可信输入的代码的模糊回归（2026-12-19 审计裁决第 4 项）
#
# 为什么有这个文件：2026-12-19 新增了 UPX 头解析、压缩块走链、主块回溯扫描，以及 32 位
# ELF 解析——全部直接吃攻击者可控字节。老会话第二轮的模糊测试是临时跑的、没进仓库；
# 这里是常驻的、固定随机种子的最小版本，进常规回归。
#
# 验收（可证伪）：
#   F1 库函数 packers.detect_packer_family 对任意字节：不抛异常、恒返回带 semantic 键的 dict
#   F2 命令行入口（cli.main 进程内）：退出码只能是 0/2/3，任何异常逃逸即失败
#   F3 耗时有界：库函数单次 < 0.5s，命令行单次 < 2.0s（回溯扫描等循环有上限的结构保证）
#   F4 固定种子（20261219），整套运行保持在秒级，不拖慢常规回归
import contextlib
import io
import os
import random
import struct
import time

import pytest

from binowl import cli, packers

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
SEED = 20261219
SEEDS = ["fp_upx", "fp_upx_lzma", "fp_plain", "minelf32_i386.elf", "minelf32_arm.elf",
         "minelf32_arm_be.elf", "dyn_ls", "minipe.exe"]
LIB_N = 600          # F1 变异体数
CLI_N = 40           # F2：packers / fp 入口
CLI_HEAVY_N = 12     # F2：全域报告 + map 入口（较慢，少量）
LIB_MAX_S, CLI_MAX_S = 0.5, 2.0


def _seed_bytes():
    out = []
    for n in SEEDS:
        p = os.path.join(FIX, n)
        if os.path.exists(p):
            with open(p, "rb") as f:
                out.append((n, f.read()))
    return out


def _mutate(rng, d):
    """七种变异：位翻转 / 截断 / 尾部区覆写（命中 EOF-36 头）/ 块交换 / 区域清零 /
    头部长度和计数字段撒谎 / 带魔数的随机块。"""
    m = bytearray(d)
    k = rng.randrange(7)
    if k == 0:                                   # 位翻转
        for _ in range(rng.randint(1, 8)):
            i = rng.randrange(len(m))
            m[i] ^= 1 << rng.randrange(8)
    elif k == 1:                                 # 截断
        m = m[:rng.randint(8, len(m))]
    elif k == 2:                                 # 尾部覆写
        a = max(0, len(m) - 64)
        m[a:] = bytes(rng.getrandbits(8) for _ in range(len(m) - a))
    elif k == 3:                                 # 块交换
        i, j = sorted(rng.sample(range(len(m)), 2))
        L = min(len(m) - j, 64)
        m[i:i + L], m[j:j + L] = m[j:j + L], m[i:i + L]
    elif k == 4:                                 # 区域清零
        i = rng.randrange(len(m)); L = rng.randint(1, min(256, len(m) - i))
        m[i:i + L] = b"\x00" * L
    elif k == 5 and m[:4] == b"\x7fELF" and len(m) >= 64:   # ELF 头撒谎
        cls = m[4]
        if cls == 2 and len(m) >= 0x40:
            for off in rng.sample([0x20, 0x28, 0x38, 0x3C, 0x3E, 0x20 + 0], rng.randint(1, 3)):
                m[off:off + 2] = struct.pack("<H", rng.getrandbits(16))
        elif len(m) >= 0x34:
            for off in rng.sample([0x1C, 0x20, 0x2C, 0x30, 0x32], rng.randint(1, 3)):
                m[off:off + 2] = struct.pack("<H", rng.getrandbits(16))
    else:                                        # 随机块（带/不带魔数）
        n = rng.randint(8, 4096)
        magic = rng.choice([b"", b"\x7fELF", b"MZ", b"\x7fELF\x02\x01\x01", b"MZ\x90\x00"])
        m = bytearray(magic + bytes(rng.getrandbits(8) for _ in range(n)))
    return bytes(m)


def _run_cli(argv):
    """进程内调用入口，吞掉输出；任何异常都向上抛 = 测试失败（真实用户会看到堆栈）。"""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return cli.main(argv)


def test_f1_packer_library_never_raises():
    rng = random.Random(SEED)
    seeds = _seed_bytes()
    if len(seeds) < 6:
        # 只依赖仓库内文件的远端环境可能凑不齐 6 个种子：如实跳过，不当作失败（12-19 推送前模拟抓到）
        pytest.skip("种子文件不足（%d < 6）：本环境缺少可作种子的样本" % len(seeds))
    worst = 0.0
    kinds = set()
    for _ in range(LIB_N):
        d = _mutate(rng, rng.choice(seeds)[1])
        t0 = time.perf_counter()
        r = packers.detect_packer_family(d)
        worst = max(worst, time.perf_counter() - t0)
        assert isinstance(r, dict) and "semantic" in r and "family" in r, type(r)
        kinds.add(r["semantic"])
    assert worst < LIB_MAX_S, worst
    # 覆盖面自检：至少见过命中、未命中、范围外三种语义（否则变异策略失效）
    assert {"in-known-list", "not-in-known-list", "out-of-scope"} <= kinds, kinds


def test_f2_cli_exit_codes_bounded(tmp_path):
    rng = random.Random(SEED + 1)
    seeds = _seed_bytes()
    worst = 0.0
    seen = set()
    for i in range(CLI_N):
        d = _mutate(rng, rng.choice(seeds)[1])
        f = tmp_path / ("m%03d" % i)
        f.write_bytes(d)
        for sub in ("packers", "fp"):
            t0 = time.perf_counter()
            rc = _run_cli([sub, str(f)])            # 真实调用形式：子命令在前
            worst = max(worst, time.perf_counter() - t0)
            assert rc in (0, 2, 3), (sub, rc, i)
            seen.add(rc)
    for i in range(CLI_HEAVY_N):
        d = _mutate(rng, rng.choice(seeds)[1])
        f = tmp_path / ("h%03d" % i)
        f.write_bytes(d)
        for argv in ([str(f)], ["map", str(f)]):
            t0 = time.perf_counter()
            rc = _run_cli(argv)
            worst = max(worst, time.perf_counter() - t0)
            assert rc in (0, 2, 3), (argv, rc, i)
    assert worst < CLI_MAX_S, worst
    assert seen <= {0, 2, 3}


@pytest.mark.parametrize("blob", [
    b"", b"\x00" * 36, b"MZ" + b"\x00" * 60,
    b"\x7fELF" + b"\x00" * 31 + b"UPX!" + b"\x00" * 28,           # 伪 UPX 尾头
    b"\x7fELF" + b"\x00" * 100 + struct.pack("<I", 0xFFFFFFFF) * 9,
    b"UPX!" * 9,
])
def test_f1b_edge_blobs(blob):
    """零长、短头、伪尾头、全 0xFF 字段：库函数一律返回结构化结果。"""
    r = packers.detect_packer_family(blob)
    assert isinstance(r, dict) and r["family"] is None and "semantic" in r
