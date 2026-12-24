#!/usr/bin/env python3
"""elf_ep_bits.py — ELF 入口点模式（ELF_PACKER_EP_SIGS）的判别力比特：在**本机未加壳 ELF 语料**上估算。

执行队列批次 E（2026-12-24，PLAN_2026-12-22.md；王 07:33 授权接管 b7 失联队列）。此前 ELF 一侧
写的是「判别力不另记比特——PE 代码的字节分布对 ELF 不适用」，门槛只有零误报面。本工具把同一套
字节稀有度方法（tests/ep_pattern_derive.py 的 discrimination_bits：固定字节在语料里碰巧全部对上
的概率取 -log2；相邻的两个固定字节用二元条件概率，其余用单字节分布，加一平滑）搬到 ELF 自己的语料。

语料（确定性；不读留出集——只许评分器跑它）：
  仓库 tests/fixtures 里的 ELF64 小端可执行/共享对象 → /usr/bin → /usr/sbin → /usr/lib/x86_64-linux-gnu，
  目录内按路径名排序，累计到 CORPUS_BYTES 为止。名字带 upx、或文件里出现 UPX0 节名的加壳件不算；
  只取 e_type 为 EXEC(2)/DYN(3) 的 ELF64 小端——目标文件、ELF32、大端不算（它们不是「普通程序」的字节分布）。
  记录值只在同一语料上可复现：语料摘要（sha256 前 12 位）随表记录，测试遇到摘要不同就跳过重算（如实）。
  单个文件最多取 FILE_CAP 字节。系统更新会让摘要变——那时重跑本工具并更新表，属于「语料漂移」，不是判据漂移。

用法：python3 tests/elf_ep_bits.py            # 估算并打印可直接粘进 packers.py 的表
      python3 tests/elf_ep_bits.py --table    # 记录值 vs 本机重算（相差 > 3 比特标「不一致」）
"""
import argparse
import glob
import hashlib
import math
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from binowl import packers as P  # noqa: E402
import ep_pattern_derive as D  # noqa: E402

CORPUS_DIRS = ("/usr/bin", "/usr/sbin", "/usr/lib/x86_64-linux-gnu")
CORPUS_BYTES = 8 * 1024 * 1024      # 与 PE 侧语料同量级（7.1 MB）；再大时二元计数在纯 Python 里不划算
FILE_CAP = 512 * 1024               # 单个文件最多取这么多字节——免得一个大库独占语料


def _is_corpus_elf(d):
    if len(d) < 64 or d[:4] != b"\x7fELF" or d[4] != 2 or d[5] != 1:     # ELF64 小端
        return False
    if struct.unpack_from("<H", d, 16)[0] not in (2, 3):                  # 只取 EXEC / DYN
        return False
    return b"UPX0" not in d and b"UPX!" not in d                          # 加壳件不算（节名或 PackHeader 任一出现）


def elf_corpus():
    """返回 (语料字节串, 入选文件数, 被排除数)。入选规则见模块说明；读不动的文件跳过。"""
    srcs = [p for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "*"))) if os.path.isfile(p)]
    for dd in CORPUS_DIRS:
        if os.path.isdir(dd):
            srcs += [os.path.join(dd, n) for n in sorted(os.listdir(dd))]
    out, used, dropped = [], 0, 0
    for p in srcs:
        if sum(map(len, out)) >= CORPUS_BYTES:
            break
        if "upx" in os.path.basename(p).lower() or not os.path.isfile(p):
            continue
        try:
            with open(p, "rb") as f:
                d = f.read(FILE_CAP)
        except OSError:
            dropped += 1
            continue
        if not _is_corpus_elf(d):
            dropped += 1
            continue
        out.append(d)
        used += 1
    return b"".join(out), used, dropped


def corpus_digest(corpus):
    return hashlib.sha256(corpus).hexdigest()[:12]


def show_table():
    corpus, used, dropped = elf_corpus()
    print("ELF 入口点模式判别力（入表下限 %s 比特；语料 %d 个文件 / %d 字节，摘要 %s，排除 %d 个）" % (
        getattr(P, "ELF_EP_BITS_MIN", "未设"), used, len(corpus), corpus_digest(corpus) or "-", dropped))
    for fam, pat, n in P.ELF_PACKER_EP_SIGS:
        rec = (getattr(P, "ELF_EP_BITS", {}) or {}).get(pat)
        got = D.discrimination_bits(pat, corpus) if corpus else None
        flag = "OK" if (rec is not None and got is not None and abs(got - rec) <= 3) else (
            "无记录" if rec is None else ("不一致" if got is not None else "无重算"))
        print("  %-10s 固定字节 %2d  记录 %s  重算 %5.1f  %s" % (
            fam, P._ep_fixed(pat), "%5.1f" % rec if rec is not None else "  (无)", got or float("nan"), flag))


def main():
    ap = argparse.ArgumentParser(description="ELF 入口点模式的判别力比特（本机未加壳 ELF 语料）")
    ap.add_argument("--table", action="store_true", help="记录值 vs 本机重算")
    a = ap.parse_args()
    if a.table:
        show_table()
        return 0
    corpus, used, dropped = elf_corpus()
    print("语料：%d 个文件 / %d 字节，摘要 %s（排除 %d 个）" % (used, len(corpus), corpus_digest(corpus), dropped))
    print("入表下限 ELF_EP_BITS_MIN = %s" % getattr(P, "ELF_EP_BITS_MIN", "未入码"))
    print("ELF_EP_BITS = {")
    low = math.inf
    mn = getattr(P, "ELF_EP_BITS_MIN", None)
    for fam, pat, n in P.ELF_PACKER_EP_SIGS:
        b = D.discrimination_bits(pat, corpus)
        low = min(low, b)
        print("    %r: %.1f,   # %s%s" % (pat, b, fam, "" if mn is None else (" · 达到" if b >= mn else " · 未达到")))
    print("}")
    print("# 实测最小值 %.1f 比特；语料 %d 个文件 / %d 字节，摘要 %s" % (low, used, len(corpus), corpus_digest(corpus)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
