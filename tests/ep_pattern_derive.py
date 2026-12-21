#!/usr/bin/env python3
"""ep_pattern_derive.py — 从同族真实样本的入口点字节推导 stub 模式，并估算它的判别力。

推导（校准回路第二段，2026-12-19）：同一族取 ≥2 个真实样本，读各自入口点起 N 字节，逐位置比较——
全部样本相同的字节 = 固定字节，不同的 = 通配（地址/相对偏移随样本变）。
输出十六进制文本模式（每 2 字符 = 1 字节，「..」= 1 字节通配），可直接放进 PACKER_EP_SIGS。

判别力（第四批，TASK_discrimination_bits.md）：一条模式的固定字节在普通程序里碰巧全部对上的概率，
取以 2 为底的负对数（比特）。相邻的两个固定字节用二元条件概率（代码里 0x00 等常常连着出现，
按独立字节估计会高估判别力），其余固定字节用单字节分布，加一平滑。字节分布取自未加壳样本
（fixtures、未加壳对照、theZoo），不读留出集。「固定字节个数」与这个数并不成正比：
MEW 14 个固定字节约 41 比特，FSG 13 个固定字节约 94 比特。

边界：本工具只推导**候选**模式并给出判别力估计。入表前仍须过零误报面与钉测试；
只有一个样本时无法区分「壳的固定字节」与「这个样本的巧合字节」，工具会直接拒答。

用法：python3 tests/ep_pattern_derive.py <family> <file> [<file> ...] [--width 48]
      python3 tests/ep_pattern_derive.py --table          # 列出判据表里每条模式的判别力
"""
import argparse
import collections
import glob
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from binowl import packers as P  # noqa: E402

SAMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "samples")  # 相对本文件推算； strangers 机器上不存在即跳过


def benign_corpus():
    """未加壳样本的字节串（只用开发侧样本；名字带 upx 的加壳件不算）。没有样本时返回空串。"""
    pats = [os.path.join(HERE, "fixtures", "*"), os.path.join(HERE, "*.exe"), os.path.join(HERE, "*.dll"),
            os.path.join(SAMP, "2026-12-19_packedpe", "not-packed__*"),
            os.path.join(SAMP, "2026-12-19_thezoo", "staging", "*")]
    out = []
    for pat in pats:
        for p in sorted(glob.glob(pat)):
            if os.path.isfile(p) and "upx" not in os.path.basename(p).lower():
                out.append(open(p, "rb").read())
    return b"".join(out)


def discrimination_bits(pat, corpus):
    """固定字节在 corpus 里碰巧全部对上的概率 → -log2（比特）。corpus 为空时返回 None。"""
    if not corpus:
        return None
    uni = collections.Counter(corpus)
    big = collections.Counter(zip(corpus, corpus[1:]))
    n, bits, prev = len(corpus), 0.0, None
    for kind, val in P._ep_tokens(pat):
        if kind != "fix":
            prev = None                      # 通配 / 间隔之后不再按「相邻」算
            continue
        b = val[0]
        if prev is not None:
            bits += -math.log2((big[(prev, b)] + 1) / (uni[prev] + 256))
        else:
            bits += -math.log2((uni[b] + 1) / (n + 256))
        prev = b
    return bits


def derive(files, width):
    stubs, names = [], []
    for f in files:
        d = open(f, "rb").read()
        ep = P._pe_entry_offset(d)
        # 入口点落在文件尾部（MEW 的入口点就在最后几十个字节）时按实际可读长度比较，不整样本丢弃
        avail = min(width, len(d) - ep)
        if ep is None or avail < 8:
            print("  %-44s 入口点不可换算或可读字节不足，跳过" % os.path.basename(f))
            continue
        stubs.append(d[ep:ep + avail])
        names.append(os.path.basename(f))
    if len(stubs) < 2:
        print("样本不足 2 个（可用 %d）——单样本无法区分壳的固定字节与巧合字节，拒答" % len(stubs))
        return None
    width = min(len(s) for s in stubs)          # 只比较所有样本都覆盖到的位置
    for n, s in zip(names, stubs):
        print("  %-44s %s" % (n, s.hex()))
    pat = []
    for i in range(width):
        col = {s[i] for s in stubs}
        pat.append("%02X" % col.pop() if len(col) == 1 else "..")
    fixed = sum(1 for p in pat if p != "..")
    # 去掉结尾整段通配（模式只需覆盖到有判别力的位置）
    while pat and pat[-1] == "..":
        pat.pop()
    text = "".join(pat)
    print("  候选模式  %s" % text)
    print("  固定字节  %d / %d" % (fixed, len(pat)))
    bits = discrimination_bits(text.encode("ascii"), benign_corpus())
    if bits is not None:
        verdict = "达到" if bits >= P.EP_BITS_MIN else "未达到"
        print("  判别力    %.1f 比特（入表下限 %d 比特，%s）" % (bits, P.EP_BITS_MIN, verdict))
    return text, fixed


def show_table():
    corpus = benign_corpus()
    print("判据表里每条入口点模式的判别力（入表下限 %d 比特；字节分布来自 %s）" % (
        P.EP_BITS_MIN, "本机未加壳样本" if corpus else "（本机没有未加壳样本，只显示记录值）"))
    for fam, pat, n in P.PACKER_EP_SIGS:
        rec = P.EP_BITS.get(pat)
        if corpus:
            got = discrimination_bits(pat, corpus)
            print("  %-10s 固定字节 %2d  记录 %5.1f  重算 %5.1f  %s" % (
                fam, P._ep_fixed(pat), rec or float("nan"), got, "OK" if rec is not None and abs(got - rec) <= 3 else "不一致"))
        else:
            print("  %-10s 固定字节 %2d  记录 %s" % (fam, P._ep_fixed(pat), rec))


def main():
    ap = argparse.ArgumentParser(description="入口点 stub 模式推导（候选）与判别力估算")
    ap.add_argument("family", nargs="?")
    ap.add_argument("files", nargs="*")
    ap.add_argument("--width", type=int, default=48)
    ap.add_argument("--table", action="store_true", help="列出判据表里每条模式的判别力")
    a = ap.parse_args()
    if a.table:
        show_table()
        return 0
    if not a.family or len(a.files) < 2:
        ap.print_usage()
        return 2
    print("== %s（%d 个样本）" % (a.family, len(a.files)))
    derive(a.files, a.width)
    return 0


if __name__ == "__main__":
    sys.exit(main())
