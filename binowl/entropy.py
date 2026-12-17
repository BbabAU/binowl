"""binowl.entropy — 熵判据：加密/压缩区块定位（M3.5①，2026-12-16）。

**收编来源**：tests/entropy_lab.py（2026-11-18 青铜任务 UPX 加壳前后熵分布
对照实验——三组同源对照 H1-H3 假设全部验证：「压缩=熵搬运」假设成立，
实验代码收编为生产判据，与 PRODID 权威映射收编同构）。收编对拍：同
fixture 数值全等（test_entropy.py::test_lab_parity）。

**判据语义（R45 教训直接入册）**：
  - 判定用【块级中位熵】不用全文件熵——全文件熵阈值在 PE 小样本失效
    （R45：11-18 H1 对照实验中全文件熵被低熵头/资源稀释，块级中位数才稳）
  - 高熵判据分层置信（R43）：熵是统计指标不是加密证据——字节级统计
    ≠指令级语义；≥7.0 high（加密/压缩典型）/ 6.0-7.0 suspicious /
    <6.0 normal

**INCOMPLETENESS（R77 一等公民）**：
  - 高熵 ≠ 恶意：合法压缩资源/加密配置/UPX 正品同样高熵
  - not-high ≠ 未加壳：部分壳家族带低熵 stub/只压代码不压资源
  - 熵不能区分加密与压缩（两者都是高熵）——区分需结构判据（packers/
    tail 模块职责），本模块只报统计面

域：ELF 节级（SHT 复用 elf.parse）/ PE 节级（raw 区间，rawsize=0 的
NOBITS/BSS 跳过）。聚合消费（html 门面渲染本域）不经本模块。
"""
import argparse
import math
import os
import statistics
import sys

MODULE_META = {
    "key": "entropy",
    "title": "熵判据：加密/压缩区块定位（块级中位熵，R45/R77）",
    "since": "2026-12-16",
    "cli_key": "entropy",
    "deps": [],
}

HIGH = 7.0
SUSPICIOUS = 6.0
BLOCK_SIZE = 4096


def shannon_entropy(data):
    """Shannon 熵（bit/byte，0-8.0）：H = -Σ p(x)·log2 p(x)。空数据返回 0.0。"""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    h = 0.0
    for c in freq:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def block_entropies(data, bs=BLOCK_SIZE):
    """块熵序列（末块不足 bs 照算）——R45：判定用块级不用全文件。"""
    return [shannon_entropy(data[i:i + bs]) for i in range(0, len(data), bs)]


def verdict(median):
    """三分层判定（R43 分层置信）。返回 (label, note)。"""
    if median >= HIGH:
        return "high", "加密/压缩典型区（统计指标，非加密证据）"
    if median >= SUSPICIOUS:
        return "suspicious", "可疑区间——需结构判据佐证（packers/tail）"
    return "normal", "明文典型区"


def _tier(label):
    return label


def section_entropies(path, data=None):
    """节级熵表 [(name, entropy, median_block, size)]——ELF/PE 双格式。

    rawsize=0（NOBITS/BSS）与头部区间跳过；UPX 壳化节名（UPX0/UPX1）
    照常计算。返回 (fmt, rows)。
    """
    data = open(path, "rb").read() if data is None else data
    if data[:4] == b"\x7fELF":
        from . import elf as _elf
        r = _elf.parse(path)
        rows = []
        raw = open(path, "rb").read()
        for (name, _t, _addr, off, size) in r["sections"]:
            if not name or not size or off + size > len(raw):
                continue
            blob = raw[off:off + size]
            rows.append((name, shannon_entropy(blob),
                         statistics.median(block_entropies(blob)) if len(blob) >= BLOCK_SIZE else None,
                         size))
        return "ELF", rows
    if data[:2] == b"MZ":
        from . import pe as _pe
        p = _pe.parse(path)
        rows = []
        for (vaddr, vsize, rawptr, rawsize, name) in p["sections"]:
            if rawsize <= 0 or rawptr + rawsize > len(data):
                continue  # NOBITS/BSS 无文件背衬（R2 地址表语义）
            blob = data[rawptr:rawptr + rawsize]
            rows.append((name, shannon_entropy(blob),
                         statistics.median(block_entropies(blob)) if len(blob) >= BLOCK_SIZE else None,
                         rawsize))
        return "PE", rows
    return None, []


def overall(path, data=None):
    """全文件块熵中位数 + 判定（展示用；节级判定见 section_entropies）。"""
    data = open(path, "rb").read() if data is None else data
    med = statistics.median(block_entropies(data))
    label, note = verdict(med)
    return {"overall_median": round(med, 3), "verdict": label, "note": note}


def render(res):
    """熵判据视图渲染：overall 判定行 + 节级熵表 + R77 不完备性声明。"""
    out = ["entropy: overall median %.3f bit/byte [%s] %s" % (
        res["overall"]["overall_median"], res["overall"]["verdict"],
        res["overall"]["note"])]
    for (name, e, med, size) in res["sections"]:
        if med is None:
            out.append("  %-12s %.3f bit/byte  (%d bytes, 块不足 %d 不做中位判定)"
                       % (name, e, size, BLOCK_SIZE))
        else:
            v, _ = verdict(med)
            out.append("  %-12s %.3f bit/byte  median %.3f [%s]  (%d bytes)"
                       % (name, e, med, v, size))
    out.append("  incompleteness: 高熵≠恶意（合法压缩/加密资源同域）；"
               "not-high≠未加壳（低熵 stub 家族）；熵不区分加密与压缩"
               "（区分=结构判据 packers/tail 职责）——R77")
    return "\n".join(out)


def main(argv=None):
    """`binowl entropy <file>`：熵判据视图。退出码 0/2/3（R30）。"""
    argv = sys.argv[2:] if argv is None else list(argv)
    ap = argparse.ArgumentParser(
        prog="binowl entropy",
        description="熵判据：块级中位熵判定加密/压缩区块（R45/R77 边界入册）")
    ap.add_argument("file", help="待分析的 ELF/PE 文件")
    args = ap.parse_args(argv)
    if not os.path.exists(args.file):
        print("binowl entropy: %s: 文件不存在" % args.file, file=sys.stderr)
        return 2
    data = open(args.file, "rb").read(4)
    if not (data[:4] == b"\x7fELF" or data[:2] == b"MZ"):
        print("binowl entropy: %s: 非 ELF / 非 PE" % args.file, file=sys.stderr)
        return 2
    try:
        fmt, rows = section_entropies(args.file)
        res = {"format": fmt, "sections": rows, "overall": overall(args.file)}
    except Exception as e:  # noqa: BLE001
        print("binowl entropy: %s: 解析失败(%s: %s)" % (
            args.file, type(e).__name__, e), file=sys.stderr)
        return 3
    print(render(res))
    return 0
