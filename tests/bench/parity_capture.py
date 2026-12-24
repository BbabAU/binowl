#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""parity_capture.py — 等价重构的基线采集：固定样本集 × 全部受影响入口的输出快照，外加进程内耗时。

用法：python3 tests/bench/parity_capture.py --out /tmp/parity_before
      python3 tests/bench/parity_capture.py --out /tmp/parity_after
比对：diff -r <改前目录> <改后目录>   —— 必须为空（byte-identical）。目录名带日期：/tmp 跨重启保留，旧快照别混用

样本集（确定性，不读留出集）：仓库 tests/fixtures 全部 + 系统目录里按路径名排序的前 15 个 ELF64 小端
+ 其中最大的 5 个 + 指定的 4 个库 + /usr/bin 前 3 个 ELF64 可执行文件。
口径：命令行五通道走真实命令（stdout / stderr / 返回码各存一份）；MCP 走进程内工具函数（JSON 序列化）；
HTML 通道只把「年-月-日 时:分:秒」形式的时刻替换成占位再存（其余逐字节保留）。耗时 = 进程内分诊 3 次取中位数。
"""
import argparse
import contextlib
import io
import json
import os
import re
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
TS = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
TSB = re.compile(rb"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")   # 命令行输出是字节，用字节模式
CLI = [("triage", ["binowl", "{f}"]), ("map", ["binowl", "map", "{f}"]), ("fp", ["binowl", "fp", "{f}"]),
       ("packers", ["binowl", "packers", "{f}"]), ("html", ["binowl", "html", "{f}", "--stdout"])]


def system_samples():
    out = []
    d = "/usr/lib/x86_64-linux-gnu"
    try:
        names = sorted(os.listdir(d))
    except OSError:
        names = []
    elf = []
    for n in names:
        p = os.path.join(d, n)
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        try:
            with open(p, "rb") as f:
                head = f.read(6)
        except OSError:
            continue
        if head == b"\x7fELF\x02\x01":
            elf.append(p)
    out += elf[:15]
    out += [p for p in sorted(elf, key=os.path.getsize, reverse=True)[:5] if p not in out]
    for want in ("libcrypto.so.3", "libc.so.6", "libgcc_s.so.1", "libstdc++.so.6"):
        p = os.path.join(d, want)
        if os.path.exists(p) and p not in out:
            out.append(p)
    k = 0
    try:
        cands = sorted(os.listdir("/usr/bin"))
    except OSError:
        cands = []
    for n in cands:
        p = os.path.join("/usr/bin", n)
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        try:
            with open(p, "rb") as f:
                head = f.read(5)
        except OSError:
            continue
        if head == b"\x7fELF\x02":
            out.append(p)
            k += 1
            if k == 3:
                break
    return out


def samples():
    fx = os.path.join(ROOT, "tests", "fixtures")
    return sorted(os.path.join(fx, n) for n in os.listdir(fx) if os.path.isfile(os.path.join(fx, n))) + system_samples()


def main():
    ap = argparse.ArgumentParser(description="等价重构基线采集（输出快照 + 进程内耗时）")
    ap.add_argument("--out", required=True)
    ap.add_argument("--skip-perf", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    ss = samples()
    from binowl import cli
    import binowl.mcp as M
    MCP = [("info", lambda p: M.tool_info(p)), ("map_segments", lambda p: M.tool_map(p)),
           ("map_symbols", lambda p: M.tool_map(p, "symbols")), ("map_relocations", lambda p: M.tool_map(p, "relocations")),
           ("cryptolib", lambda p: M.tool_cryptolib(p))]
    perf, nbytes = {}, 0
    for i, f in enumerate(ss):
        tag = "%03d_%s" % (i, os.path.basename(f))
        for name, cmd in CLI:
            r = subprocess.run([c.format(f=f) for c in cmd], capture_output=True)
            for suf, data in (("out", TSB.sub(b"<TS>", r.stdout)), ("err", r.stderr), ("rc", str(r.returncode).encode())):
                with open(os.path.join(a.out, "%s.%s.%s" % (tag, name, suf)), "wb") as h:
                    h.write(data)
                nbytes += len(data)
        for name, call in MCP:
            try:
                res = call(f)
            except Exception as e:  # noqa: BLE001 —— 异常本身也是输出的一部分，原样记录
                res = {"parity_exception": type(e).__name__ + ": " + str(e)}
            data = json.dumps(res, ensure_ascii=False, sort_keys=True, default=str).encode()
            with open(os.path.join(a.out, "%s.mcp_%s.json" % (tag, name)), "wb") as h:
                h.write(data)
            nbytes += len(data)
        if not a.skip_perf:
            ts = []
            for _ in range(3):
                t = time.perf_counter()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    try:
                        cli.main([f])
                    except SystemExit:
                        pass
                ts.append((time.perf_counter() - t) * 1000)
            perf[tag] = round(statistics.median(ts), 2)
    with open(os.path.join(a.out, "_perf.json"), "w", encoding="utf-8") as h:
        json.dump(perf, h, ensure_ascii=False, indent=1)
    with open(os.path.join(a.out, "_samples.json"), "w", encoding="utf-8") as h:
        json.dump(ss, h, ensure_ascii=False)
    print("样本 %d 个 × 通道 10 → 快照 %d 字节；耗时中位数 %.1f ms，最慢 5 个：%s" % (
        len(ss), nbytes, statistics.median(perf.values()) if perf else 0.0,
        sorted(perf.items(), key=lambda kv: -kv[1])[:5] if perf else []))
    return 0


if __name__ == "__main__":
    sys.exit(main())
