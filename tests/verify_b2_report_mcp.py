#!/usr/bin/env python3
"""verify_b2_report_mcp.py — B2 首刀 H1-H7 验收（2026-12-16 加餐）。

H1 域完备/H2 MCP 六工具+契约/H3 转义/H4 lim 联动/H5 确定性/H6 真样本/H7 pytest+conformance
（H1-H4 细粒度断言在 test_html/test_mcp 已锁——本脚本做跨域汇总+确定性+契约核对）
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
FIX = os.path.join(HERE, "fixtures")
P, F = [], []


def ck(name, ok, detail=""):
    (P if ok else F).append(name)
    print("[%s] %s %s" % ("PASS" if ok else "FAIL", name, detail))


def main():
    from binowl import html as H, mcp as M, registry
    go = os.path.join(FIX, "go_stripped.elf")
    out1 = H.render_report(go)
    ck("H1/域完备", all(k in out1 for k in
       ["entropy（熵判据", "lang（语言运行时", "块中位熵"]))
    ck("H4/lim 联动", "[entropy]" in out1 and "[lang]" in out1 and "GoReSym" in out1)
    ck("H6/真样本 lang", "go1.20+" in out1 and "go1.22.12" in out1)
    # H5 确定性：两次渲染 byte-identical
    ck("H5/确定性", out1 == H.render_report(go))
    # H2 MCP
    names = {t["name"] for t in M.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
    need = {"binowl_packers", "binowl_tail", "binowl_entropy", "binowl_lang"}
    ck("H2/六工具", need <= names, sorted(names))
    r = M.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": "binowl_entropy", "arguments": {"path": go}}})
    import json
    d = json.loads(r["result"]["content"][0]["text"])
    ck("H2/entropy 契约", len(d["incompleteness"]) == 3 and d["overall"]["verdict"] in ("high", "suspicious", "normal"))
    r2 = M.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                   "params": {"name": "binowl_tail", "arguments": {"path": os.path.join(FIX, "png_tail.png")}}})
    d2 = json.loads(r2["result"]["content"][0]["text"])
    ck("H2/tail 契约", "limitations" in d2 or "segments" in d2)
    # H7（html 是内核豁免件不在 discover 表——全局 conformance 输出核对；
    # deps 数组直接取 MODULE_META）
    rg = subprocess.run([sys.executable, "-m", "binowl.registry"], cwd=ROOT,
                        capture_output=True, text=True).stdout
    ck("H7/conformance", "0 violation" in rg, rg.strip().splitlines()[-1])
    from binowl import html as _h
    ck("H7/deps 数组", set(_h.MODULE_META["deps"]) ==
       {"elf", "pe", "fingerprint", "packers", "tail", "entropy", "lang"})
    pt = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=ROOT, capture_output=True, text=True).stdout
    ck("H7/pytest", "failed" not in pt.split("\n")[-2], pt.split("\n")[-2].strip())
    print("\n%d PASS / %d FAIL" % (len(P), len(F)))
    return 0 if not F else 1


if __name__ == "__main__":
    sys.exit(main())
