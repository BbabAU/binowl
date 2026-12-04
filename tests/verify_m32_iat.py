#!/usr/bin/env python3
"""verify_m32_iat.py — M3.2 验收证据采集（独立验证器，不进 pytest 收集）。

A1 权威对拍（pefile）/ A2 三态矩阵 / A3 修复雏形 / A5 CLI 负路径。
输出全部 PASS/FAIL 结论行 + 关键数字，供 evidence_m32_iat.log 落盘。
"""
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
FIX = os.path.join(HERE, "fixtures")
sys.path.insert(0, REPO)

from binowl import iat  # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("[%s] %s %s" % ("PASS" if ok else "FAIL", name, detail))


def _p(n):
    return os.path.join(FIX, n)


# ---- A1 权威对拍 ----
import pefile  # noqa: E402

data = open(_p("cli-64.exe"), "rb").read()
pe = pefile.PE(data=data)
mine = {(d["dll"], e["name"], e["iat_rva"]) for d in iat.parse_iat(data) for e in d["entries"]}
theirs = {(d.dll.decode(), imp.name.decode(), imp.address - pe.OPTIONAL_HEADER.ImageBase)
          for d in pe.DIRECTORY_ENTRY_IMPORT for imp in d.imports}
check("A1 cli-64 逐函数 (dll,name,iat_rva) vs pefile 全等（pefile.address 为 VA，"
      "已按其语义减 image_base 对齐）", mine == theirs and len(mine) == 64,
      "n=%d" % len(mine))
check("A1 minidll 0 导入 → [] 不崩", iat.parse_iat(open(_p("minidll.dll"), "rb").read()) == [])

# ---- A2 三态判定矩阵 ----
exp = {"minipe.exe": ("UNBOUND", 1, 0x2100),
       "iat_bound.exe": ("MISMATCH", 1, 0x140001000),
       "iat_hijack.exe": ("MISMATCH", 1, 0x41414141)}
for f, (state, n, val) in exp.items():
    d = iat.parse_iat(open(_p(f), "rb").read())
    e = d[0]["entries"][0]
    check("A2 %s state=%s×%d iat_value=0x%x" % (f, state, n, val),
          e["state"] == state and e["iat_value"] == val and len(d[0]["entries"]) == n)

# ---- A3 修复雏形 ----
for f in ("iat_bound.exe", "iat_hijack.exe"):
    raw = open(_p(f), "rb").read()
    out, n = iat.repair_iat(raw)
    ok = (n == 1 and out[0x640:0x648] == out[0x660:0x668] and len(out) == len(raw)
          and all(e["state"] == "UNBOUND" for d in iat.parse_iat(out) for e in d["entries"]))
    check("A3 %s --repair：IAT==ILT 字节级 + 复跑全 UNBOUND + n==MISMATCH 数" % f, ok)
repaired = "/tmp/m32_repaired_test.exe"
open(repaired, "wb").write(iat.repair_iat(open(_p("iat_bound.exe"), "rb").read())[0])
pe2 = pefile.PE(repaired)
check("A3 修复后 pefile 可解析导入表（结构完好）",
      pe2.DIRECTORY_ENTRY_IMPORT[0].dll == b"KERNEL32.dll"
      and pe2.DIRECTORY_ENTRY_IMPORT[0].imports[0].name == b"ExitProcess")
os.remove(repaired)

# ---- A5 CLI 负路径 + 正路径 ----
env = dict(os.environ, PYTHONPATH=REPO)


def cli(*args):
    return subprocess.run([sys.executable, "-m", "binowl.cli", "iat", *args],
                          capture_output=True, text=True, env=env)


open("/tmp/m32_text.txt", "w").write("not a pe")
check("A5 text → exit 2", cli("/tmp/m32_text.txt").returncode == 2)
os.remove("/tmp/m32_text.txt")
check("A5 ELF（dyn_pie）→ exit 2", cli(_p("dyn_pie")).returncode == 2)
open("/tmp/m32_trunc.tmp", "wb").write(open(_p("minipe.exe"), "rb").read()[:0x60])
check("A5 截断 PE → exit 3", cli("/tmp/m32_trunc.tmp").returncode == 3)
os.remove("/tmp/m32_trunc.tmp")
r = cli(_p("iat_hijack.exe"), "--repair", "/tmp/m32_repaired_cli.exe")
check("A5 正路径 exit 0 + repair 行", r.returncode == 0 and "repair: 1 MISMATCH entry" in r.stdout)
os.remove("/tmp/m32_repaired_cli.exe")

n_fail = sum(1 for _, ok, _ in results if not ok)
print("\n== M3.2 verify: %d/%d PASS ==" % (len(results) - n_fail, len(results)))
sys.exit(1 if n_fail else 0)
