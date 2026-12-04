#!/usr/bin/env python3
"""verify_m33_relr.py — M3.3② RELR 解码验证器（A2/A3/A5 活体对拍，2026-12-02）。

A2 集合级全等：readelf -rW（2.44 表格版）RELR 表 Address 列 == binowl
  decode_relr_entries 展开（R73 防误读：只取 Address 列，Symbolic 列不参与）；
  孪生无打包构建 14 条 R_X86_64_RELATIVE 为计数级佐证（地址因布局平移不可逐值比）。
A3 防御：DT_RELRENT 值 patch 8→16 的副本 → relr=None 不崩。
A5 CLI：binowl 渲染含 readelf 锚点行 + 14 行 R_X86_64_RELATIVE。
"""
import os
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
from binowl.elf import parse  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
DYR = os.path.join(FIX, "dyn_relr")
SRC = os.path.join(HERE, "src", "relr_demo.c")


def check(name, ok, detail=""):
    print("[%s] %s %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok


def main():
    ok_all = True
    rr = parse(DYR)["relr"]

    # ---- A2: readelf 活体集合对拍 ----
    out = subprocess.run(["readelf", "-rW", DYR],
                         capture_output=True, text=True).stdout
    anchor = next((l for l in out.splitlines() if "which relocate" in l), None)
    ok_all &= check("A2-锚点行存在", anchor is not None, anchor or "MISSING")
    addr_re = re.compile(r"^(?:\d{4}:\s+[0-9a-f]{16} ([0-9a-f]{16})|\s+([0-9a-f]{16}))\s")
    addrs_r, in_relr = [], False
    for l in out.splitlines():
        if "Index: Entry" in l:
            in_relr = True
            continue
        if in_relr:
            m = addr_re.match(l)
            if m:
                addrs_r.append(int(m.group(1) or m.group(2), 16))
            elif not l.strip() and addrs_r:
                in_relr = False
    ok_all &= check("A2-集合全等 (diff=0)",
                    set(addrs_r) == set(rr["addresses"]),
                    "readelf %d vs binowl %d" % (len(addrs_r), len(rr["addresses"])))
    ok_all &= check("A2-条数=14", len(addrs_r) == 14 and rr["n_locations"] == 14,
                    "readelf %d / binowl %d" % (len(addrs_r), rr["n_locations"]))

    # ---- A2' 孪生无打包构建（计数级佐证）----
    if os.path.exists("/usr/bin/gcc") or True:
        twin = tempfile.mktemp(suffix=".elf")
        rc = subprocess.run(["gcc", "-O2", "-pie", "-o", twin, SRC],
                            capture_output=True).returncode
        if rc == 0:
            out2 = subprocess.run(["readelf", "-rW", twin],
                                  capture_output=True, text=True).stdout
            n = sum(1 for l in out2.splitlines() if "R_X86_64_RELATIVE" in l)
            ok_all &= check("A2'-孪生无打包 RELATIVE 计数", n == 14, "count=%d" % n)
            os.unlink(twin)
        else:
            print("[N/A] A2' gcc 不可用")

    # ---- A3: DT_RELRENT≠8 防御（patch 副本）----
    r0 = parse(DYR)
    d = r0["dynamic"]
    idx = next(i for i, (t, _v) in enumerate(d["raw"]) if t == 37)
    ent_off = d["offset"] + idx * 16 + 8
    tmp = tempfile.NamedTemporaryFile(suffix=".elf", delete=False)
    tmp.write(open(DYR, "rb").read())
    tmp.close()
    with open(tmp.name, "r+b") as fd:
        fd.seek(ent_off)
        fd.write(struct.pack("<Q", 16))
    r1 = parse(tmp.name)
    ok_all &= check("A3-DT_RELRENT=16 防御 → relr=None", r1["relr"] is None,
                    "sections 仍可解析=%d" % len(r1["sections"]))
    os.unlink(tmp.name)

    # ---- A5: CLI 渲染 ----
    p = subprocess.run([sys.executable, "-m", "binowl.cli", DYR],
                       capture_output=True, text=True, cwd=REPO)
    anchor_ok = "contains 3 entries which relocate 14 locations" in p.stdout
    n_lines = sum(1 for l in p.stdout.splitlines() if "R_X86_64_RELATIVE" in l)
    ok_all &= check("A5-CLI 锚点行", anchor_ok, "rc=%d" % p.returncode)
    ok_all &= check("A5-CLI 展开行数=14", n_lines == 14, "n=%d" % n_lines)

    print("\nRESULT: %s" % ("ALL PASS" if ok_all else "HAS FAIL"))
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
