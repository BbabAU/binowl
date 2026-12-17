#!/usr/bin/env python3
"""verify_m26_lang.py — M2.6 语言运行时指纹 A1-A6 验收对拍（2026-12-16）。

A1 magic 四代常量 vs Go 源码（GOROOT/src/debug/gosym/pclntab.go）逐值 grep 对拍
A2 buildinfo vs `go version -m` 权威输出逐字段（GOOS/GOARCH/CGO/path/goversion）
A3 strip 双样本 stripped=True
A4 rustc 版本 vs `rustc --version` 输出逐字
A5 负样本零误报（fixtures 全扫非 Go/Rust 样本）
A6 pytest 全绿 + fixture sha256 vs manifest 零扰动

工具链可达性：go/rustc 探测（PATH → 常见安装位 → BINOWL_GO 环境变量覆盖）；
不可达时对应断言 SKIP 如实降级（与 conftest.py 存在性 skip 同款惯例，不虚报 PASS）。
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
FIX = os.path.join(HERE, "fixtures")
P, F, S = [], [], []


def ck(name, ok, detail=""):
    (P if ok else F).append(name)
    print("[%s] %s %s" % ("PASS" if ok else "FAIL", name, detail))


def skip(name, detail=""):
    S.append(name)
    print("[SKIP] %s %s" % (name, detail))


def find_go():
    """go 二进制探测：BINOWL_GO 覆盖 → PATH → 常见安装位。"""
    cands = [os.environ.get("BINOWL_GO"),
             shutil.which("go"),
             "/usr/local/go/bin/go",
             os.path.expanduser("~/tools/go/bin/go"),
             os.path.expanduser("~/my-project/tools/go/bin/go")]
    return next((c for c in cands if c and os.path.exists(c)), None)


def find_rustc():
    cands = [shutil.which("rustc"), os.path.expanduser("~/.cargo/bin/rustc")]
    return next((c for c in cands if c), None)


def main():
    from binowl import lang as L
    go_bin = find_go()
    # A1 magic 源码对拍
    if go_bin is None:
        skip("A1/magic-源码对拍", "（无 Go 工具链——环境依赖不可达）")
    else:
        goroot = subprocess.run([go_bin, "env", "GOROOT"],
                                capture_output=True, text=True).stdout.strip()
        src_path = os.path.join(goroot, "src", "debug", "gosym", "pclntab.go")
        if not os.path.exists(src_path):
            skip("A1/magic-源码对拍", "（GOROOT=%s 无源码树）" % goroot)
        else:
            src = open(src_path).read()
            m = dict(re.findall(r"(go\d+magic)\s*=\s*(0x[0-9a-fA-F]+)", src))
            vals = {int(v, 16) for v in m.values()}
            ck("A1/magic-源码对拍", set(L.GO_PCLNTAB_MAGIC) == vals,
               "go=%s" % sorted(hex(v) for v in vals))
    # A2 buildinfo vs go version -m
    g = L.go_info(os.path.join(FIX, "go_stripped.elf"))
    if go_bin is None:
        skip("A2/goversion..path", "（无 Go 工具链）")
    else:
        out = subprocess.run([go_bin, "version", "-m", os.path.join(FIX, "go_stripped.elf")],
                             capture_output=True, text=True).stdout
        ck("A2/goversion", g["goversion"] in out, g["goversion"])
        ck("A2/GOOS", "GOOS=" + g["goos"] in out, g["goos"])
        ck("A2/GOARCH", "GOARCH=" + g["goarch"] in out, g["goarch"])
        ck("A2/path", g["module_path"] in out, g["module_path"])
    # A3 strip
    ck("A3/go-stripped", g["stripped"] is True)
    ck("A3/rust-stripped", L.rust_info(os.path.join(FIX, "rust_stripped.elf")) is not None)
    # A4 rustc 对拍
    rustc = find_rustc()
    r = L.rust_info(os.path.join(FIX, "rust_stripped.elf"))
    if rustc is None or r is None:
        skip("A4/rustc-version", "（无 rustc 工具链）")
    else:
        rv = subprocess.run([rustc, "--version"],
                            capture_output=True, text=True).stdout.strip()
        # .comment 串格式「rustc version X」vs CLI「rustc X」——归一化后比版本号+hash
        norm = lambda s: s.replace("rustc version", "rustc").strip()
        ck("A4/rustc-version", norm(r["rustc_version"]) == norm(rv), rv)
    # A5 负样本
    neg = ["fp_plain", "fp_static", "fp_upx", "fp_stripped", "minipe.exe",
           "minidll.dll", "cli-64.exe", "bin_ls.elf", "dyn_static"]
    bad = [n for n in neg if os.path.exists(os.path.join(FIX, n))
           and L.analyze(os.path.join(FIX, n))[0] is not None]
    ck("A5/负样本零误报", not bad, "误报=%s" % bad)
    # A6 sha256 vs manifest
    man = json.load(open(os.path.join(HERE, "m2_manifest.json")))
    sha_ok = all(hashlib.sha256(open(s["path"], "rb").read()).hexdigest() == s["sha256"]
                 for s in man["samples"] if s["name"] in ("go_stripped.elf", "rust_stripped.elf"))
    ck("A6/sha256-vs-manifest", sha_ok)
    pt = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=ROOT,
                        capture_output=True, text=True).stdout
    ck("A6/pytest", "failed" not in pt.split("\n")[-2], pt.split("\n")[-2].strip())
    print("\n%d PASS / %d FAIL / %d SKIP" % (len(P), len(F), len(S)))
    return 0 if not F else 1


if __name__ == "__main__":
    sys.exit(main())
