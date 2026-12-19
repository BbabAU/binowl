#!/usr/bin/env python3
"""build_samples.py — M2 fingerprint 样本采集器（Vibe Coding 融合首战 #1，2026-11-16）

三段式纪律（SPEC → 生成 → postcheck）：

[SPEC] 重建 6 个构造样本 + 登记 10 个既有 fixtures，共 16 样本（3 正 13 负）。
  manifest schema（tests/fixtures/m2_manifest.json）：
    samples[]: {name, path, kind(elf|pe|...), build_cmd, sha256,
                expect:{family, packer_version, compiler, stripped},
                expect_source}
  期望值在【构造时刻】以权威工具输出动态锁定（readelf -p .comment 原串 /
  readelf -S SYMTAB 有无 / parse_rich_header），postcheck 时重跑权威命令比对
  ——manifest 是期望快照，postcheck 是可证伪复核，二者独立。

[生成] (--build) gcc/strip/upx 构造；UPX 路径 --upx 可覆盖，默认 /tmp/upx-5.0.2-amd64_linux/upx
  （不存在时回退到 PATH 中的 upx）。

[postcheck] (--check) 逐样本：
  a) sha256 与 manifest 一致
  b) family=UPX 样本：文件含 b"UPX!" AND (ELF: e_shnum==0 | PE: 节名含 UPX0+UPX1)
  c) 未加壳 ELF：readelf -p .comment 串 == manifest.compiler（含双 None）；
     readelf -S SYMTAB 有无 == manifest.stripped
  d) 未加壳 PE：parse_rich_header 是否为 None ⇔ manifest.compiler 是否为 None
  输出逐行 PASS/FAIL + 总计数；任何 FAIL → exit 1。

调用语义（2026-12-19 事故后修订——此前脚本无参数解析，「任何调用」都会重建
fixtures 并重写 manifest；为「看用法」跑一次 --help 就覆盖掉了其他脚本追加的
清单条目，只能从前一天快照恢复）：
  无参数        只打印本用法摘要，零副作用（默认安全）
  --build       真正重建 16 个受管样本；清单里**不受本脚本管理的条目原样保留**
               （按原顺序），写前先备份为 m2_manifest.json.bak
  --check       只读复核清单全部条目（kind 以 elf 开头即按 ELF 规则）
  --upx PATH    指定 upx 路径
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(ROOT, "tests", "fixtures")
SRC = os.path.join(HERE, "src")
MANIFEST = os.path.join(HERE, "m2_manifest.json")  # 不入 fixtures：保持"fixtures=纯二进制"语义（D1 断言遍历该目录）
MANIFEST_BAK = MANIFEST + ".bak"
FP_C = os.path.join(SRC, "fp.c")

# ---- [SPEC] 样本清单（kind, build 步骤列表）----
CONSTRUCTED = [
    # (name, kind, [(cmd...), ...], family, expect_source)
    ("fp_plain", "elf", [("gcc", "-o", "@OUT", FP_C)], None,
     "readelf -p .comment / readelf -S"),
    ("fp_stripped", "elf", [("gcc", "-o", "@OUT", FP_C), ("strip", "@OUT")], None,
     "strip 保留 .comment（实测）；symtab 无"),
    ("fp_static", "elf", [("gcc", "-static", "-o", "@OUT", FP_C)], None,
     "readelf -p .comment / readelf -S"),
    ("fp_upx", "elf", [("upx", "-o", "@OUT", "@FIX/fp_plain")], "UPX",
     "UPX! 魔数 + e_shnum==0 + $Id: UPX 5.02"),
    ("fp_upx_static", "elf", [("upx", "-o", "@OUT", "@FIX/fp_static")], "UPX",
     "UPX! 魔数 + e_shnum==0 + $Id: UPX 5.02"),
    ("cli64_upx.exe", "pe", [("upx", "-o", "@OUT", "@FIX/cli-64.exe")], "UPX",
     "节名 UPX0+UPX1 + UPX! 魔数；Rich 跨壳幸存"),
]

# 既有 fixtures（name, kind, family 期望）
PREEXISTING = [
    ("bin_ls.elf", "elf", None), ("dyn_pie", "elf", None),
    ("dyn_nopie", "elf", None), ("dyn_static", "elf", None),
    ("dyn_norelro", "elf", None), ("dyn_execstack", "elf", None),
    ("minipe.exe", "pe", None), ("minidll.dll", "pe", None),
    ("minipe_fakerich.exe", "pe", None), ("cli-64.exe", "pe", None),
]

MANAGED = [s[0] for s in CONSTRUCTED] + [s[0] for s in PREEXISTING]   # 本脚本「管理」的 16 个名字
UPX_DEFAULT = "/tmp/upx-5.0.2-amd64_linux/upx"


def sha256(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return r


def readelf_comment(path):
    """权威：readelf -p .comment 首条字符串（无节 → None）"""
    r = run(["readelf", "-p", ".comment", path])
    m = re.search(r"\[\s*\d+\]\s+(GCC: .+)", r.stdout)
    return m.group(1) if m else None


def readelf_stripped(path):
    """权威：readelf -S 有无 SYMTAB 节（节表缺失 → None）"""
    r = run(["readelf", "-S", path])
    if "There are no sections in this file" in r.stdout:
        return None
    return ("SYMTAB" not in r.stdout)


def elf_shnum(path):
    """e_shnum 偏移按 class：ELF64@0x3C / ELF32@0x30。
    2026-12-19 修正：原写 0x2C（那是 e_phnum）——与 fingerprint 同源的记忆错误第三份拷贝，
    受管样本无 32 位件故未发作；真实样本踩出 fingerprint 那份后一并改正。"""
    d = open(path, "rb").read(0x40)
    assert d[:4] == b"\x7fELF"
    off = 0x3C if d[4] == 2 else 0x30
    return struct.unpack_from("<H", d, off)[0]


def pe_section_names(path):
    d = open(path, "rb").read()
    e = struct.unpack_from("<I", d, 0x3C)[0]
    n = struct.unpack_from("<H", d, e + 6)[0]
    optsz = struct.unpack_from("<H", d, e + 20)[0]
    off = e + 24 + optsz
    return [d[off + i * 40:off + i * 40 + 8].rstrip(b"\x00").decode(errors="replace")
            for i in range(n)]


def upx_version_of(path):
    m = re.search(rb"\$Id: UPX (\d+\.\d+)", open(path, "rb").read())
    return m.group(1).decode() if m else None


def rich_compiler_of(path):
    """M2.2：PE compiler 期望锁定——用权威 pairs 独立重解码（判据与
    fingerprint.decode_rich_compiler 同规格；独立性由 verify 的"期望表 vs
    fingerprint 输出"对拍与 postcheck 的"manifest vs 权威 pairs 重解码"双向保持）"""
    sys.path.insert(0, ROOT)
    from binowl import pe, fingerprint
    d = open(path, "rb").read()
    e = struct.unpack_from("<I", d, 0x3C)[0]
    rich = pe.parse_rich_header(d, e)
    if rich is None:
        return None
    return fingerprint.decode_rich_compiler(rich["pairs"])[1]


def is_elf(kind):
    """kind 以 elf 开头（elf / elf-go / elf-rust）即按 ELF 规则复核。
    2026-12-19 修正：此前只认 == "elf"，Go/Rust 样本落进 PE 分支 → 对 ELF 调用
    Rich 解码恒得 None → rust_stripped.elf 永远 FAIL（「只认自己 16 个样本」局限的真因）。"""
    return kind.startswith("elf")


def merge_manifest(new_samples, old_man):
    """保留不受本脚本管理的条目：按旧清单原顺序排列；受管条目换新；
    旧清单里没出现过的受管条目按脚本内顺序追加。返回 (samples, kept_names)。"""
    new_by = {s["name"]: s for s in new_samples}
    seen, out = set(), []
    for old in (old_man or {}).get("samples", []):
        n = old["name"]
        if n in new_by:
            out.append(new_by[n])
        elif n not in MANAGED:
            out.append(old)                      # 不受管 → 原样保留
        seen.add(n)
    for s in new_samples:
        if s["name"] not in seen:
            out.append(s)
    kept = [s["name"] for s in out if s["name"] not in MANAGED]
    return out, kept


def build(upx):
    os.makedirs(SRC, exist_ok=True)
    with open(FP_C, "w") as f:  # SPEC 内置源码：足够小 + 有可压缩冗余
        f.write('#include <stdio.h>\n#include <string.h>\n'
                'int check(const char*p){int s=0;for(int i=0;i<(int)strlen(p);i++)'
                's=(s*31+p[i])%1000000007;return s==123456789;}\n'
                'int main(int c,char**v){if(c>1&&check(v[1]))puts("OK");'
                'else puts("NO");return 0;}\n')
    samples = []
    for name, kind, steps, family, src_note in CONSTRUCTED:
        out = os.path.join(FIX, name)
        if os.path.exists(out):
            os.remove(out)  # 幂等：重跑时 UPX 拒绝覆盖既有目标（FileAlreadyExistsException）
        for step in steps:
            cmd = [upx if c == "upx" else c for c in step]
            cmd = [c.replace("@OUT", out).replace("@FIX", FIX) for c in cmd]
            r = run(cmd)
            if r.returncode != 0:
                print("BUILD FAIL: %s\n%s" % (name, r.stdout + r.stderr), file=sys.stderr)
                return None
        samples.append(dict(name=name, kind=kind, build_cmd=" && ".join(" ".join(s) for s in steps),
                            expect=lock_expect(out, kind, family, src_note)))
    for name, kind, family in PREEXISTING:
        p = os.path.join(FIX, name)
        samples.append(dict(name=name, kind=kind, build_cmd="(preexisting fixture)",
                            expect=lock_expect(p, kind, family, "readelf/parse_rich 实测")))
    for s in samples:
        s["path"] = "tests/fixtures/" + s["name"]
        s["sha256"] = sha256(os.path.join(FIX, s["name"]))
    old_man = None
    if os.path.exists(MANIFEST):
        if os.path.getsize(MANIFEST) > 0:
            old_man = json.load(open(MANIFEST))
        shutil.copy2(MANIFEST, MANIFEST_BAK)    # 写前备份（可回滚）
    samples, kept = merge_manifest(samples, old_man)
    man = {"generated": datetime.datetime.now().isoformat(timespec="seconds"),
           "toolchain": {"gcc": run(["gcc", "--version"]).stdout.splitlines()[0],
                         "upx": run([upx, "--version"]).stdout.splitlines()[0]},
           "samples": samples}
    with open(MANIFEST, "w") as f:
        json.dump(man, f, indent=1, ensure_ascii=False)
    print("built %d managed samples; manifest -> %s (%d entries; unmanaged kept: %s)"
          % (len(MANAGED), MANIFEST, len(samples), ", ".join(kept) or "none"))
    return man


def lock_expect(path, kind, family, src_note):
    """构造时刻以权威输出锁定期望三元组（动态、可证伪）"""
    exp = {"family": family, "packer_version": None, "compiler": None, "stripped": None}
    if family == "UPX":
        exp["packer_version"] = upx_version_of(path)
    if is_elf(kind):
        if not family:  # 未加壳才有节表可查
            exp["compiler"] = readelf_comment(path)
            exp["stripped"] = readelf_stripped(path)
    else:
        exp["compiler"] = rich_compiler_of(path)
    exp["_source"] = src_note
    return exp


def check(man):
    npass = nfail = 0
    for s in man["samples"]:
        p = os.path.join(ROOT, s["path"])
        errs = []
        if not os.path.exists(p):
            errs.append("file missing")
        else:
            if sha256(p) != s["sha256"]:
                errs.append("sha256 mismatch")
            exp = s["expect"]
            data = open(p, "rb").read()
            if exp["family"] == "UPX":
                if b"UPX!" not in data:
                    errs.append("family=UPX but no UPX! magic")
                if is_elf(s["kind"]) and elf_shnum(p) != 0:
                    errs.append("family=UPX but shnum!=0")
                if s["kind"] == "pe":
                    names = pe_section_names(p)
                    if "UPX0" not in names or "UPX1" not in names:
                        errs.append("family=UPX but no UPX0/UPX1 sections")
                if is_elf(s["kind"]):
                    v = upx_version_of(p)
                    if v != exp["packer_version"]:
                        errs.append("packer_version %r != %r" % (v, exp["packer_version"]))
            else:
                if is_elf(s["kind"]):
                    c, st = readelf_comment(p), readelf_stripped(p)
                    if c != exp["compiler"]:
                        errs.append("compiler %r != %r" % (c, exp["compiler"]))
                    if st != exp["stripped"]:
                        errs.append("stripped %r != %r" % (st, exp["stripped"]))
                else:
                    rc = rich_compiler_of(p)
                    if exp["compiler"] != rc:
                        errs.append("redecode=%r vs compiler=%r" % (rc, exp["compiler"]))
        if errs:
            nfail += 1
            print("FAIL %-22s %s" % (s["name"], "; ".join(errs)))
        else:
            npass += 1
            print("PASS %-22s family=%s compiler=%s stripped=%s" %
                  (s["name"], exp.get("family"), exp.get("compiler"), exp.get("stripped")))
    print("postcheck: %d/%d PASS" % (npass, npass + nfail))
    return 0 if nfail == 0 else 1


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="build_samples.py",
        description="M2 fingerprint 样本采集器。无参数只打印本用法、零副作用；"
                    "重建须显式 --build（保留清单里不受本脚本管理的条目）；--check 只读复核。",
        epilog="默认安全是 2026-12-19 事故后加的：此前「任何调用」都会重建并覆盖清单。",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", action="store_true", help="重建 16 个受管样本并重写清单（不受管条目保留）")
    ap.add_argument("--check", action="store_true", help="只读复核清单全部条目")
    ap.add_argument("--upx", default=UPX_DEFAULT, help="upx 路径（默认 %s）" % UPX_DEFAULT)
    a = ap.parse_args(argv)
    upx = a.upx if os.path.exists(a.upx) else (shutil.which("upx") or a.upx)
    if a.check and a.build:
        ap.error("--check 与 --build 互斥")
    if a.check:
        return check(json.load(open(MANIFEST)))
    if not a.build:
        ap.print_help()
        return 0
    man = build(upx)
    return 1 if man is None else check(man)


if __name__ == "__main__":
    sys.exit(main())
