#!/usr/bin/env python3
"""bench_die.py — binowl × Detect It Easy (diec) 对标（TASK_die_benchmark.md，2026-12-19）

原则：diec 的结论**不作信任根**——它同样是签名匹配，会漏也会错；两工具结论相同 ≠ 正确。
本脚本只做「双跑 + 列表 + 归类」，裁决靠人读字节证据（artifacts 里的对照表）。

期望来源（三路，互相独立）：
  A. tests/m2_manifest.json 的 expect（自构造样本，构造时刻用权威工具锁定）
  B. 2026-12-19_packedpe 的文件名前缀（加壳家族对照集，入库时的家族已知）
  C. 已字节级验证的事实（Encoder.1 两件的 UPX 头：2026-12-19 按 upx 源码 + 官方 upx --fileinfo 验证）
其余样本（theZoo PE、未加壳 ELF、未加壳对照件）不给家族期望，只并列两工具结论供阅读。

归类（class 列）：
  A 双方一致且正确            B binowl 对·diec 未报期望族
  C1 diec 对·binowl 表内漏报（真问题）   C2 diec 对·binowl 表外（已知不完备，非 bug）
  D 双方都未报期望族           0* 无独立期望（只供阅读）

用法：
  python3 tests/bench_die.py [--diec PATH] [--db DIR] [--out CSV] [--json PATH]
  diec 与签名库默认取 tools/die 下官方 release 的解包（Deb 包解开 + sysroot 里的 Qt5 库，不装进系统）。
退出码：0 跑完（不代表任何结论）/ 2 diec、签名库或样本目录不在。
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")  # 工作区根（相对本文件推算，不写本机绝对路径）
SAMP = os.path.join(WS, "learning", "samples")
DIE_ROOT = os.path.join(WS, "tools", "die")
DEFAULT_DIEC = os.path.join(DIE_ROOT, "deb", "usr", "bin", "diec")
DEFAULT_DB = os.path.join(DIE_ROOT, "deb", "usr", "lib", "die", "db")

DIE_KEYS = ("Packer", "Protector", "Virtual Machine", "Compiler", "Linker", "Library",
            "Installer", "Resource Editor", "Signer")
BINOWL_TABLE = ("UPX", "VMProtect", "Themida", "Enigma", "ASPack", "MPRESS")   # packers.PACKER_SECTION_SIGS
FAMS = BINOWL_TABLE + ("MEW", "FSG")


def diec_env():
    """diec 依赖 Qt5Core / Qt5Script / double-conversion，本机系统没有——库解在 tools/die/sysroot，
    用 LD_LIBRARY_PATH 指过去（不装进系统）。"""
    env = dict(os.environ)
    libdir = os.path.join(DIE_ROOT, "sysroot", "usr", "lib", "x86_64-linux-gnu")
    if os.path.isdir(libdir):
        env["LD_LIBRARY_PATH"] = libdir + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    return env


def binowl_verdicts(path):
    sys.path.insert(0, ROOT)
    from binowl import fingerprint as fp, packers
    data = open(path, "rb").read()
    pk = packers.detect_packer_family(data)
    try:
        f = fp.fingerprint(path)
    except Exception as e:  # noqa: BLE001 —— 对标脚本不吞结论，只记录
        f = {"family": "ERR:%s" % type(e).__name__, "compiler": None}
    return {
        "family": pk.get("family"),
        "semantic": pk.get("semantic"),
        "tier": pk.get("criteria_tier"),
        "adler": (pk.get("adler_check") or {}).get("match") if pk.get("adler_check") else None,
        "fp_family": f.get("family"),
        "compiler": f.get("compiler"),
    }


def diec_verdict(path, diec, db):
    t0 = time.perf_counter()
    try:
        r = subprocess.run([diec, "-D", db, path], capture_output=True, text=True, timeout=60,
                           env=diec_env())
        text, rc = r.stdout, r.returncode
    except subprocess.TimeoutExpired:
        text, rc = "", "timeout"
    dt = time.perf_counter() - t0
    # diec 每行以终端转义符开头（如 "\x1bPacker: UPX (5.02) …"）——不剥掉会解析成空，
    # 进而得出「diec 什么都没报」的假结论（2026-12-19 首跑即撞上，靠看 raw 抓出）
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]|\x1b", "", text)
    found = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(%s)\s*:\s*(.+?)\s*$" % "|".join(re.escape(k) for k in DIE_KEYS), line)
        if m:
            found.setdefault(m.group(1), []).append(m.group(2))
    packer = found.get("Packer") or found.get("Protector") or found.get("Virtual Machine") or []
    toolchain = found.get("Compiler") or found.get("Linker") or []
    return {"rc": rc, "seconds": round(dt, 3), "packer": packer, "toolchain": toolchain,
            "raw": [l.strip() for l in text.splitlines() if l.strip()][:8]}


def collect_samples():
    """→ [(path, expect_family, expect_note, group)]"""
    out = []
    man = json.load(open(os.path.join(HERE, "m2_manifest.json"), encoding="utf-8"))
    for s in man["samples"]:
        p = os.path.join(ROOT, s["path"])
        if os.path.exists(p):
            out.append((p, s["expect"].get("family") or None, "manifest expect", "fixture"))
    pp = os.path.join(SAMP, "2026-12-19_packedpe")
    if os.path.isdir(pp):
        for n in sorted(os.listdir(pp)):
            if not n.lower().endswith((".exe", ".dll")):
                continue
            head = n.split("__")[0].split("_")[0]        # "Enigma_Virtual_Box__…" → "Enigma"
            fam = {"ASPack": "ASPack", "Enigma": "Enigma", "FSG": "FSG", "MEW": "MEW",
                   "MPRESS": "MPRESS", "Themida": "Themida", "UPX": "UPX"}.get(head)
            out.append((os.path.join(pp, n), fam, "对照集文件名族", "packedpe"))
    em = os.path.join(SAMP, "2026-12-19_elfmalware")
    if os.path.isdir(em):
        for n in sorted(os.listdir(em)):
            # 全部样本件都进（含 3 个配对的未加壳原件 .v1 = 负对照）；只排除清单文件
            if n.startswith("_") or not os.path.isfile(os.path.join(em, n)):
                continue
            fam = "UPX" if n in ("Encoder1__i386_exe_static.elf", "Encoder1__x64_exe_static.elf") else None
            note = ("字节级已验证（UPX 头）" if fam else
                    "负对照：配对的未加壳原件（官方 upx -d 输出与之字节全等）" if n.endswith(".v1") else "无家族期望")
            out.append((os.path.join(em, n), fam, note, "elfmalware"))
    # theZoo 样本解在 staging/ 子目录（顶层是 zip 与校验文件）——2026-12-19 首跑只枚举顶层，
    # 9 个样本只进了 1 个附属文件，靠「分布可疑」回头查出
    tz = os.path.join(SAMP, "2026-12-19_thezoo", "staging")
    if os.path.isdir(tz):
        for n in sorted(os.listdir(tz)):
            p = os.path.join(tz, n)
            if os.path.isfile(p) and not n.startswith("."):
                out.append((p, None, "无家族期望（编译器对照）", "thezoo"))
    return out


def _norm(x):
    return x.lower().replace(" ", "") if x else ""


def classify(exp, bo, die):
    bf = bo["family"]
    df = die["packer"][0] if die["packer"] else None
    dfam = next((f for f in FAMS if df and _norm(f) in _norm(df)), None)
    if exp is None:
        if bf and dfam:
            return "0a 无独立期望·两工具各报家族"
        return "0b 无独立期望·仅 binowl 命中" if bf else ("0c 无独立期望·仅 diec 命中" if dfam
                                                        else "0d 无独立期望·两工具均未报家族")
    if bf == exp and dfam == exp:
        return "A 双方一致且正确"
    if bf == exp:
        return "B binowl 对·diec 未报期望族"
    if dfam == exp:
        return "C1 diec 对·binowl 表内漏报（真问题）" if exp in BINOWL_TABLE else "C2 diec 对·binowl 表外（已知不完备）"
    return "D 双方都未报期望族"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--diec", default=DEFAULT_DIEC)
    ap.add_argument("--db", default=DEFAULT_DB, help="DiE 签名库目录（diec -D）")
    ap.add_argument("--out", default=os.path.join(WS, "learning", "artifacts",
                                                  "die_benchmark_%s.csv" % time.strftime("%Y-%m-%d")))
    ap.add_argument("--json", default=os.path.join(WS, "learning", "artifacts",
                                                 "die_benchmark_%s.json" % time.strftime("%Y-%m-%d")))
    a = ap.parse_args()
    if not (os.path.isfile(a.diec) and os.access(a.diec, os.X_OK)):
        print("diec 不在或不可执行：%s（官方 release 解包，见 TASK_die_benchmark.md D1）" % a.diec)
        return 2
    if not os.path.isdir(a.db):
        print("签名库目录不在：%s" % a.db)
        return 2
    rows = []
    for (p, exp, note, group) in collect_samples():
        bo = binowl_verdicts(p)
        die = diec_verdict(p, a.diec, a.db)
        rows.append({"group": group, "file": os.path.basename(p), "path": p, "expect": exp,
                     "expect_note": note, "binowl": bo, "diec": die,
                     "class": classify(exp, bo, die)})
    cnt = {}
    for r in rows:
        cnt[r["class"]] = cnt.get(r["class"], 0) + 1
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("class,group,file,expect,binowl_family,binowl_semantic,binowl_compiler,diec_packer,"
                "diec_toolchain,diec_rc,diec_s\n")
        for r in rows:
            bo, die = r["binowl"], r["diec"]
            f.write(",".join('"%s"' % str(x).replace('"', "'") for x in (
                r["class"], r["group"], r["file"], r["expect"], bo["family"], bo["semantic"],
                bo["compiler"], "; ".join(die["packer"]), "; ".join(die["toolchain"]), die["rc"],
                die["seconds"])) + "\n")
    with open(a.json, "w", encoding="utf-8") as f:
        json.dump({"diec": a.diec, "db": a.db, "rows": rows, "summary": cnt}, f, ensure_ascii=False, indent=1)
    print("样本 %d | 分类：%s" % (len(rows), cnt))
    print("CSV  %s\nJSON %s" % (a.out, a.json))
    return 0


if __name__ == "__main__":
    sys.exit(main())
