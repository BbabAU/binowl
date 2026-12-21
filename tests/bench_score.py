#!/usr/bin/env python3
"""bench_score.py — 校准回路 v1 评分器（TASK_calibration_loop.md A2，2026-12-19）

做什么：对一个评测集逐样本跑 binowl，按**判据族**分别报召回率 / 误报率，输出 JSON + 可读表。

口径（先写后做，变更须记 CHANGELOG）：
  - 期望只来自权威源：构造时刻的权威工具输出（m2_manifest）、对照集入库时的已知家族、
    readelf -h / -d（ELF 事实）、系统 elf.h（EM_/ET_ 常量）。**不来自 binowl，不把 DiE 当信任根。**
  - 壳家族（family）：期望为 positive:<族> 计召回（TP/FN）；期望为 negative（已知未加壳）计误报
    （FP/TN）；期望 unknown 的样本**不计分**，单独列出（测不准就说测不准）。
    族名按对照集口径归一（VMProtect/Themida/Enigma/ASPack/MPRESS/UPX/MEW/FSG）。
  - ELF 事实（machine / type / entry / needed）：逐字段对 readelf；readelf 报出而 elf.h 不认识的
    machine 名 → 该样本 machine 记 unjudged，不记失败也不记通过。
  - 工具链（compiler）：期望来自 manifest 的 expect.compiler（自构造样本，构造时锁定）；
    无期望的不计分。Rust 样本期望是 GCC（.comment 为链接器副作用，M2.6 已定标）——如实按字符串比。
  - 误报率分母 = 期望为负的样本数；召回率分母 = 期望为正的样本数。分母为 0 时输出 null（不是 0%）。

评测集文件（tests/bench/sets/*.json）：
  {"name": "...", "sealed": true/false, "sealed_at": "...", "samples": [
     {"path": "...", "sha256": "...", "family": {"status": "positive|negative|unknown", "value": "UPX",
      "source": "..."}, "compiler": {"value": "...", "source": "..."} | null}]}
  ELF 事实期望不写进集文件：封存工具（seal）另行落盘，评分器有 --elf-expect 时读它（留出集必须用），
  否则现跑 readelf（开发集口径）。

用法：
  python3 tests/bench_score.py --set tests/bench/sets/dev_existing.json [--json OUT] [--table OUT]
  python3 tests/bench_score.py --build-dev      # 用现有样本生成开发集（期望来自 manifest / 对照集口径）
退出码：0 跑完（不代表分数好坏）/ 2 集文件缺失或 sha256 对不上（集被改动 → 拒绝评分）。
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
SETDIR = os.path.join(HERE, "bench", "sets")
WS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")  # 工作区根（相对本文件推算，不写本机绝对路径）
SAMP = os.path.join(WS, "learning", "samples")
ELF_H = "/usr/include/elf.h"
MANIFEST = os.path.join(HERE, "m2_manifest.json")

FAMILY_ALIASES = {"vmp": "VMProtect", "vmprotect": "VMProtect", "themida": "Themida",
                  "enigma": "Enigma", "aspack": "ASPack", "mpress": "MPRESS", "upx": "UPX",
                  "mew": "MEW", "fsg": "FSG",
                  "nspack": "NSPack", "pecompact": "PECompact", "winupack": "WinUpack",
                  "petite": "PEtite", "rlpack": "RLPack", "telock": "TELock",
                  "midgetpack": "MidgetPack", "pakkero": "Pakkero", "ward": "Ward", "ezuri": "Ezuri"}
ELF_FIELDS = ("machine", "type", "entry", "needed")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------- 权威期望：readelf + elf.h ----------
def elfh_consts(prefix):
    out = {}
    with open(ELF_H, encoding="utf-8", errors="replace") as f:
        for m in re.finditer(r"^#define\s+(%s_\w+)\s+(\d+)" % prefix, f.read(), re.M):
            out[m.group(1)] = int(m.group(2))
    return out


EM = elfh_consts("EM")
ET = elfh_consts("ET")
READ_ELF = subprocess.run(["readelf", "--version"], capture_output=True, text=True).stdout.splitlines()[0]


def readelf_expect(path):
    """→ {field: value | "UNJUDGED:<原因>"}，外加 _source。readelf 自己读不出时全部 UNJUDGED。"""
    h = subprocess.run(["readelf", "-h", path], capture_output=True, text=True).stdout
    d = subprocess.run(["readelf", "-d", path], capture_output=True, text=True).stdout
    exp = {"_source": READ_ELF + " (-h/-d) + elf.h"}
    # readelf -h 每行有大量前导空格——锚 ^Type: 不带 \s* 会全部落空（2026-12-19 首跑即踩：三个字段全 unjudged）
    m = re.search(r"^\s*Machine:\s+(.+?)\s*$", h, re.M)
    machine = None
    if m:
        name = m.group(1)
        # readelf 的机器名与 elf.h 的宏名不是一套写法：用一张显式对照表，表外一律 UNJUDGED
        table = {"Advanced Micro Devices X86-64": "EM_X86_64", "Intel 80386": "EM_386", "ARM": "EM_ARM",
                 "AArch64": "EM_AARCH64", "MIPS R3000": "EM_MIPS", "PowerPC": "EM_PPC",
                 "Sparc": "EM_SPARC", "Motorola m68k": "EM_68K", "RISC-V": "EM_RISCV", "IBM S/390": "EM_S390"}
        key = next((v for k, v in table.items() if name.startswith(k)), None)
        machine = EM[key] if key in EM else "UNJUDGED:machine名不在对照表:%s" % name
    exp["machine"] = machine if machine is not None else "UNJUDGED:readelf无Machine行"
    m = re.search(r"^\s*Type:\s+(\w+)", h, re.M)
    exp["type"] = ET.get("ET_" + m.group(1)) if m and ("ET_" + m.group(1)) in ET else "UNJUDGED:readelf无Type"
    m = re.search(r"^\s*Entry point address:\s+(\S+)", h, re.M)
    try:
        exp["entry"] = int(m.group(1), 0) if m else "UNJUDGED:readelf无Entry"
    except ValueError:
        exp["entry"] = "UNJUDGED:Entry非数值"
    # readelf 2.44 的行形如 "(NEEDED)   Shared library: [libc.so.6]"——不带 "Shared library:" 会把
    # 说明文字当库名（R54：对拍正则绑定权威工具的实际输出，首跑必须看原始输出）
    exp["needed"] = sorted(re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", d))
    if not exp["needed"] and "(NEEDED)" in d:
        exp["needed"] = "UNJUDGED:readelf NEEDED 行格式不识别"
    return exp


# ---------- binowl 实测 ----------
def binowl_facts(path):
    from binowl import elf
    r = elf.parse(path)
    needed = (r.get("dynamic") or {}).get("needed") or []
    return {"machine": r["machine"], "type": r["type"], "entry": r["entry"], "needed": sorted(needed)}


ABLATE = False   # --ablate-section-names：节名抹除消融（校准回路第二段 C1/C6）


def ablate_section_names(data):
    """把 PE 节表里每个 8 字节节名清零（其余字节不动）→ 新 bytes。非 PE / 读不出节表 → 原样返回。

    用途：量「节名被改名或抹除后，判据还剩多少」。只动节名，入口点与节属性不变。
    """
    import struct
    if data[:2] != b"MZ":
        return data
    try:
        lf = struct.unpack_from("<I", data, 0x3C)[0]
        if data[lf:lf + 4] != b"PE\x00\x00":
            return data
        n = struct.unpack_from("<H", data, lf + 6)[0]
        off = lf + 24 + struct.unpack_from("<H", data, lf + 20)[0]
        out = bytearray(data)
        for i in range(n):
            a = off + i * 40
            if a + 8 > len(out):
                break
            out[a:a + 8] = b"\x00" * 8
        return bytes(out)
    except (struct.error, IndexError):
        return data


def binowl_family(path):
    from binowl import packers
    data = open(path, "rb").read()
    if ABLATE:
        # ELF 文件用 ELF 侧的节名抹除（清零 .shstrtab 内容），PE 用 PE 侧的（清零节名字段）
        data = ablate_elf_section_names(data) if data[:4] == b"\x7fELF" else ablate_section_names(data)
    r = packers.detect_packer_family(data)
    return r.get("family"), r.get("criteria_tier")


def binowl_compiler(path):
    from binowl import fingerprint
    return fingerprint.fingerprint(path).get("compiler")


def ablate_elf_section_names(data):
    """ELF 侧的节名抹除：把节名字符串表（.shstrtab 指向的那一节）的内容整节清零，节表结构不动。
    ELF 壳大多不混淆节名（保留原名或整表清零），所以这一步检验的是「判据是否依赖节名字符串」。
    结构读不出（ELF32 / 截断文件）→ 原样返回，与 PE 版同一兜底。"""
    import struct
    try:
        if data[:4] != b"\x7fELF" or len(data) < 64 or data[4] != 2:
            return data
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shnum = struct.unpack_from("<H", data, 60)[0]
        shstrndx = struct.unpack_from("<H", data, 62)[0]
        if not shoff or not shnum or shstrndx >= shnum:
            return data
        a = shoff + shstrndx * 64
        off, size = struct.unpack_from("<QQ", data, a + 24)
        if not off or not size or off + size > len(data):
            return data
        d = bytearray(data)
        d[off:off + size] = b"\x00" * size
        return bytes(d)
    except (struct.error, IndexError):
        return data


def resolve(path):
    """相对路径的解析顺序：仓库根（分发集内的 fixtures）→ 源码树在本工作区的原位置（集文件里
    「../samples/x」是相对源码树向上跳一级，克隆到别处时只有这样才落得到 learning/samples）→ 工作区根。
    2026-12-19 验收修：此前只相对仓库根解析——克隆等价模拟里评测集测试假失败 2 条，
    而克隆模拟是周五推送前的闸门。"""
    if os.path.isabs(path):
        return path
    p = os.path.join(ROOT, path)
    if os.path.exists(p):
        return p
    for base in (os.path.join(WS, "learning", "rekit"), WS):
        q = os.path.normpath(os.path.join(base, path))
        if os.path.exists(q):
            return q
    return p


# ---------- 评分 ----------
def score(bench, elf_expect):
    rows = []
    fam = {"TP": [], "FN": [], "FP": [], "TN": [], "unjudged": []}
    elff = {f: {"ok": 0, "bad": [], "unjudged": 0, "n": 0} for f in ELF_FIELDS}
    comp = {"ok": 0, "bad": [], "n": 0}
    for s in bench["samples"]:
        path = resolve(s["path"])
        row = {"sample": os.path.basename(path)}
        # 壳家族
        famexp = s.get("family") or {"status": "unknown"}
        got, tier = binowl_family(path)
        got_n = FAMILY_ALIASES.get((got or "").lower(), got)
        st, val = famexp.get("status"), famexp.get("value")
        if st == "positive":
            res = "TP" if got_n == val else "FN"
            fam[res].append(row["sample"] + (" (got %s)" % got if got else " (got none)"))
        elif st == "negative":
            res = "FP" if got else "TN"
            fam[res].append(row["sample"] + (" (got %s)" % got if got else ""))
        else:
            fam["unjudged"].append(row["sample"])
            res = "unjudged"
        row["family"] = {"expect": (st + (":" + val if val else "")), "got": got, "tier": tier, "result": res}
        # ELF 事实
        if os.path.exists(path) and open(path, "rb").read(4) == b"\x7fELF":
            b = binowl_facts(path)
            e = elf_expect[path]
            row["elf"] = {}
            for f in ELF_FIELDS:
                ev, gv = e[f], b[f]
                elff[f]["n"] += 1
                if isinstance(ev, str) and ev.startswith("UNJUDGED"):
                    elff[f]["unjudged"] += 1
                    row["elf"][f] = "unjudged"
                elif ev == gv:
                    elff[f]["ok"] += 1
                    row["elf"][f] = "ok"
                else:
                    elff[f]["bad"].append("%s (readelf=%r binowl=%r)" % (row["sample"], ev, gv))
                    row["elf"][f] = "BAD"
        # 工具链
        cexp = s.get("compiler")
        if cexp and cexp.get("value"):
            gv = binowl_compiler(path)
            comp["n"] += 1
            if gv == cexp["value"]:
                comp["ok"] += 1
                row["compiler"] = "ok"
            else:
                comp["bad"].append("%s (expect=%r got=%r)" % (row["sample"], cexp["value"], gv))
                row["compiler"] = "BAD"
        rows.append(row)
    rate = lambda a, b: round(100.0 * a / b, 1) if b else None  # noqa: E731
    summary = {
        "set": bench["name"], "sealed": bench.get("sealed", False), "n_samples": len(bench["samples"]),
        "section_names_ablated": ABLATE,
        "packer": {"recall_pct": rate(len(fam["TP"]), len(fam["TP"]) + len(fam["FN"])),
                   "false_alarm_pct": rate(len(fam["FP"]), len(fam["FP"]) + len(fam["TN"])),
                   "TP": len(fam["TP"]), "FN": fam["FN"], "FP": fam["FP"], "TN": len(fam["TN"]),
                   "unjudged": len(fam["unjudged"])},
        "elf_facts": {f: {"accuracy_pct": rate(v["ok"], v["n"] - v["unjudged"]), "ok": v["ok"],
                          "bad": v["bad"], "unjudged": v["unjudged"], "n": v["n"]} for f, v in elff.items()},
        "compiler": {"accuracy_pct": rate(comp["ok"], comp["n"]), "ok": comp["ok"], "bad": comp["bad"],
                     "n": comp["n"]},
        "generated_by": "bench_score.py", "readelf": READ_ELF,
    }
    return summary, rows


def table(summary):
    p, e, c = summary["packer"], summary["elf_facts"], summary["compiler"]
    fmt = lambda x: "n/a" if x is None else "%.1f%%" % x  # noqa: E731
    out = ["评测集 %s（sealed=%s，%d 样本）" % (summary["set"], summary["sealed"], summary["n_samples"]), "",
           "判据族            指标        结果     明细",
           "壳家族            召回率      %-8s  TP=%d FN=%d" % (fmt(p["recall_pct"]), p["TP"], len(p["FN"])),
           "壳家族            误报率      %-8s  FP=%d TN=%d（不计分 %d）" % (fmt(p["false_alarm_pct"]), len(p["FP"]), p["TN"], p["unjudged"])]
    for f in ELF_FIELDS:
        v = e[f]
        out.append("ELF %-13s 准确率      %-8s  ok=%d bad=%d unjudged=%d" % (f, fmt(v["accuracy_pct"]), v["ok"], len(v["bad"]), v["unjudged"]))
    out.append("工具链(compiler)  准确率      %-8s  ok=%d bad=%d" % (fmt(c["accuracy_pct"]), c["ok"], len(c["bad"])))
    for title, items in (("FN", p["FN"]), ("FP", p["FP"]), *[("ELF %s BAD" % f, e[f]["bad"]) for f in ELF_FIELDS], ("compiler BAD", c["bad"])):
        for it in items:
            out.append("  [%s] %s" % (title, it))
    return "\n".join(out)


def load_set(name):
    p = name if os.path.isabs(name) else os.path.join(SETDIR, name)
    if not os.path.exists(p):
        print("集文件不存在：%s" % p, file=sys.stderr)
        sys.exit(2)
    bench = json.load(open(p, encoding="utf-8"))
    bad = []
    for s in bench["samples"]:
        fp_ = resolve(s["path"])
        if not os.path.exists(fp_) or sha256(fp_) != s["sha256"]:
            bad.append(s["path"])
    if bad:
        print("集完整性校验失败（样本缺失或 sha256 不符，拒绝评分）：\n  " + "\n  ".join(bad), file=sys.stderr)
        sys.exit(2)
    return bench


def build_dev(out_name="dev_existing.json"):
    """开发集（非留出）：期望来自 m2_manifest（构造时锁定）与对照集入库口径。"""
    samples = []
    man = json.load(open(MANIFEST, encoding="utf-8"))
    for s in man["samples"]:
        p = os.path.join(ROOT, s["path"])
        if not os.path.exists(p):
            continue
        fam = s["expect"].get("family")
        samples.append({"path": s["path"], "sha256": sha256(p),
                        "family": {"status": "positive" if fam else "negative", "value": fam,
                                   "source": "m2_manifest expect（构造时权威工具锁定）"},
                        "compiler": ({"value": s["expect"]["compiler"], "source": "m2_manifest expect"}
                                     if s["expect"].get("compiler") else None)})
    pp = os.path.join(SAMP, "2026-12-19_packedpe")
    for n in sorted(os.listdir(pp)):
        if not n.lower().endswith((".exe", ".dll")):
            continue
        head = n.split("__")[0].split("_")[0]      # "Enigma_Virtual_Box" → "Enigma"
        if head == "not-packed":
            fam = {"status": "negative", "value": None, "source": "对照集 not-packed（入库口径）"}
        else:
            fam = {"status": "positive", "value": FAMILY_ALIASES.get(head.lower()),
                   "source": "对照集文件名族（入库口径；非字节级验证）"}
        p = os.path.join(pp, n)
        samples.append({"path": os.path.relpath(p, ROOT), "sha256": sha256(p), "family": fam, "compiler": None})
    # 2026-12-19 壳族覆盖扩大（先封存后推导）：NSPack / PECompact / WinUpack 的推导用开发样本。
    # 留出集里的同族样本是另外的文件，封存在推导之前（holdout_v3）。
    # 第三批（TASK_calibration_b3.md）R1 的开发材料也放在这个目录里，文件名带 `_2` 后缀
    # （如 Themida_2__themida_7z.exe）——解析族名时去掉这个后缀。
    # 第二批（PEtite / RLPack / TELock）的样本在 `2026-12-19_newfam_dev2/`，第二批暂停期间不进开发集。
    nf = os.path.join(SAMP, "2026-12-19_newfam_dev")
    if os.path.isdir(nf):
        for n in sorted(os.listdir(nf)):
            head = re.sub(r"_\d+$", "", n.split("__")[0])
            p = os.path.join(nf, n)
            samples.append({"path": os.path.relpath(p, ROOT), "sha256": sha256(p),
                            "family": {"status": "positive", "value": head,
                                       "source": "dataset-packed-pe 入库目录族名（推导用开发样本）"},
                            "compiler": None})
    # 第二批（PEtite / RLPack / TELock）恢复（PLAN_2026-12-22.md 批次 B）：样本目录并入开发集。
    nf2 = os.path.join(SAMP, "2026-12-19_newfam_dev2")
    if os.path.isdir(nf2):
        for n in sorted(os.listdir(nf2)):
            head = n.split("__")[0]
            p = os.path.join(nf2, n)
            samples.append({"path": os.path.relpath(p, ROOT), "sha256": sha256(p),
                            "family": {"status": "positive", "value": FAMILY_ALIASES.get(head.lower(), head),
                                       "source": "dataset-packed-pe 入库目录族名（推导用开发样本）"},
                            "compiler": None})
    # 2026-12-22 ELF 壳家族第一批（TASK_elf_families_b1.md）：MidgetPack / Pakkero / Ward 的推导用
    # 开发样本，来自 dataset-packed-elf（标签=目录名，入库口径，无官方工具可复核）。
    ef = os.path.join(SAMP, "2026-12-22_elfdev")
    if os.path.isdir(ef):
        for n in sorted(os.listdir(ef)):
            head = n.split("__")[0]
            p = os.path.join(ef, n)
            samples.append({"path": os.path.relpath(p, ROOT), "sha256": sha256(p),
                            "family": {"status": "positive", "value": FAMILY_ALIASES.get(head.lower(), head),
                                       "source": "dataset-packed-elf 入库目录族名（推导用开发样本）"},
                            "compiler": None})
    bench = {"name": "dev_existing", "sealed": False, "sealed_at": None,
             "note": "开发集：判据开发过程中反复读过的样本。只用于看趋势，不作泛化证明。",
             "samples": samples}
    p = os.path.join(SETDIR, out_name)
    json.dump(bench, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("开发集已写入 %s（%d 样本）" % (p, len(samples)))


def main():
    ap = argparse.ArgumentParser(description="校准回路评分器")
    ap.add_argument("--set", help="集文件名（tests/bench/sets/ 下）或绝对路径")
    ap.add_argument("--elf-expect", help="封存的 ELF 事实期望 JSON（留出集必填）")
    ap.add_argument("--json", help="汇总 JSON 输出路径")
    ap.add_argument("--table", help="可读表输出路径")
    ap.add_argument("--build-dev", action="store_true", help="生成开发集")
    ap.add_argument("--history", help="评分记录追加到该 jsonl（校准回路趋势线数据源）")
    ap.add_argument("--ablate-section-names", action="store_true",
                    help="节名抹除消融：清零 PE 节名后再判定（量节名判据失效后还剩多少）")
    ap.add_argument("--note", default="", help="写进 history 行的说明（如「B2 入表后」）")
    a = ap.parse_args()
    global ABLATE
    ABLATE = a.ablate_section_names
    if a.build_dev:
        build_dev()
        return
    if not a.set:
        ap.error("需要 --set 或 --build-dev")
    bench = load_set(a.set)
    if bench.get("sealed") and not a.elf_expect:
        print("留出集必须提供 --elf-expect（封存的期望），评分器不现算", file=sys.stderr)
        sys.exit(2)
    stored = json.load(open(a.elf_expect, encoding="utf-8")) if a.elf_expect else {}
    expect = {}
    for s in bench["samples"]:
        path = resolve(s["path"])
        if open(path, "rb").read(4) == b"\x7fELF":
            if bench.get("sealed") and s["sha256"] not in stored:
                # 留出集的期望必须来自封存件——缺了就现算等于把「封存」悄悄绕过去（2026-12-19 复核时发现）
                print("留出集样本缺少封存的 ELF 期望（拒绝现算）：%s" % s["path"], file=sys.stderr)
                sys.exit(2)
            expect[path] = stored.get(s["sha256"]) or readelf_expect(path)
    summary, rows = score(bench, expect)
    t = table(summary)
    print(t)
    if a.json:
        json.dump({"summary": summary, "rows": rows}, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    if a.table:
        open(a.table, "w", encoding="utf-8").write(t + "\n")
    if a.history:
        # 校准回路 A3：每次评分追加一行（append-only——趋势线要的正是「每次评分」的序列）
        import datetime
        p_r = summary["packer"]
        rec = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "set": summary["set"],
               "sealed": summary["sealed"], "n_samples": summary["n_samples"],
               "recall_pct": p_r["recall_pct"], "false_alarm_pct": p_r["false_alarm_pct"],
               "n_pos": p_r["TP"] + len(p_r["FN"]), "n_neg": p_r["TN"] + len(p_r["FP"]),   # 分母入行：光看百分比看不出基数
               "elf_min_accuracy_pct": min(v["accuracy_pct"] for v in summary["elf_facts"].values()
                                           if v["accuracy_pct"] is not None) if any(
                   v["accuracy_pct"] is not None for v in summary["elf_facts"].values()) else None,
               "compiler_accuracy_pct": summary["compiler"]["accuracy_pct"], "ablated": ABLATE,
               "note": a.note or ""}
        os.makedirs(os.path.dirname(os.path.abspath(a.history)), exist_ok=True)
        with open(a.history, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print("history +1 → %s" % a.history)


if __name__ == "__main__":
    main()
