#!/usr/bin/env python3
"""holdout_seal.py — 留出评测集封存（TASK_calibration_loop A1，2026-12-19）

做四件事，全程**不解读样本内容**（只看文件名/大小/权威工具输出）：
  1. 从 /tmp/ho 的材料里按固定规则挑样本，复制到 learning/samples/<日期>_holdout/；
  2. 给每个样本锁期望（来源写进集文件）：
       negative  — 发行版/官方发布件，未加壳（PyPI wheel、Debian 包、系统 /usr/bin）
       positive:UPX — 用官方 upx 5.0.2 对真实件加壳，期望来自 `upx --fileinfo` 的输出（存证）
       unknown   — 真实恶意样本，家族未经字节级验证 → 不计分（如实）
  3. 用 readelf -h/-d 封存 ELF 事实期望（留出集评分时不现算）；
  4. 写 tests/bench/sets/holdout.json（sealed=true）并把样本目录设为只读。
封存后纪律：**改判据时不得读留出集样本的字节**；只允许 bench_score.py 对它跑分。
用法：python3 tests/bench/holdout_seal.py [--tag 2026-12-19] [--upx PATH]
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import bench_score as bs  # noqa: E402

HO = "/tmp/ho"
UPX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "tools", "upx", "upx-5.0.2-amd64_linux", "upx")
SYS_ELF64 = ["bash", "grep", "tar", "gzip", "sed", "find"]
WHEEL_PICK = {  # wheel 文件名片段 → 最多取几个 PE（≥100KB，按名字排序保证确定性）
    "pywin32": 5}
MALWARE_DIR = os.path.join(bs.SAMP, "2026-12-19_elfmalware")
MALWARE = ["Chapros__x64_so_dyn.elf", "Wirenet__i386_exe_dyn.elf", "MiraiB__arm_exe_static.elf",
           "Encoder1__x64_exe_staticfreebsd.elf", "non_samples/Chapros__the_zeus_binary_chapros"]


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def is_pe(p):
    return open(p, "rb").read(2) == b"MZ"


def is_elf(p):
    return open(p, "rb").read(4) == b"\x7fELF"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default=datetime.date.today().isoformat())
    ap.add_argument("--upx", default=UPX)
    a = ap.parse_args()
    dest = os.path.join(bs.SAMP, "%s_holdout" % a.tag)
    os.makedirs(dest, exist_ok=True)
    for n in os.listdir(dest):            # 重跑封存：先解开上次封存的只读位（否则 copyfile 被拒）
        os.chmod(os.path.join(dest, n), 0o644)
    out = []   # (tmp_path, final_name, family_dict)

    def add(tmp, name, fam):
        out.append((tmp, name, fam))

    NEG = {"status": "negative", "value": None}
    # 1) wheels → PE
    wdir = os.path.join(HO, "wheels")
    for w in sorted(os.listdir(wdir)):
        pkg = next((k for k in WHEEL_PICK if w.lower().startswith(k.lower())), None)
        if not pkg:
            continue
        plat = "win64" if "win_amd64" in w else "win32"     # 包名 pywin32 自带 "win32"——先判 amd64
        z = zipfile.ZipFile(os.path.join(wdir, w))
        cand = sorted(n for n in z.namelist() if n.lower().endswith((".dll", ".pyd", ".exe"))
                      and z.getinfo(n).file_size >= 100 * 1024)
        for n in cand[:WHEEL_PICK[pkg]]:
            tmp = os.path.join(HO, "ex", "whl_" + re.sub(r"[^A-Za-z0-9._-]", "_", pkg + "_" + n))
            open(tmp, "wb").write(z.read(n))
            if is_pe(tmp):
                f = dict(NEG, source="PyPI 官方 wheel 内的发布件（%s），未加壳口径" % w.split("-")[0])
                add(tmp, "whl__%s_%s__%s" % (pkg, plat, os.path.basename(n)), f)
    # 2) deb → ELF32
    ddir = os.path.join(HO, "deb")
    for d in sorted(os.listdir(ddir)):
        if not d.endswith(".deb"):
            continue
        arch = d.split("_")[0]
        tmpd = os.path.join(HO, "ex", "deb_" + d[:-4])
        os.makedirs(tmpd, exist_ok=True)
        subprocess.run(["ar", "x", os.path.join(ddir, d)], cwd=tmpd, capture_output=True)
        dat = next((os.path.join(tmpd, n) for n in os.listdir(tmpd) if n.startswith("data.tar")), None)
        if dat:
            subprocess.run(["tar", "-xf", os.path.basename(dat)], cwd=tmpd, capture_output=True)
        mingw = d.startswith("mingw_")
        for root, _, files in os.walk(tmpd):
            for n in sorted(files):
                p = os.path.join(root, n)
                rel = os.path.relpath(p, tmpd)
                if mingw:
                    # MinGW 运行库包：dll 不在 bin/ 下——整树取 .dll（非 MSVC 的真实 Windows PE）
                    if n.lower().endswith(".dll") and os.path.getsize(p) > 50 * 1024 and is_pe(p):
                        add(p, "deb__mingw__" + n, dict(
                            NEG, source="Debian trixie 官方包（%s）内的 MinGW 运行库，未加壳口径" % d))
                    continue
                if "/bin/" in "/" + rel and n != "busybox" and "busybox" in rel:
                    continue
                if ("/bin/" in "/" + rel or rel.startswith("bin/")) and os.path.getsize(p) > 50 * 1024 and is_elf(p):
                    f = dict(NEG, source="Debian trixie 官方包（%s），未加壳口径" % d)
                    add(p, "deb__%s__%s" % (arch, n), f)
    # 3) 系统 ELF64
    for n in SYS_ELF64:
        p = shutil.which(n)
        if p and is_elf(p):
            add(p, "sys__%s" % n, dict(NEG, source="本机发行版 /usr/bin/%s，未加壳口径" % n))
    # 4) 真实恶意样本（家族未知 → 不计分）
    for n in MALWARE:
        p = os.path.join(MALWARE_DIR, n)
        if os.path.exists(p):
            add(p, "mal__" + os.path.basename(n), {"status": "unknown", "value": None,
                                                  "source": "真实恶意样本，家族未经字节级验证"})
    # 5) 官方 upx 加壳（对真实件）——期望来源 = upx --fileinfo
    base_pe = [o for o in out if o[1].startswith("whl__")][:3]
    base_elf64 = [o for o in out if o[1].startswith("sys__")][:3]
    base_elf32 = [o for o in out if o[1].startswith("deb__busybox") or o[1] == "deb__i386__dash"][:2]
    upxlog = []
    for src, name, _ in base_pe + base_elf64 + base_elf32:
        tmp = os.path.join(HO, "ex", "packed_" + name)
        shutil.copyfile(src, tmp)
        # copyfile 只复制内容、不复制执行位；upx 对没有执行位的文件直接拒包
        # （CantPackException: file not executable）。2026-12-19 首版漏了这一行，四个 ELF 全部 rc=1，
        # 当时只记返回码没读报错，写成了「upx 加壳全部失败」的错误结论。
        os.chmod(tmp, 0o755)
        r = subprocess.run([a.upx, "-q", tmp], capture_output=True, text=True, timeout=120)
        fi = subprocess.run([a.upx, "--fileinfo", tmp], capture_output=True, text=True, timeout=60).stdout
        ok = r.returncode == 0 and "UPX" in fi
        upxlog.append({"name": name, "rc": r.returncode, "fileinfo": fi.strip().splitlines()[:6]})
        if ok:
            add(tmp, "upx__" + name, {"status": "positive", "value": "UPX",
                                      "source": "官方 upx 5.0.2 加壳 + `upx --fileinfo` 确认（输出存 holdout_upx_log.json）"})
    # ---- 落盘 + 锁期望 ----
    samples, elf_expect = [], {}
    names = [o[1] for o in out]
    assert len(names) == len(set(names)), "样本名重复（会互相覆盖）：%s" % sorted(n for n in names if names.count(n) > 1)
    for tmp, name, fam in out:
        dst = os.path.join(dest, name)
        shutil.copyfile(tmp, dst)
        h = sha(dst)
        ent = {"path": os.path.relpath(dst, bs.ROOT), "sha256": h, "family": fam, "compiler": None}
        samples.append(ent)
        if is_elf(dst):
            elf_expect[h] = bs.readelf_expect(dst)
    kinds = {}
    for s in samples:
        k = s["family"]["status"]
        kinds[k] = kinds.get(k, 0) + 1
    bench = {"name": "holdout_%s" % a.tag, "sealed": True,
             "sealed_at": datetime.datetime.now().isoformat(timespec="seconds"),
             "note": "留出评测集。封存后改判据不得读其字节；评分须用 bench_score.py --set holdout_%s.json "
                     "--elf-expect holdout_elf_expect.json。加壳件=真实件经官方 upx 加壳（半真实，如实标注）。" % a.tag,
             "samples": samples}
    sp = os.path.join(bs.SETDIR, "holdout_%s.json" % a.tag)
    json.dump(bench, open(sp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    json.dump(elf_expect, open(os.path.join(bs.SETDIR, "holdout_elf_expect.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    json.dump(upxlog, open(os.path.join(bs.SETDIR, "holdout_upx_log.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    for root, _, files in os.walk(dest):
        for n in files:
            os.chmod(os.path.join(root, n), 0o444)
    print("封存 %d 样本 → %s" % (len(samples), dest))
    print("家族期望分布：%s" % kinds)
    print("upx 加壳尝试 %d，成功 %d" % (len(upxlog), sum(1 for u in upxlog if u["rc"] == 0 and u["fileinfo"])))
    print("集文件：%s" % sp)


if __name__ == "__main__":
    sys.exit(main())
