#!/usr/bin/env python3
"""holdout_collect_v2.py — 留出集 v2 的新增材料（TASK_holdout_v2.md，2026-12-19）。

三样材料，全程不解读样本内容（只复制 / 调官方工具 / 比对哈希）：
  1. 加壳 ELF：upx 4.2.4（Debian 官方包，SHA256 对过索引）对真实件加壳——与入口点模式的推导材料
     （upx 5.0.2）版本不同。每个样本必须过「官方 `upx -d` 还原后与原件 sha256 相同」，否则不入集。
  2. 未加壳 ELF32：Debian 官方 coreutils 包里的真实程序（走国内镜像，SHA256 对索引）。
  3. PE 加壳件：dataset-packed-pe 里没用过的文件（git 稀疏检出放在 /tmp/ho/ds，本脚本只复制）。
输出：/tmp/ho/v2/<文件> + /tmp/ho/v2/manifest.json（期望与来源写在里面，供 holdout_seal_v2.py 封存）。

用法：python3 tests/bench/holdout_collect_v2.py --elf
      python3 tests/bench/holdout_collect_v2.py --dataset /tmp/ho/ds/packed/FSG/xxx.exe [...]
教训（本文件为什么要读报错）：v1 封存时复制丢了执行位，upx 报 file not executable，当时只记返回码
没读报错，写成了「upx 加壳全部失败」。这里每条失败都把报错原文写进日志。
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys

HO = "/tmp/ho"
OUT = os.path.join(HO, "v2")
MAN = os.path.join(OUT, "manifest.json")
UPX4 = "/tmp/ho/net/upx424/usr/bin/upx-ucl"
UPX4_DEB = "/tmp/ho/net/upx_trixie.deb"
DEB = "https://deb.debian.org/debian/"
FAMILY = {"FSG": "FSG", "MEW": "MEW", "MPRESS": "MPRESS", "UPX": "UPX",
          "Themida": "Themida", "Enigma Virtual Box": "Enigma",
          "NSPack": "NSPack", "PECompact": "PECompact", "WinUpack": "WinUpack",
          "PEtite": "PEtite", "RLPack": "RLPack", "TELock": "TELock",
          "midgetpack": "MidgetPack", "pakkero": "Pakkero", "ward": "Ward", "ezuri": "Ezuri"}


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def log(*a):
    print(*a, flush=True)


def mirror(u):
    """慢源 → 国内镜像（只换主机名）。实测：海外源 ~20–30KB/s，镜像 3–9MB/s。"""
    if u.startswith(DEB):
        return "https://mirrors.tuna.tsinghua.edu.cn/debian/" + u[len(DEB):]
    if u.startswith("https://files.pythonhosted.org/packages/"):
        return "https://mirrors.aliyun.com/pypi/packages/" + u[len("https://files.pythonhosted.org/packages/"):]
    return u


def curl(u, out, timeout=300):
    return subprocess.run(["curl", "-s", "-L", "--fail", "--max-time", str(timeout), "-o", out, mirror(u)],
                          capture_output=True).returncode


def add(man, name, fam, note, src=None):
    p = os.path.join(OUT, name)
    man.append({"file": name, "sha256": sha(p), "size": os.path.getsize(p), "family": fam,
                "note": note, "source": src})


def stage_packed_elf(man):
    ver = subprocess.run([UPX4, "--version"], capture_output=True, text=True).stdout.splitlines()[0].strip()
    srcs = []
    for arch in ("i386", "armhf"):
        for n in ("busybox", "dash"):
            g = glob.glob(os.path.join(HO, "ex", "deb_%s_%s*" % (arch, n), "usr", "bin", n))
            if g:
                srcs.append(("%s_%s" % (arch, n), g[0]))
    for n in ("grep", "tar", "sed"):
        srcs.append(("amd64_" + n, shutil.which(n)))
    for label, src in srcs:
        if not src or not os.path.exists(src):
            log("缺源", label)
            continue
        name = "upx424__" + label
        dst = os.path.join(OUT, name)
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o755)                      # 执行位必须保留，否则 upx 拒包（v1 的教训）
        orig = sha(src)
        r = subprocess.run([UPX4, "-q", dst], capture_output=True, text=True)
        if r.returncode != 0:
            log("加壳失败", label, (r.stderr or r.stdout).strip().splitlines()[:1])
            os.remove(dst)
            continue
        back = dst + ".unpacked"
        shutil.copyfile(dst, back)
        d = subprocess.run([UPX4, "-q", "-d", back], capture_output=True, text=True)
        ok = d.returncode == 0 and sha(back) == orig
        if not ok:
            log("还原比对不过，不入集", label, (d.stderr or d.stdout).strip().splitlines()[:1])
        os.remove(back)
        if not ok:
            os.remove(dst)
            continue
        fi = subprocess.run([UPX4, "--fileinfo", dst], capture_output=True, text=True).stdout
        add(man, name, {"status": "positive", "value": "UPX"},
            "upx 4.2.4 加壳的真实件；官方 -d 还原后与原件 sha256 相同",
            {"tool": ver, "tool_deb_sha256": sha(UPX4_DEB), "original": os.path.basename(src),
             "fileinfo": fi.strip().splitlines()[:4]})
        log("加壳 ELF 入集", label)


def deb_pkg(arch, pkg):
    """从镜像上的 Packages 索引查 (文件路径, SHA256)。"""
    px = os.path.join(HO, "net", "P_%s_v2.xz" % arch)
    if not os.path.exists(px) or os.path.getsize(px) < 1000:
        if curl(DEB + "dists/trixie/main/binary-%s/Packages.xz" % arch, px, 180):
            return None
    lines = subprocess.run(["xz", "-dc", px], capture_output=True, text=True).stdout.splitlines()
    # 按空行切「包条目」再精确匹配——首版从 Package 行向下扫 80 行找 Filename，取到的是别的包的文件
    # （解出来是 corosync），靠「解包后找不到程序」才发现
    stanza, out = [], []
    for l in lines + [""]:
        if l:
            stanza.append(l)
            continue
        if stanza and stanza[0] == "Package: " + pkg:
            fn = next((s[10:] for s in stanza if s.startswith("Filename: ")), None)
            dg = next((s[8:] for s in stanza if s.startswith("SHA256: ")), None)
            if fn and dg:
                out.append((fn, dg))
        stanza = []
    return out[0] if out else None


def stage_negatives(man):
    for arch in ("i386", "armhf"):
        got = deb_pkg(arch, "coreutils")
        if not got:
            log("索引里找不到 coreutils", arch)
            continue
        fn, dg = got
        deb = os.path.join(HO, "net", "coreutils_%s.deb" % arch)
        if not os.path.exists(deb) or sha(deb) != dg:
            if curl(DEB + fn, deb):
                log("下载失败", arch)
                continue
        if sha(deb) != dg:
            log("SHA256 与索引不符，弃用", arch)
            continue
        d = os.path.join(HO, "ex", "coreutils_" + arch)
        os.makedirs(d, exist_ok=True)
        subprocess.run(["ar", "x", deb], cwd=d, capture_output=True)
        dat = next((n for n in os.listdir(d) if n.startswith("data.tar")), None)
        if dat:
            subprocess.run(["tar", "-xf", dat], cwd=d, capture_output=True)
        for n in ("ls", "sort", "cat"):
            p = None
            for root, _dirs, files in os.walk(d):
                if n in files and (root.endswith("/usr/bin") or root.endswith("/bin")):
                    p = os.path.join(root, n)
                    break
            if not p:
                log("包里没找到", arch, n)
                continue
            name = "deb2__%s__%s" % (arch, n)
            shutil.copyfile(p, os.path.join(OUT, name))
            add(man, name, {"status": "negative", "value": None},
                "Debian trixie 官方包 coreutils 里的真实程序，未加壳口径",
                {"package": os.path.basename(fn), "deb_sha256": dg})
            log("未加壳 ELF32 入集", arch, n)


def stage_dataset(man, files):
    for f in files:
        fam_dir = os.path.basename(os.path.dirname(f))
        fam = FAMILY.get(fam_dir)
        base = os.path.basename(f)
        if not fam and base.startswith("ds__"):
            # 文件已经按「ds__<族>__原名」放进了中转目录（v3 起先封存后推导：封存材料与推导材料分开放）
            fam = FAMILY.get(base.split("__")[1])
        if not fam:
            log("未知族目录，跳过", f)
            continue
        name = base if base.startswith("ds__") else "ds__%s__%s" % (fam.replace(" ", "_"), base)
        shutil.copyfile(f, os.path.join(OUT, name))
        add(man, name, {"status": "positive", "value": fam},
            "dataset-packed-pe 里未用于判据开发的文件；族名来自入库目录，非字节级验证",
            {"dataset_commit": "45bf915", "path": os.path.relpath(f, os.path.join(HO, "ds"))})
        log("PE 加壳件入集", name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", action="store_true", help="加壳 ELF + 新的未加壳 ELF32")
    ap.add_argument("--negatives", action="store_true", help="只做新的未加壳 ELF32（可重复跑，材料名重复会被拒）")
    ap.add_argument("--stage", default="v2", help="材料目录名（/tmp/ho/<stage>，各自一份 manifest.json）")
    ap.add_argument("--dataset", nargs="*", default=[], help="dataset-packed-pe 的样本文件（已检出）")
    a = ap.parse_args()
    global OUT, MAN
    OUT = os.path.join(HO, a.stage)
    MAN = os.path.join(OUT, "manifest.json")
    os.makedirs(OUT, exist_ok=True)
    man = json.load(open(MAN, encoding="utf-8")) if os.path.exists(MAN) else []
    if a.elf:
        stage_packed_elf(man)
    if a.elf or a.negatives:
        stage_negatives(man)
    if a.dataset:
        stage_dataset(man, a.dataset)
    names = [m["file"] for m in man]
    assert len(names) == len(set(names)), "材料名重复：%s" % sorted(n for n in names if names.count(n) > 1)
    json.dump(man, open(MAN, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    kinds = {}
    for m in man:
        k = m["family"]["status"] + (":" + m["family"]["value"] if m["family"].get("value") else "")
        kinds[k] = kinds.get(k, 0) + 1
    log("材料清单 %d 条：%s" % (len(man), kinds))


if __name__ == "__main__":
    sys.exit(main())
