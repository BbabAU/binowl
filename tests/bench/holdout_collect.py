#!/usr/bin/env python3
"""holdout_collect.py — 留出评测集的材料采集（TASK_calibration_loop A1，2026-12-19）

只做下载与解包，不看样本内容。材料 → /tmp/ho（易失），封存由 holdout_seal.py 负责。
通道：PyPI JSON + files.pythonhosted（真实 Windows PE：第三方编译的 Windows 二进制）；
      Debian trixie i386/armhf 包（真实 ELF32：i386 与 ARM）。
用法：python3 holdout_collect.py   （建议后台跑，日志 /tmp/ho/collect.log）
"""
import json
import os
import subprocess
import sys

HO = "/tmp/ho"
DEB = "https://deb.debian.org/debian/"
PKGS = {"i386": ["busybox", "dash", "tar", "grep"], "armhf": ["busybox", "dash", "tar", "grep"]}
WHEELS = ["pywin32"]   # lxml/Pillow 的 simple 索引页 >1MB，本机 ~25KB/s 读不完；PE 负样本改由 pywin32 多取 + MinGW 运行库包补足


def sh(cmd, timeout=900):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def log(*a):
    print(*a, flush=True)


def main():
    for d in ("wheels", "deb", "ex"):
        os.makedirs(os.path.join(HO, d), exist_ok=True)
    # ---- wheels ----
    # 元数据走 simple 索引页（几百 KB），不走 /pypi/<pkg>/json（含全部历史版本，数 MB，本机带宽下 60s 读不完——
    # 2026-12-19 首跑 lxml 即 JSONDecodeError）。完整性用 href 的 #sha256= 片段校验。
    import hashlib
    import re
    for p in WHEELS:
        r = sh(["curl", "-s", "--max-time", "300", "https://pypi.org/simple/%s/" % p])
        links = re.findall(r'href="([^"]*/([^/"#]+cp312-[^"#]+-(win_amd64|win32)\.whl))#sha256=([0-9a-f]{64})', r.stdout)
        links = [(h, fn, pl, dg) for (h, fn, pl, dg) in links]
        if not links:
            log("WHEEL meta FAIL", p, len(r.stdout))
            continue
        # simple 索引按版本升序，取每个平台**最新**一条（首版取前两条=最老版本 306，白下载一版）
        links = [next(l for l in links[::-1] if l[2] == plat) for plat in ("win_amd64", "win32")]
        for _href, fn, plat, digest in links:
            dst = os.path.join(HO, "wheels", fn)
            if not (os.path.exists(dst) and hashlib.sha256(open(dst, "rb").read()).hexdigest() == digest):
                sh(["curl", "-s", "-L", "--max-time", "1800", "-o", dst, "https://files.pythonhosted.org" + _href
                    if _href.startswith("/packages/") else _href])
            ok = os.path.exists(dst) and hashlib.sha256(open(dst, "rb").read()).hexdigest() == digest
            log("WHEEL", "OK" if ok else "SHA-MISMATCH", fn, os.path.getsize(dst) if os.path.exists(dst) else 0)
    # ---- deb ----
    for arch, pkgs in PKGS.items():
        px = os.path.join(HO, "deb", "P_%s.xz" % arch)
        if not os.path.exists(px) or os.path.getsize(px) < 1000:
            sh(["curl", "-s", "--max-time", "900", "-o", px, DEB + "dists/trixie/main/binary-%s/Packages.xz" % arch])
        text = sh(["xz", "-dc", px]).stdout
        for pkg in pkgs:
            fn = None
            lines = text.splitlines()
            for i, l in enumerate(lines):
                if l == "Package: " + pkg:
                    for l2 in lines[i:i + 40]:
                        if l2.startswith("Filename: "):
                            fn = l2[10:]
                            break
                if fn:
                    break
            if not fn:
                log("DEB none", arch, pkg)
                continue
            dst = os.path.join(HO, "deb", "%s_%s" % (arch, os.path.basename(fn)))
            if not os.path.exists(dst) or os.path.getsize(dst) < 1000:
                sh(["curl", "-s", "--max-time", "600", "-o", dst, DEB + fn])
            log("DEB", arch, pkg, os.path.getsize(dst) if os.path.exists(dst) else "MISSING")
    log("COLLECT_DONE")


if __name__ == "__main__":
    sys.exit(main())
