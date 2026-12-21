#!/usr/bin/env python3
"""holdout_collect_mingw.py — 留出集补充材料：Debian 的 MinGW 运行库包（真实、非 MSVC 的 Windows PE）。

来源与 holdout_collect.py 同通道（deb.debian.org trixie）。只下载与解包，不解读内容。
"""
import os
import subprocess
import sys

HO = "/tmp/ho"
DEB = "https://deb.debian.org/debian/"
PKGS = ["gcc-mingw-w64-x86-64-posix-runtime", "gcc-mingw-w64-i686-posix-runtime",
        "libmingw-w64-8.0.0-2", "nsis-common"]


def log(*a):
    print(*a, flush=True)


def main():
    px = os.path.join(HO, "deb", "P_amd64.xz")
    if not os.path.exists(px) or os.path.getsize(px) < 1000:
        subprocess.run(["curl", "-s", "--max-time", "1500", "-o", px, DEB + "dists/trixie/main/binary-amd64/Packages.xz"])
    text = subprocess.run(["xz", "-dc", px], capture_output=True, text=True).stdout
    lines = text.splitlines()
    # 包名不凭记忆写死：从索引里现查（首版凭记忆写的 libmingw-w64-8.0.0-2 就未必存在）
    import re
    names = [l[9:] for l in lines if re.match(r"^Package: gcc-mingw-w64-(x86-64|i686)-posix-runtime$", l)]
    log("found", names)
    PKGS = names
    for pkg in PKGS:
        fn = None
        for i, l in enumerate(lines):
            if l == "Package: " + pkg:
                for l2 in lines[i:i + 60]:
                    if l2.startswith("Filename: "):
                        fn = l2[10:]
                        break
            if fn:
                break
        if not fn:
            log("DEB none", pkg)
            continue
        dst = os.path.join(HO, "deb", "mingw_" + os.path.basename(fn))
        if not os.path.exists(dst) or os.path.getsize(dst) < 1000:
            subprocess.run(["curl", "-s", "--max-time", "900", "-o", dst, DEB + fn])
        log("DEB", pkg, os.path.getsize(dst) if os.path.exists(dst) else "MISSING")
    log("MINGW_DONE")


if __name__ == "__main__":
    sys.exit(main())
