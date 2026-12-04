#!/usr/bin/env python3
"""make_relr_sample.py — fixtures/dyn_relr 再生脚本（M3.3②，2026-12-02）。

gcc -O2 -pie -Wl,-z,pack-relative-relocs 编译 tests/src/relr_demo.c
（constructor×2 + destructor×1 + 8 个字符串指针 → .init_array/.fini_array/
__dso_handle + msgs×8 恰构成 RELR 打包主力）。postcheck：动态段三标签
RELR/RELRSZ/RELRENT 必须齐（binowl 走 DT_RELR 路线，不依赖节表）。

注意：跨 gcc/binutils 版本再生产物地址可漂移——test_elf.py 的 DYR_EXPECT
快照锚点以本机 readelf 2.44 实采为准；再生后需按当次 readelf -rW 重定标。
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "fixtures", "dyn_relr")
SRC = os.path.join(HERE, "src", "relr_demo.c")


def main():
    """编译 + postcheck 三标签；gcc/readelf 缺席时非零退出。"""
    r = subprocess.run(["gcc", "-O2", "-pie", "-Wl,-z,pack-relative-relocs",
                        "-o", OUT, SRC])
    if r.returncode:
        sys.exit("gcc failed (rc=%d)" % r.returncode)
    out = subprocess.run(["readelf", "-d", OUT],
                         capture_output=True, text=True).stdout
    for tag in ("RELR", "RELRSZ", "RELRENT"):
        if "(%s)" % tag not in out:
            sys.exit("postcheck failed: DT_%s missing" % tag)
    print("OK: %s (RELR/RELRSZ/RELRENT present)" % OUT)


if __name__ == "__main__":
    main()
