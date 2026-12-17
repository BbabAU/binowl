#!/usr/bin/env python3
"""make_go_samples.py — Go 判据样本再生凭证（M2.6，2026-12-16）。

fixtures/go_stripped.elf：go build -trimpath -ldflags="-s -w"（Go 1.22.12）
再生前提：PATH 有 go（本机 tools/go/bin；CI 无 go → 相关用例 skipif）
sha256 再生零扰动验证：同 go 版本 + 同源码 + 同 flags = 字节稳定
（2026-12-18 周五批量修正：+trimpath——分发卫生，GOROOT 绝对路径不入公开仓）
"""
import hashlib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
SRC = 'package main\nimport "fmt"\nfunc main() { fmt.Println("binowl go fp sample") }\n'


def main():
    if subprocess.run(["which", "go"], capture_output=True).returncode != 0:
        print("SKIP: go 工具链不在 PATH（再生需 tools/go/bin）")
        return 1
    tmp = "/tmp/_binowl_go_regen"
    os.makedirs(tmp, exist_ok=True)
    open(os.path.join(tmp, "hello.go"), "w").write(SRC)
    subprocess.run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o",
                    os.path.join(FIX, "go_stripped.elf"), "hello.go"],
                   cwd=tmp, check=True)
    print("regen OK sha256:",
          hashlib.sha256(open(os.path.join(FIX, "go_stripped.elf"), "rb").read()).hexdigest()[:16])
    return 0


if __name__ == "__main__":
    sys.exit(main())
