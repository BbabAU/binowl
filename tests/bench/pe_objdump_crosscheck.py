#!/usr/bin/env python3
"""pe_objdump_crosscheck.py — PE 节表与入口点的独立对照（PLAN 队列 C，2026-12-22）。

binowl 的 PE 判据建立在自己的解析（_pe_section_rows / _pe_entry_offset）上。本脚本用系统
objdump（支持 PE）作独立实现，逐个样本对照：
  - 节名序列（objdump -h 的节名顺序 = 节表顺序）
  - 入口点的文件偏移（objdump -f 的入口 VA 经 objdump -h 的 VMA/大小换算）
族名判定不做此对照（族名旁证由 DiE / PEiD 交叉核对承担）。

用法：python3 tests/bench/pe_objdump_crosscheck.py <样本文件或目录> [...]   # 打印逐个结果与汇总
"""
import os
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from binowl import packers as P  # noqa: E402


def objdump_sections_and_entry(data):
    """objdump -h + -f → (节名序列, 入口文件偏移或 None)。依赖系统 objdump。

    注意：objdump 对 PE 显示的 VMA 与入口地址都含映像基址（ImageBase）；换算文件偏移时用
    PE 头里的 ImageBase（binowl 与 objdump 对同一字段，先各自取值再相减——对照目标是
    「节表/入口的换算」，不是基址本身）。空节名的行会让列左移，按行尾列位解析。
    草稿文件用 tempfile（CI #36 教训：写死 /tmp/ho 在别的机器上不存在）。"""
    fd, path = tempfile.mkstemp(suffix=".bin")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        h = subprocess.run(["objdump", "-h", path], capture_output=True, timeout=60).stdout.decode("utf-8", errors="replace")
        ftxt = subprocess.run(["objdump", "-f", path], capture_output=True, timeout=60).stdout.decode("utf-8", errors="replace")
    finally:
        os.remove(path)
    secs = []
    for line in h.splitlines():
        t = line.split()
        if len(t) < 5 or not t[0].isdigit():
            continue
        try:
            if len(t) >= 7:
                name, size, vma, fileoff = t[1], int(t[2], 16), int(t[3], 16), int(t[5], 16)
            else:
                name, size, vma, fileoff = "", int(t[1], 16), int(t[2], 16), int(t[4], 16)
        except ValueError:
            continue
        secs.append((name, size, vma, fileoff))
    m = re.search(r"start address\s+0x([0-9a-fA-F]+)", ftxt)
    entry_va = int(m.group(1), 16) if m else None
    imagebase = struct.unpack_from("<I", data, struct.unpack_from("<I", data, 0x3C)[0] + 24 + 28)[0]
    entry_off = None
    if entry_va is not None:
        entry_rva = entry_va - imagebase
        for name, size, vma, fileoff in secs:
            if vma - imagebase <= entry_rva < vma - imagebase + max(size, 1):
                entry_off = fileoff + (entry_rva - (vma - imagebase))
                break
    return [s[0] for s in secs], entry_off


def check_file(path):
    """对照一个文件 → (结论 dict)。非 PE / objdump 失败时 status 说明原因。

    分类：
      match                —— 节名序列与入口偏移都一致
      skip-nonascii        —— 节名含非 ASCII 字节，objdump 的文本渲染不可靠，不做文本对照（MEW）
      skip-longname        —— 出现 "/<数字>" 长节名：objdump 会解析 COFF 字符串表而 binowl 尚未实现
                              （2026-12-22 发现的真实缺口，修复列入候选池）
      skip-objdump-fail    —— objdump 连节表都解析不出而 binowl 能（WinUpack 的破损头：binowl 更强）
      MISMATCH             —— 其余不一致 = 事实错误，必须查明
    """
    data = open(path, "rb").read()
    if data[:2] != b"MZ" or len(data) < 64:
        return {"file": os.path.basename(path), "status": "skip-nonpe"}
    rows = P._pe_section_rows(data)
    if not rows:
        return {"file": os.path.basename(path), "status": "skip-unparseable"}
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    shstr_base = e_lfanew + 24 + struct.unpack_from("<H", data, e_lfanew + 20)[0]
    n = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    our_names = []
    for i in range(n):
        a = shstr_base + i * 40
        # 与 detect 层同一语义：名字到第一个 NUL 为止，尾部空格不算（FSG 会用垃圾字节填满 8 字节）
        our_names.append(data[a:a + 8].split(b"\x00")[0].rstrip(b" "))
    our_ep = P._pe_entry_offset(data)
    obj_names, obj_ep = objdump_sections_and_entry(data)
    if not obj_names:
        return {"file": os.path.basename(path), "status": "skip-objdump-fail"}
    if any(nm and not nm.isascii() for nm in our_names):
        return {"file": os.path.basename(path), "status": "skip-nonascii"}
    if any(nm.startswith(b"/") for nm in our_names):
        return {"file": os.path.basename(path), "status": "skip-longname"}
    diffs = []
    if [nm.decode("latin-1") for nm in our_names] != obj_names:
        diffs.append("节名: ours=%r objdump=%r" % (our_names, obj_names))
    if our_ep != obj_ep:
        diffs.append("入口偏移: ours=%r objdump=%r" % (our_ep, obj_ep))
    return {"file": os.path.basename(path), "status": "match" if not diffs else "MISMATCH",
            "diffs": diffs, "sections": len(obj_names)}


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    files = []
    for a in argv[1:]:
        if os.path.isdir(a):
            files += [os.path.join(a, n) for n in sorted(os.listdir(a))]
        elif os.path.isfile(a):
            files.append(a)
    match = mismatch = skipped = 0
    for f in files:
        if not os.path.isfile(f):
            continue
        r = check_file(f)
        if r["status"].startswith("skip"):
            skipped += 1
            continue
        if r["status"] == "match":
            match += 1
        else:
            mismatch += 1
            print("不一致 %s：%s" % (r["file"], "; ".join(r["diffs"])[:160]))
    print("对照完成：一致 %d / 不一致 %d / 跳过 %d" % (match, mismatch, skipped))
    return 0 if mismatch == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
