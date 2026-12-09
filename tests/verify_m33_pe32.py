#!/usr/bin/env python3
"""M3.3③ PE32 IAT thunk 验证器（A1/A2/A3/A5 四合一，可复用为覆盖类任务模板）。

独立重演 TASK_m33_pe32.md 的验收链：布局定标 → pefile 对拍 → 4B 修复 → 再生确定性。
用法：python3 tests/verify_m33_pe32.py（在 repo 根运行；输出逐项 PASS/FAIL）。
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from binowl import iat

FX = os.path.join(HERE, "fixtures")
ok = True


def check(label, cond, detail=""):
    global ok
    print("%-58s %s %s" % (label, "PASS" if cond else "**FAIL**", detail))
    ok = ok and cond


# ---- A1 布局定标（PE32 分支首获真实样本覆盖）----
d = iat.parse_iat(open(os.path.join(FX, "minipe32.exe"), "rb").read())
check("A1 1 DLL KERNEL32.dll × 2 entries",
      len(d) == 1 and d[0]["dll"] == "KERNEL32.dll" and len(d[0]["entries"]) == 2)
e0, e1 = d[0]["entries"]
check("A1 [0] ExitProcess hint=0 UNBOUND iat==ilt==0x2100",
      e0["name"] == "ExitProcess" and e0["hint"] == 0 and e0["state"] == "UNBOUND"
      and e0["iat_value"] == e0["ilt_value"] == 0x2100)
check("A1 [1] ord#5 UNBOUND ilt==iat==0x80000005 (bit31 路径)",
      e1["ordinal"] == 5 and e1["name"] is None and e1["state"] == "UNBOUND"
      and e1["ilt_value"] == e1["iat_value"] == 0x80000005)

# ---- A2 权威对拍（pefile 原生 PE32 + 序号导入）----
try:
    import pefile
except ImportError:
    print("A2 SKIP: pefile 不可用（importorskip 语义，N/A 条件 TASK 卡已预声明）")
else:
    for name in ("minipe32.exe", "iat32_hijack.exe"):
        data = open(os.path.join(FX, name), "rb").read()
        pe = pefile.PE(data=data)
        mine = {(x["dll"], e["name"], e["ordinal"], e["iat_rva"])
                for x in iat.parse_iat(data) for e in x["entries"]}
        theirs = {(x.dll.decode(), imp.name.decode() if imp.name else None,
                   imp.ordinal if imp.ordinal else None,
                   imp.address - pe.OPTIONAL_HEADER.ImageBase)
                  for x in pe.DIRECTORY_ENTRY_IMPORT for imp in x.imports}
        check("A2 %s (dll,name|ord,iat_rva) vs pefile 全等" % name, mine == theirs)

# ---- A3 修复雏形 4B 路径（选择性修复实证）----
data = open(os.path.join(FX, "iat32_hijack.exe"), "rb").read()
out, n = iat.repair_iat(data)
check("A3 repair n=1（仅 MISMATCH 的 name 条目）", n == 1)
check("A3 IAT[0] 4B==0x2100 / 序号条目 0x80000005 不动",
      struct.unpack_from("<I", out, 0x640)[0] == 0x2100
      and struct.unpack_from("<I", out, 0x644)[0] == 0x80000005)
after = [e["state"] for x in iat.parse_iat(out) for e in x["entries"]]
check("A3 复跑全 UNBOUND + 长度不变 + 恰 4 字节差异",
      after == ["UNBOUND", "UNBOUND"] and len(out) == len(data)
      and sum(a != b for a, b in zip(data, out)) == 4)

# ---- A5 再生确定性（重跑生成器 → sha256 前后一致）----
pre = {f: hashlib.sha256(open(os.path.join(FX, f), "rb").read()).hexdigest()
       for f in ("minipe32.exe", "iat32_hijack.exe")}
for gen in ("make_minipe32.py", "make_iat_samples.py"):
    r = os.system("python3 %s >/dev/null" % os.path.join(HERE, gen))
    assert r == 0, gen
post = {f: hashlib.sha256(open(os.path.join(FX, f), "rb").read()).hexdigest()
        for f in ("minipe32.exe", "iat32_hijack.exe")}
check("A5 重生成 sha256 前后一致（minipe32 + iat32_hijack）", pre == post)

print("\n%s" % ("ALL PASS" if ok else "HAS FAILURES"))
sys.exit(0 if ok else 1)
