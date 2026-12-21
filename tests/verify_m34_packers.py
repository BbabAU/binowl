#!/usr/bin/env python3
"""M3.4 packers 验证器（A1–A5 五合一，判据库类任务模板）。

独立重演 TASK_m34_packers.md 验收链：家族命中矩阵 → 负样本 0 误报 →
R77 语义 → 再生确定性 → CLI 三态。用法：python3 tests/verify_m34_packers.py（repo 根）。
"""
import hashlib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from binowl import packers

FX = os.path.join(HERE, "fixtures")
ok = True


def check(label, cond, detail=""):
    global ok
    print("%-58s %s %s" % (label, "PASS" if cond else "**FAIL**", detail))
    ok = ok and cond


def d(name):
    return open(os.path.join(FX, name), "rb").read()


print("== A1 家族命中矩阵（自构造 + UPX 真实样本 verified 通道）==")
for name, fam, tier, ev in [
    ("packer_vmp.exe", "VMProtect", "documented", [".vmp0", ".vmp1"]),
    ("packer_themida.exe", "Themida", "documented", [".themida"]),
    ("packer_enigma.exe", "Enigma", "documented", [".enigma1", ".enigma2"]),
    ("cli64_upx.exe", "UPX", "verified", ["UPX0", "UPX1"]),
]:
    r = packers.detect_packer_family(d(name))
    check("A1 %s → %s/%s" % (name, fam, tier),
          r["family"] == fam and r["criteria_tier"] == tier and r["evidence"] == ev,
          str(r["evidence"]))

print("\n== A2 负样本 0 误报（PE fixtures 全集 + ELF 走 PE 专属降级不误报）==")
neg = ["minipe.exe", "minidll.dll", "minipe_fakerich.exe", "minipe32.exe",
       "iat_bound.exe", "iat_hijack.exe", "iat_noilt.exe", "iat32_hijack.exe",
       "packer_plain.exe", "cli-64.exe"]
bad = [n for n in neg if packers.detect_packer_family(d(n))["family"] is not None]
check("A2 %d 样本 family=None" % len(neg), not bad, str(bad))
# 2026-12-19 语义修订史（CHANGELOG 有记）：M3.4③ ELF 结构层落地后，ELF 进入判据范围——
# 未加壳 ELF = not-in-known-list（真做了判定：EOF-36 无有效 UPX 头）；A2 本意「不误报」不变。
# （当日上午曾短暂改为 out-of-scope——那是在 ELF 层尚不存在时的诚实降级。）
elf = packers.detect_packer_family(open(os.path.join(FX, "dyn_pie"), "rb").read())
check("A2 ELF 输入 → 已做 ELF 判定 → not-in-known-list 不误报",
      elf["family"] is None and elf["semantic"] == "not-in-known-list" and elf["format"] == "ELF")
upx_elf = packers.detect_packer_family(d("fp_upx"))
check("A2b 自构造 UPX-ELF fp_upx → UPX verified + 五字段",
      upx_elf["family"] == "UPX" and upx_elf["criteria_tier"] == "verified"
      and (upx_elf["packheader"]["version"], upx_elf["packheader"]["method"]) == (14, 2))

print("\n== A3 R77 语义（未命中≠未加壳 / 命中带判据实证等级）==")
r = packers.detect_packer_family(d("minipe.exe"))
check("A3 incompleteness 非空且含 ≠ 与 未加壳",
      bool(r["incompleteness"]) and "≠" in r["incompleteness"] and "未加壳" in r["incompleteness"])
check("A3 known_families 十四家族全列（B2：+MEW/+FSG；第三段：+NSPack/+WinUpack/+PECompact；ELF 批：+MidgetPack/+Pakkero/+Ward/+Ezuri；第二批恢复：+PEtite/+RLPack/+TELock）",
      r["known_families"] == ["UPX", "VMProtect", "Themida", "Enigma", "ASPack", "MPRESS", "MEW",
                              "NSPack", "WinUpack", "PEtite", "FSG", "PECompact", "RLPack", "TELock"])
hit = packers.detect_packer_family(d("packer_vmp.exe"))
check("A3 命中四键齐 (family/tier/evidence/semantic)",
      all(k in hit for k in ("family", "criteria_tier", "evidence", "semantic")))

print("\n== A4 再生确定性（构造器 sha256 前后一致）==")
h0 = {n: hashlib.sha256(d(n)).hexdigest()[:16] for n in
      ("packer_vmp.exe", "packer_themida.exe", "packer_enigma.exe", "packer_plain.exe")}
subprocess.run([sys.executable, os.path.join(HERE, "make_packer_samples.py")],
               capture_output=True, check=True)
h1 = {n: hashlib.sha256(d(n)).hexdigest()[:16] for n in h0}
check("A4 四样本 sha256 再生一致", h0 == h1, str(h0))
# 构造器产物在 tests/ 再生（源）→ fixtures 为分发副本，同步幂等：
for n in h0:
    src = open(os.path.join(HERE, n), "rb").read()
    check("A4 fixtures/%s == 再生源" % n, src == d(n))

print("\n== A5 CLI 三态 ==")
o = subprocess.run([sys.executable, "-m", "binowl.cli", "packers",
                    os.path.join(FX, "packer_vmp.exe")], capture_output=True, text=True)
check("A5 命中 exit0 + 渲染", o.returncode == 0 and "VMProtect" in o.stdout)
o2 = subprocess.run([sys.executable, "-m", "binowl.cli", "packers",
                     os.path.join(FX, "minipe.exe")], capture_output=True, text=True)
check("A5 未命中 exit0 + incompleteness 渲染",
      o2.returncode == 0 and "未命中≠未加壳" in o2.stdout)
o3 = subprocess.run([sys.executable, "-m", "binowl.cli", "packers",
                     os.path.join(FX, "dyn_pie")], capture_output=True, text=True)
check("A5 ELF → exit0 + ELF 判据渲染（契约变更 2026-12-19：ELF 进入判据范围）",
      o3.returncode == 0 and "not-in-known-list" in o3.stdout and "未命中≠未加壳" in o3.stdout)
o4 = subprocess.run([sys.executable, "-m", "binowl.cli", "packers",
                     os.path.join(FX, "__no__")], capture_output=True, text=True)
check("A5 不存在 → exit2", o4.returncode == 2)

print("\n%s" % ("ALL PASS" if ok else "HAS FAILURES"))
sys.exit(0 if ok else 1)
