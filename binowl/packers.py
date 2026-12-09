"""binowl.packers — PE 壳家族节名签名表 + not-in-known-list 语义（M3.4，2026-12-09）。

fp 壳家族判据库第一刀：PE 壳的**节名级**静态判据（经典外部可见特征，
零解压零语义猜测——净室观察法延续）。判据表双层证据分级（永不混写）：

  verified  : UPX（UPX0/UPX1 ≥2 节名命中）——本机 cli64_upx.exe 真实样本
              实证（M2.1 定标遗产，2026-11-16）
  documented: VMProtect（.vmp0/.vmp1/.vmp2，≥2）· Themida/WinLicense
              （.themida/.themepack/.winlic，≥1）· Enigma（.enigma1/.enigma2，≥1）
              · ASPack（.aspack/.adata，≥1）· MPRESS（MPRESS1/MPRESS2，≥2）
              ——文献级节名判据，本机无真实家族样本，如实分层不冒充 verified。

**R77 输出语义（黑名单判据必须声明不完备性）**：
  命中   → {family, criteria_tier, evidence:[节名], semantic:"in-known-list"}
  未命中 → {family: None, semantic:"not-in-known-list", known_families:[...],
            incompleteness: "未命中≠未加壳：未知壳/魔改节名/壳后重命名节均漏检"}
黑名单型判据的输出语义钉死 not-in-known-list——绝不断言「无壳/安全」。

节名读取为本模块自有轻量实现（8 行，与 fingerprint._pe_section_names 同逻辑
不同实例）：MP-6 拆卸零残留——本模块不依赖任何非内核模块，删 fingerprint
不影响 packers，反之亦然。
"""
import struct

MODULE_META = {
    "key": "packers",
    "title": "PE 壳家族节名签名表（verified/documented 双层 + not-in-known-list 语义）",
    "since": "2026-12-09",
    "cli_key": "packers",
    "deps": [],
}

# ---- 判据表（tuple 保持确定性序；family, 节名集, 最小命中数, 判据实证等级） ----
PACKER_SECTION_SIGS = (
    # verified：本机真实样本实证过（M2.1，cli64_upx.exe）
    ("UPX", ("UPX0", "UPX1"), 2, "verified"),
    # documented：文献级节名判据（本机无真实样本，如实分层）
    ("VMProtect", (".vmp0", ".vmp1", ".vmp2"), 2, "documented"),
    ("Themida", (".themida", ".themepack", ".winlic"), 1, "documented"),
    ("Enigma", (".enigma1", ".enigma2"), 1, "documented"),
    ("ASPack", (".aspack", ".adata"), 1, "documented"),
    ("MPRESS", ("MPRESS1", "MPRESS2"), 2, "documented"),
)
KNOWN_FAMILIES = tuple(f for f, _, _, _ in PACKER_SECTION_SIGS)

INCOMPLETENESS = ("未命中≠未加壳：未知壳族/魔改节名/壳后重命名节均不在表中"
                  "（黑名单判据不完备，R77；检测移行为侧是已知边界）")


def _pe_section_names(data):
    """轻量 PE 节名读取（MZ→e_lfanew→PE 头→节表 8B 名）。

    与 fingerprint._pe_section_names 同逻辑、刻意不共享实例：模块互不
    依赖（MP-6 拆卸零残留）。MZ 无合法 PE 头 → None。
    """
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    n = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    off = e_lfanew + 24 + optsz
    return [data[off + i * 40:off + i * 40 + 8].rstrip(b"\x00").decode(errors="replace")
            for i in range(n)]


def detect_packer_family(data):
    """PE 壳家族节名匹配（纯静态、可证伪）。

    返回 dict：命中 → {family, criteria_tier, evidence, semantic}；
    未命中 → {family: None, semantic, known_families, incompleteness}。
    节名集为空/PE 头损坏 → 与未命中同形状（如实含 evidence=[]），
    不猜、不冒充安全结论。
    """
    names = _pe_section_names(data)
    evidence = []
    if names:
        for family, sigs, need, tier in PACKER_SECTION_SIGS:
            hit = [s for s in sigs if s in names]
            if len(hit) >= need:
                return {"family": family, "criteria_tier": tier,
                        "evidence": hit, "semantic": "in-known-list"}
    return {"family": None, "semantic": "not-in-known-list",
            "known_families": list(KNOWN_FAMILIES),
            "incompleteness": INCOMPLETENESS,
            "evidence": evidence}


def render(res):
    """CLI 渲染：命中报家族+证据+判据等级；未命中报 not-in-known-list 语义。"""
    out = ["packers: PE 壳家族节名签名表（%d 家族：verified=UPX · documented=其余）"
           % len(KNOWN_FAMILIES)]
    if res["family"]:
        out.append("family: %s（criteria_tier=%s，判据实证等级）" %
                   (res["family"], res["criteria_tier"]))
        out.append("evidence: 节名命中 %s" % ", ".join(res["evidence"]))
        out.append("semantic: in-known-list")
    else:
        out.append("family: unknown（semantic: not-in-known-list）")
        out.append("known_families: %s" % ", ".join(res["known_families"]))
        out.append("incompleteness: %s" % res["incompleteness"])
    return "\n".join(out) + "\n"


def main(argv=None):
    """`binowl packers <file>`：PE 壳家族节名判据视图（PE 专属模块）。

    退出码：0 成功 / 2 文件级（不存在、ELF·非 PE——格式分诊）/ 3 解析级
    （MZ 无合法 PE 头、截断）——R30 语义分层（iat.py 先例）。
    """
    import argparse
    import os
    import sys

    argv = sys.argv[1:] if argv is None else list(argv)
    ap = argparse.ArgumentParser(
        prog="binowl packers",
        description="PE 壳家族节名签名表：verified/documented 双层判据 + not-in-known-list 输出语义（R77）")
    ap.add_argument("file", help="待分析的 PE 文件")
    args = ap.parse_args(argv)
    if not os.path.exists(args.file):
        print("binowl: %s: 文件不存在" % args.file, file=sys.stderr)
        return 2
    data = open(args.file, "rb").read()
    if data[:2] != b"MZ":
        print("binowl packers: %s: 非 PE（壳家族节名判据为 PE 专属结构）" % args.file,
              file=sys.stderr)
        return 2
    try:
        if _pe_section_names(data) is None:
            print("binowl: %s: 解析失败(MZ 但无合法 PE 头)" % args.file, file=sys.stderr)
            return 3
        print(render(detect_packer_family(data)), end="")
    except (IndexError, struct.error) as e:
        print("binowl: %s: 解析失败(截断/损坏: %s)" % (args.file, e), file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
