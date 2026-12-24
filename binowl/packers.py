"""binowl.packers — 壳家族判据库：PE 节名签名表（M3.4，2026-12-09）
+ ELF UPX PackHeader 结构层（M3.4③，2026-12-19）+ not-in-known-list 语义（R77）。

fp 壳家族判据库第一刀：PE 壳的**节名级**静态判据（经典外部可见特征，
零解压零语义猜测——净室观察法延续）。判据表双层证据分级（永不混写）：

  verified  : UPX（UPX0/UPX1 ≥2 节名命中）——本机 cli64_upx.exe 真实样本
              实证（M2.1 定标遗产，2026-11-16）
  documented: VMProtect（.vmp0/.vmp1/.vmp2，≥2）· Themida/WinLicense
              （.themida/.themepack/.winlic，≥1）· Enigma（.enigma1/.enigma2，≥1）
              · ASPack（.aspack/.adata，≥1）· MPRESS（.MPRESS1/.MPRESS2 带点——2026-12-19 真实样本校准，≥2）
              ——文献级节名判据，本机无真实家族样本，如实分层不冒充 verified。

**R77 输出语义（黑名单判据必须声明不完备性）**：
  命中   → {family, criteria_tier, evidence:[节名], semantic:"in-known-list"}
  非 PE → {family: None, semantic:"out-of-scope"}（2026-12-19：未做判定不冒充「查过」）；
  未命中 → {family: None, semantic:"not-in-known-list", known_families:[...],
            incompleteness: "未命中≠未加壳：未知壳/魔改节名/壳后重命名节均漏检"}
黑名单型判据的输出语义钉死 not-in-known-list——绝不断言「无壳/安全」。

节名读取为本模块自有轻量实现（8 行，与 fingerprint._pe_section_names 同逻辑
不同实例）：MP-6 拆卸零残留——本模块不依赖任何非内核模块，删 fingerprint
不影响 packers，反之亦然。
"""
import re
import struct
import zlib

MODULE_META = {
    "key": "packers",
    "title": "壳家族判据库（PE 节名签名表 + ELF UPX PackHeader 结构层；not-in-known-list 语义）",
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
    # 2026-12-19 真实样本校准（dataset-packed-pe 实测）：MPRESS 真实节名**带前导点**
    # （.MPRESS1/.MPRESS2）——12-09 文献态写法漏点致真实样本 0/2 漏报；纯文献判据
    # 零验证的实证（自构造 fixture 与表同错互证不出，R79）。真实样本不进分发集，
    # 钉测试 test_mpress_dotted_sections_hit 手工复刻同形态节名。
    ("MPRESS", (".MPRESS1", ".MPRESS2"), 2, "documented"),
    # 2026-12-19 校准回路 B2：真实样本字节实证（dataset-packed-pe，2/2 首节名恰为 "MEW"）
    ("MEW", ("MEW",), 1, "verified"),
    # 2026-12-19 壳族覆盖扩大（先封存后推导，TASK_new_families.md；真实样本 = dataset-packed-pe 的开发样本）：
    # NSPack：三个真实样本的节名都是 nsp0 / nsp1，稳定且有辨识度 → 凭节名。它的入口点落在数据区，
    #         三个样本各不相同，没有可用的入口点模式（节名被抹就认不出——如实记的缺口）。
    # WinUpack：五个开发样本分两种形态——两个的节名是 .Upack / .rsrc；另三个节名是乱码、入口点指向
    #           字符串 "LoadLibraryA"（见入口点表）。节名与入口点两条都用，任一命中即判。
    ("NSPack", ("nsp0", "nsp1"), 2, "verified"),
    ("WinUpack", (".Upack",), 1, "verified"),
    # 2026-12-22 第二批恢复（PLAN 批次 B；TASK_new_families_b2.md）：PEtite 五个真实样本（3 开发 + 2 封存）
    # 都保留 .petite 节名（DiE 旁证一致）→ 文献判据升 verified。它的入口点另有通配模式（见入口点表），
    # 节名与入口点两条并用。
    ("PEtite", (".petite",), 1, "verified"),
)

# 入口点 stub 字节判据（节名被抹的壳——FSG 把节名清零，节名表无从下手）。
# 判据回答「凭节名还是凭字节特征」：FSG 只能凭字节。模式取自两个真实样本入口点的公共字节
# （BB d0 01 40 00 | BF 00 10 40 00 | BE …… | 53 E8 0A 00 00 00 02 D2 75 05 ——地址字节随样本变，
# 用 .. 通配）；DiE 签名库 packer_FSG.2.sg 只作线索，模式以样本字节为准、经全部对照样本负样本验证。
# 'verified' = 真实样本实证（2 个）；不外推版本号（DiE 的「1.0」命名未经独立验证）。
PACKER_EP_SIGS = (
    # 写法：十六进制文本，每 2 字符=1 字节，「..」=1 字节通配（地址字段 4 字节=「........」）
    ("FSG", b"BB........BF........BE........53E80A00000002D27505", 2),
    # 校准回路第二段（2026-12-19 18:45「继续」）扩展：模式由 tests/ep_pattern_derive.py 从同族真实样本
    # 入口点公共字节推导（每族 ≥2 个样本；只有一个真实样本的家族不入表——分不清壳的固定字节与巧合字节）。
    # UPX：三个 PE32 样本的公共部分是「pushad; mov esi,imm32; lea edi,[esi+disp32]; push edi」，之后各版本
    # 略有出入（带过滤器时多 12 字节），所以用「~」= 0–16 字节的可变间隔接到后面的解压循环公共字节。
    # MPRESS / ASPack：两个样本入口点前 40 字节完全相同，取前 32 字节。MEW：入口点在文件末尾的跳转 stub。
    # 不入表（如实记）：Enigma 两个样本入口点字节毫无公共部分；Themida 只有一个真实样本；
    # UPX 的 PE64 形态只有一个样本（cli64_upx.exe）。
    # UPX 分两条（PE32 / PE64 各自的解压 stub）。模式开头的「~」= 入口点之后允许先有一段别的指令：
    # upx 5.0.2 会在 stub 前面放一段「cmp byte [esp+8],1 / jne」的检查（PE32 12 字节、PE64 24 字节），
    # 老版本（dataset 里的三个样本）没有——首版把模式钉死在入口点第一个字节，留出集里 upx 5.0.2
    # 加壳的三个文件抹除节名后 0/3，才看出这一点。样本数：PE32 = 老版 3 + 5.0.2 的 3；PE64 = 5 个。
    # PE32 这条不钉「push edi」：带过滤器的变体（mapi 样本）在 lea edi 之后走的是 call，没有那个 57。
    ("UPX", b"~60BE........8DBE........~8A064688074701DB75078B1E83EEFC11", 6),
    ("UPX", b"~53565755488D35........488DBE........57", 5),
    ("MPRESS", b"60E80000000058055A0B00008B3003F02BC08BFE66ADC1E00C8BC850AD2BC803F1", 2),
    ("ASPack", b"60E803000000E9EB045D4555C3E801000000EB5DBBEDFFFFFF03DD81EB", 2),
    # MEW：入口点在文件末尾的跳转 stub。2026-12-19 留出集 v2 抹除节名后两个 MEW 样本漏判，用数据集里
    # 另 3 个开发侧样本复核：首版模式把跳转后的第 4 字节钉成 40，实际随样本变（40/D0/C0/50）→ 改为通配，
    # 模式取 5 个样本的公共字节。
    ("MEW", b"E9......FF0C....000000000000000000......000C", 5),
    # PECompact：节名是通用的 .text / .rsrc，靠不住 → 只能凭入口点字节（三个真实样本的公共字节）。
    ("PECompact", b"B8......005064FF35000000006489250000000033C08908", 3),
    # WinUpack 的两种入口点形态：入口点指向字符串 "LoadLibraryA"（3 个样本）/ UPX 式解压 stub（2 个样本）。
    ("WinUpack", b"0B014C6F61644C69627261727941000018100000", 3),
    ("WinUpack", b"60E809000000........E90602000033C95E870E", 2),
    # Themida：校准回路第三批 R1（2026-12-19）。节名被抹后原先认不出；4 个真实开发样本的入口点前 32 字节
    # 完全一致（它们大多连节名都是空格，本来就靠不了节名）。
    ("Themida", b"E84B0100005389E3538B73088B7B10FCB2808A0646880747BB0200000000D275", 4),
    # 2026-12-22 第二批恢复（PLAN 批次 B）：RLPack（3 样本全固定，判别力 253.1 比特）、
    # TELock（3 样本，34/48 固定，102.4 比特）、PEtite（3 样本，43/48 固定，246.9 比特；
    # 与 .petite 节名判据并用）。判别力按 ep_pattern_derive 的相邻字节统计法记录。
    ("RLPack", b"60E8000000008B2C2483C404837C242801750C8B4424248985E00C0000EB0C8B85DC0C00008985E00C0000E887010000", 3),
    ("TELock", b"E925E4FFFF000000........1E....0000000000000000003E....002E....0026....0000000000000000004B....00", 3),
    ("PEtite", b"B800....006A0068......0064FF350000000064892500000000669C60508BD803006870BC00006A00FF501C8BCC8DA0", 3),
)
EP_MIN_FIXED = 8      # 每条模式的固定字节下限（太少的固定字节容易与普通代码撞车）
EP_GAP_MAX = 48       # 「~」间隔的上限（字节）：前导检查 24 字节 + 带过滤器 stub 的中段 37 字节，留余量
# 判别力下限（第四批，TASK_discrimination_bits.md）：入口点模式的固定字节在普通程序里碰巧全部对上的概率，
# 取 -log2（比特）。此前的入表规则只有「固定字节不少于 EP_MIN_FIXED 个」，实测它与真实强弱并不成正比
# （MEW 14 个固定字节约 41 比特；FSG 13 个固定字节约 86 比特），所以现在两个条件都看。
# 下限的推导——先定预算，再对照数据：binowl 对每个 PE 在入口点处最多试 10 条模式；假设扫描 10 亿个文件、
# 允许 1 次误报，则单次碰巧命中的概率须不超过 1e-10（约 33 比特），取整为 35。
# EP_BITS 记录每条模式在 2026-12-19 的未加壳样本上算出的判别力（`tests/ep_pattern_derive.py --table` 可重算核对）。
EP_BITS_MIN = 35
# 2026-12-19 在 711 万字节的未加壳样本上算出（相邻固定字节用二元统计）。最弱的是 MEW 41.2 比特。
EP_BITS = {
    b"BB........BF........BE........53E80A00000002D27505": 86.3,                                # FSG
    b"~60BE........8DBE........~8A064688074701DB75078B1E83EEFC11": 160.4,                      # UPX（PE32）
    b"~53565755488D35........488DBE........57": 62.5,                                          # UPX（PE64）
    b"60E80000000058055A0B00008B3003F02BC08BFE66ADC1E00C8BC850AD2BC803F1": 237.7,              # MPRESS
    b"60E803000000E9EB045D4555C3E801000000EB5DBBEDFFFFFF03DD81EB": 187.9,                      # ASPack
    b"E9......FF0C....000000000000000000......000C": 41.2,                                     # MEW
    b"B8......005064FF35000000006489250000000033C08908": 101.8,                                # PECompact
    b"0B014C6F61644C69627261727941000018100000": 109.7,                                        # WinUpack（入口点指向字符串）
    b"60E809000000........E90602000033C95E870E": 93.3,                                         # WinUpack（解压 stub）
    b"E84B0100005389E3538B73088B7B10FCB2808A0646880747BB0200000000D275": 205.6,                # Themida
    b"60E8000000008B2C2483C404837C242801750C8B4424248985E00C0000EB0C8B85DC0C00008985E00C0000E887010000": 253.1,  # RLPack
    b"E925E4FFFF000000........1E....0000000000000000003E....002E....0026....0000000000000000004B....00": 102.4,  # TELock
    b"B800....006A0068......0064FF350000000064892500000000669C60508BD803006870BC00006A00FF501C8BCC8DA0": 246.9,  # PEtite
}
KNOWN_FAMILIES = tuple(dict.fromkeys(
    tuple(f for f, _, _, _ in PACKER_SECTION_SIGS) + tuple(f for f, _, _ in PACKER_EP_SIGS)))

INCOMPLETENESS = ("未命中≠未加壳：未知壳族/魔改节名/壳后重命名节均不在表中"
                  "（黑名单判据不完备，R77；检测移行为侧是已知边界）")

# ---- ELF 结构层：UPX PackHeader（2026-12-19 M3.4③，TASK_elfpackers.md）----
# 权威来源 = upx 源码（主干 ef0ffcd，2026-12-16）：
#   src/packhead.cpp  getPackHeaderSize(): version<=3→24 / <=9→28（非 DOS）/ >=10→32 字节
#   src/packhead.cpp  putPackHeader(): 小端通用分支 p+8 u_adler / p+12 c_adler / p+16 u_len /
#                     p+20 c_len / p+24 u_file_size；大端分支（format>=128）长度在前、adler 在后
#   src/packhead.cpp  get_packheader_checksum(): p[31] == sum(p[4:31]) % 251（1 字节，非 32 位）
#   src/conf.h        UPX_MAGIC_LE32 0x21585055；格式号与压缩方法号表
#   src/stub/src/include/linux.h  l_info / p_info / b_info（l_info 紧随程序头表）
# 布局事实（真实样本字节实证）：头位于 **EOF-36**（32 字节头 + 其后 4 字节尾块）；
# 研究阶段凭记忆的三次假设（32 位 adler 校验 / EOF-4 尾魔数 / 大小端同序）全部被推翻。
UPX_MAGIC = b"UPX!"
UPX_HDR_MIN_VER = 10                     # 仅解析 >=10（32 字节布局，源码验证过）
UPX_ELF_FORMATS = {                     # 格式号 → (源码宏名, 期望 e_machine 集)；>=128 为大端
    12: ("UPX_F_LINUX_ELF_i386", (3,)),
    22: ("UPX_F_LINUX_ELF64_AMD64", (62,)),
    23: ("UPX_F_LINUX_ELF32_ARM", (40,)),
    30: ("UPX_F_LINUX_ELF32_MIPSEL", (8,)),
    39: ("UPX_F_LINUX_ELF64_PPC64LE", (21,)),
    42: ("UPX_F_LINUX_ELF64_ARM64", (183,)),
    45: ("UPX_F_LINUX_ELF64_RISCV64", (243,)),
    132: ("UPX_F_LINUX_ELF32_PPC32", (20,)),
    133: ("UPX_F_LINUX_ELF32_ARMEB", (40,)),
    137: ("UPX_F_LINUX_ELF32_MIPS", (8,)),
    140: ("UPX_F_LINUX_ELF64_PPC64", (21,)),
}
UPX_METHODS = {2: "M_NRV2B_LE32", 3: "M_NRV2B_8", 5: "M_NRV2D_LE32", 8: "M_NRV2E_LE32",
               14: "M_LZMA", 15: "M_DEFLATE"}   # src/conf.h（15 标注 NOT YET USED）
UPX_ID = re.compile(rb"\$Id: UPX (\d+\.\d+)")
ELF_INCOMPLETENESS = ("ELF 壳族表仅 UPX（EOF-36 PackHeader 结构判据；头版本<10 不解析）；"
                      "未命中≠未加壳：自定义 stub/魔改或删除尾部头/shc 等 ELF 壳不在表中；"
                      "结构可手造——命中是结构事实，不是来源证明")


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


def _pe_entry_offset(data):
    """PE 入口点 RVA → 文件偏移（节表区间换算）。读不出返回 None（不抛，fuzz F1）。"""
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        n = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
        magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
        # AddressOfEntryPoint 在可选头 +16，PE32(0x10B) 与 PE32+(0x20B) 相同——首版对 PE32+ 误取 +24
        # （那是 ImageBase），真实 x64 样本 cli-64.exe 入口点换算恒 None，被「找可用 fixture」顺带抓出
        aep = struct.unpack_from("<I", data, e_lfanew + 24 + 16)[0]
        off = e_lfanew + 24 + optsz
        for i in range(n):
            # 节表行 +8 起字段序：VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData
            # （首版按 va,vsz,ro,rsz 写——字段序凭记忆错，两个真实样本立刻全不命中）
            vsz, va, rsz, ro = struct.unpack_from("<IIII", data, off + i * 40 + 8)
            if va <= aep < va + max(vsz, rsz) and aep - va < rsz:
                return ro + (aep - va)
    except (struct.error, IndexError):
        return None
    return None


def _ep_tokens(pat):
    """把模式文本切成 (kind, value) 序列，kind ∈ {"fix", "any", "gap"}。

    写法：十六进制文本，每 2 字符 = 1 字节；「..」= 1 字节通配；「~」= 0–EP_GAP_MAX 字节的可变间隔。
    切词后再统计/转正则——「~」会让后面的字符落在奇数位，按固定步长数会数错（首版即踩）。
    """
    out, i = [], 0
    while i < len(pat):
        if pat[i:i + 1] == b"~":
            out.append(("gap", None))
            i += 1
        elif pat[i:i + 2] == b"..":
            out.append(("any", None))
            i += 2
        else:
            out.append(("fix", bytes.fromhex(pat[i:i + 2].decode("ascii"))))
            i += 2
    return out


def _ep_regex(pat):
    """入口点模式 → 正则（锚在入口点开头）。"""
    return b"".join(
        b".{0,%d}" % EP_GAP_MAX if k == "gap" else b"." if k == "any" else re.escape(v)
        for k, v in _ep_tokens(pat))


def _ep_fixed(pat):
    """模式里的固定字节数（通配与间隔不计）。"""
    return sum(1 for k, _ in _ep_tokens(pat) if k == "fix")


def detect_ep_family(data):
    """入口点 stub 字节层（与节名无关）。命中 → {family, criteria_tier, evidence, ep_samples}；否则 None。

    只看入口点起的 96 字节；读不出入口点（头损坏/非 PE）不做判定。
    """
    ep = _pe_entry_offset(data)
    if ep is None:
        return None
    stub = data[ep:ep + 96]
    for family, pat, n in PACKER_EP_SIGS:
        if re.match(_ep_regex(pat), stub, re.S):
            return {"family": family, "criteria_tier": "verified",
                    "evidence": ["EP stub pattern @file 0x%x (%s; %d real samples; %s bits)"
                                 % (ep, pat.decode("ascii"), n,
                                    "%.0f" % EP_BITS[pat] if pat in EP_BITS else "unrecorded")],
                    "ep_samples": n}
    return None


def _pe_section_rows(data):
    """PE 节表行 → [(虚拟大小, 虚拟地址, 文件大小, 文件偏移, 属性)]；读不出返回 None（不抛）。"""
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        n = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        off = e_lfanew + 24 + struct.unpack_from("<H", data, e_lfanew + 20)[0]
        rows = []
        for i in range(n):
            a = off + i * 40
            if a + 40 > len(data):
                break
            vsize, va, rawsize, rawoff = struct.unpack_from("<IIII", data, a + 8)
            rows.append((vsize, va, rawsize, rawoff, struct.unpack_from("<I", data, a + 36)[0]))
        return rows
    except (struct.error, IndexError):
        return None


def _pe_entry_rva(data):
    """PE 头里的入口点地址（RVA）；读不出返回 None。"""
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        return struct.unpack_from("<I", data, e_lfanew + 24 + 16)[0]
    except struct.error:
        return None


# ---- PE 节表结构判据层（既不看节名，也不看入口点字节；校准回路第三批 R1，2026-12-19）----
# 节名改一个字节就没了，有的壳入口点处又是数据，所以再加一层只看节表常量的判据。
# 每条规则都来自 ≥5 个真实开发样本的一致形态；数值为什么是这些常量没有查明，只作为经验判据。
PACKER_SECTION_STRUCT_SIGS = (
    # Enigma Virtual Box：倒数第二节 虚拟大小 0x1000 / 文件大小 0x1D000 / 属性 0xE0000040；
    # 末节 虚拟大小 == 文件大小、属性 0xE00000E0（5 个真实开发样本一致；它们的入口点字节不一致）。
    ("Enigma", "enigma_tail", 5),
    # NSPack：恰好两节、两节属性同为 0xE0000060、入口点 = 首节虚拟地址 + 0x1B（5 个真实开发样本一致；
    # 入口点处是数据，做不出入口点字节模式）。
    ("NSPack", "nspack_two_sections", 5),
)


def detect_section_struct_family(data):
    """PE 节表结构层。命中 → {family, criteria_tier, evidence, struct_samples}；否则 None。"""
    rows = _pe_section_rows(data)
    if not rows:
        return None
    hit = None
    if len(rows) >= 2:
        a, b = rows[-2], rows[-1]
        if a[0] == 0x1000 and a[2] == 0x1D000 and a[4] == 0xE0000040 and b[0] == b[2] and b[4] == 0xE00000E0:
            hit = "enigma_tail"
    rva = _pe_entry_rva(data)
    if hit is None and len(rows) == 2 and rows[0][4] == rows[1][4] == 0xE0000060 \
            and rva is not None and rva - rows[0][1] == 0x1B:
        hit = "nspack_two_sections"
    for family, rule, n in PACKER_SECTION_STRUCT_SIGS:
        if rule == hit:
            return {"family": family, "criteria_tier": "verified",
                    "evidence": ["section structure: %s (%d real samples)" % (rule, n)], "struct_samples": n}
    return None


# ---- PE 结构层：UPX PackHeader（校准回路第三批 R1，2026-12-19）----
# upx 把 32 字节 PackHeader 放在 PE 头部区的末尾：SizeOfHeaders − 36 起是 4 字节魔数 "UPX!"，随后是头。
# 15 个真实加壳 PE（老版本与 5.0.2、PE32 与 PE64、五种压缩方法）位置全部一致、头部校验全部通过。
# 字段布局与校验算法取自 upx 源码 src/packhead.cpp（putPackHeader / get_packheader_checksum）：
#   [0:4] 魔数  [4] version  [5] format  [6] method  [7] level  …  [31] = sum([4:31]) % 251
# 格式编号取自 src/conf.h。这一层让 UPX 的识别既不依赖节名，也不依赖入口点字节。
UPX_PE_FORMATS = {9: "UPX_F_W32PE_I386", 36: "UPX_F_W64PE_AMD64", 43: "UPX_F_W64PE_ARM64"}


def upx_pe_adler_check(data, c_len, c_adler):
    """PE 的 c_adler 复算（队列批次 D，2026-12-24；upx 5.0.2 源码定标，TASK_upx_pe_adler.md）。

    公式（src/packer.cpp:251，压缩收尾处）：
        ph.c_adler = upx_adler32(压缩输出, ph.c_len, ph.c_adler) —— 对压缩流累计算 adler32，
        初值（src/packer.cpp:494）= upx_adler32(nullptr, 0) = 1。PE 把整个文件压成**一条流**，
    没有 ELF 那种逐块的 b_info 头——所以 ELF 的块链解析在 PE 上一无所获。
    布局（src/pefile.cpp 的 pack0，2465–2467 行注释）：
        section 1（UPX1）= [ident + header] + packed_data + unpacker + tls + loadconf
        —— 压缩数据排在壳代码**之前**。标识串与头部副本塞得进 PE 头部区时（identsplit ==
        identsize），节数据区起点就是压缩流：两个真实样本实测起点 = 节数据区起点
        （0x400 / 0x200），复算相符且全文唯一命中。塞不下时节起点先跟 ic 字节再接压缩流
        （pefile.cpp:2475–2484），此时节内自带一份 PackHeader、压缩流紧随其后——
        **这一形态只按源码规则实现，没有真实样本实证（如实）**。
    返回 {stream_offset, form, recomputed, match}：match = True 相符 / False 不符 / None 无法定位。
    intact 仅表示「复算相符」，不等于证明未被改过（压缩流连同头里的 c_adler 一起改，这里看不出来）。
    """
    res = {"stream_offset": None, "form": None, "recomputed": None, "match": None}
    if not c_len:
        return res
    cands = []
    for (_vs, _va, rs, ro, _at) in (_pe_section_rows(data) or []):
        if rs and ro + c_len <= ro + rs:
            cands.append((ro, "节数据区起点（ident+头部副本全在 PE 头部区）"))
        if rs:
            j = data.find(b"UPX!", ro, ro + min(rs, 64))
            if j != -1 and j + 32 + c_len <= ro + rs:
                cands.append((j + 32, "节内 PackHeader 副本之后（ident+头部副本未全塞进 PE 头部区）"))
    first = None
    for s, form in cands:
        got = zlib.adler32(data[s:s + c_len]) & 0xFFFFFFFF
        if first is None:
            first = (s, form, got)
        if got == c_adler:
            res.update(stream_offset=s, form=form, recomputed=got, match=True)
            return res
    if first:                       # 按规则定位到了流，但校验不符
        res.update(stream_offset=first[0], form=first[1], recomputed=first[2], match=False)
    return res


def upx_pe_packheader(data):
    """PE 头部区末尾的 UPX PackHeader。命中 → 判定字典（含 packheader 细节）；否则 None（不抛）。

    位置：魔数在「首节文件偏移 − 32」处，32 字节头部正好填到首节文件数据开始之前。
    不能用 SizeOfHeaders 字段定位——老版本 upx 把它写成 0x1000，比真正的头部区大（DarkNamer 实测）；
    首版按 SizeOfHeaders − 36 找，15 个样本里一个都对不上。老到没有 PackHeader 的 upx 件
    （folrep：全文没有 "UPX!"）这一层认不出，靠节名 / 入口点判据。
    """
    rows = _pe_section_rows(data)
    cands = []
    if rows:
        cands.append(rows[0][3] - 32)
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        cands.append(struct.unpack_from("<I", data, e_lfanew + 24 + 60)[0] - 32)
    except struct.error:
        return None
    for t in cands:
        if t < 0 or t + 32 > len(data) or data[t:t + 4] != b"UPX!":
            continue
        version, fmt, method, level = data[t + 4], data[t + 5], data[t + 6], data[t + 7]
        if version < UPX_HDR_MIN_VER or fmt not in UPX_PE_FORMATS or data[t + 31] != sum(data[t + 4:t + 31]) % 251:
            continue
        # 头部字段：小端通用分支（src/packhead.cpp:151–152 写入 / :220–221 读回，format < 128）
        u_adler, c_adler, u_len, c_len, u_file_size = struct.unpack_from("<5I", data, t + 8)
        adl = upx_pe_adler_check(data, c_len, c_adler)
        return {"family": "UPX", "criteria_tier": "verified",
                "evidence": ["UPX PackHeader @0x%x (version %d, format %s, method %s, checksum OK)"
                             % (t, version, UPX_PE_FORMATS[fmt], UPX_METHODS.get(method, method))],
                "packheader": {"offset": t, "version": version, "format": fmt, "format_name": UPX_PE_FORMATS[fmt],
                               "method": method, "method_name": UPX_METHODS.get(method, method), "level": level,
                               "u_adler": u_adler, "c_adler": c_adler, "u_len": u_len, "c_len": c_len,
                               "u_file_size": u_file_size,
                               # PE 的 u_file_size 语义未独立验证（ELF 的验证过）——消费端分列显示，不沿用 ELF 的说法
                               "size_semantics": "声明值，语义未独立验证"},
                "adler_check": adl,
                # 篡改态（队列批次 D，2026-12-24；upx 5.0.2 源码定标）：只用头里已有的 c_adler 复算，不新增判据。
                #   intact   = 压缩流按源码布局定位到、复算与头相符（不等于「证明未被改过」）
                #   modified = 定位到了流、复算不符（压缩数据被改过或损坏）
                #   unknown  = 头里声称的压缩流放不进任何节数据区，无法复算（不冒充前两者）
                "tamper": {"state": {True: "intact", False: "modified"}.get(adl["match"], "unknown"),
                           "basis": ("c_adler 复算（仅凭打包文件；压缩流 = 节数据区起点起的 c_len 字节——upx 5.0.2 "
                                     "pefile.cpp pack0 的节布局、packer.cpp 压缩收尾的 c_adler 定义；"
                                     "intact=复算相符，modified=不符，unknown=无法复算）"
                                     if adl["match"] is not None else
                                     "头里声称的压缩流放不进任何节数据区，无法复算——不等于未被改过")}}
    return None


def _upx_blocks(data, start, lim):
    """从 start 起按 [b_info(12B)][压缩数据 sz_cpr] 走块链，遇非法 b_info 止
    （p_unix.cpp unpackExtent：块间无分隔、无逐块校验值）。返回 [(offset, sz_unc, sz_cpr, method)]。"""
    out, p = [], start
    while p + 12 <= lim:
        szu, szc, bm, _ft, _cto, _ = struct.unpack_from("<IIBBBB", data, p)
        if (szu == 0 or szc == 0 or szc > szu or p + 12 + szc > lim
                or (bm not in UPX_METHODS and not (bm == 0 and szc == szu))):
            break
        out.append((p, szu, szc, bm))
        p += 12 + szc
    return out


def upx_elf_adler_check(data, t, u_len, c_len, c_adler, u_file_size):
    """c_adler 复算（只看打包文件本身）：全部块压缩字节按文件块序拼接的 adler32
    == 头 c_adler（语义实证 2026-12-19：真实样本 i386/x64 头版本 13，2/2）。
    块集 = overlay_offset+12 起的前缀链 + 主块（v13：头 u_len/c_len = 主块大小，
    按字节模式定位）+ 紧邻主块之前的小块（回溯，Σsz_unc ≤ u_file_size 约束）。
    v14（upx 5.x）头记总量、主块未定位 → match=None。返回 dict。"""
    lim = len(data) - 36
    res = {"recomputed": None, "match": None, "blocks_found": 0, "note": ""}
    ov = struct.unpack_from("<I", data, t + 32)[0]
    pre = _upx_blocks(data, ov + 12, lim) if 0 < ov < lim else []
    res["overlay_offset"] = ov
    main = None
    if u_len != u_file_size:                       # v13：头记主块大小
        pat = struct.pack("<II", u_len, c_len)
        q = data.find(pat)
        while q != -1 and q < lim - 12:
            szu, szc, bm, _ft, _cto, _ = struct.unpack_from("<IIBBBB", data, q)
            if bm in UPX_METHODS and q + 12 + szc <= lim:
                main = (q, szu, szc, bm)
                break
            q = data.find(pat, q + 1)
    blocks = list(pre)
    if main is not None:
        acc = sum(b[1] for b in pre) + main[1]
        q, extra = main[0], []
        while q - 12 >= (ov + 12):                 # 回溯紧邻主块之前的小块
            found = None
            for szc in range(0, 8192):
                s_ = q - 12 - szc
                if s_ < ov + 12:
                    break
                szu, szc2, bm, _ft, _cto, _ = struct.unpack_from("<IIBBBB", data, s_)
                if (szc2 == szc and szu and szc2 and szc2 <= szu
                        and (bm in UPX_METHODS or (bm == 0 and szc2 == szu))):
                    found = (s_, szu, szc2, bm)
                    break
            if found is None or acc + found[1] > u_file_size:
                break                              # 巧合字节或超出平铺总量 → 不是真块
            extra.insert(0, found)
            acc += found[1]
            q = found[0]
        blocks = sorted(pre + extra + [main])
        comp = b"".join(data[o + 12:o + 12 + szc] for (o, _u, szc, _m) in blocks)
        res["recomputed"] = zlib.adler32(comp)
        res["match"] = (res["recomputed"] == c_adler)
        res["tiles"] = (sum(b[1] for b in blocks) == u_file_size)
    else:
        res["note"] = ("v14（upx 5.x）头记总量，主块未定位（布局未取源码定标）——仅前缀链，未复算")
    res["blocks_found"] = len(blocks)
    res["blocks"] = [{"offset": o, "sz_unc": u, "sz_cpr": c, "method": m}
                     for (o, u, c, m) in blocks[:12]]
    return res


def upx_elf_packheader(data):
    """ELF 的 UPX PackHeader 结构判据（纯静态、源码布局、可证伪）。

    返回命中 dict（family=UPX / criteria_tier=verified / semantic=in-known-list +
    packheader 字段）；无有效头 → None。判据三条件：EOF-36 处 `UPX!` 魔数 ∧
    p[31] == sum(p[4:31]) % 251 ∧ 格式号属 ELF 族 ∧ 头版本 >= 10。
    verified 的含义 = 判据在本机真实样本上实证（字段对官方 upx --fileinfo 逐项相等），
    不是「不可伪造」——结构可手造。"""
    n = len(data)
    if n < 36 + 64 or data[:4] != b"\x7fELF":
        return None
    t = n - 36                                # 32 字节头 + 其后 4 字节尾块
    if data[t:t + 4] != UPX_MAGIC:
        return None
    version, fmt, method, level = data[t + 4], data[t + 5], data[t + 6], data[t + 7]
    if version < UPX_HDR_MIN_VER or fmt not in UPX_ELF_FORMATS:
        return None
    if data[t + 31] != sum(data[t + 4:t + 31]) % 251:
        return None                           # 魔数撞巧/伪造或损坏 → 不算命中
    end = ">" if fmt >= 128 else "<"          # 大端格式（源码：format>=128）字段序亦不同
    if fmt >= 128:
        u_len, c_len, u_adler, c_adler, u_file_size = struct.unpack_from(end + "5I", data, t + 8)
    else:
        u_adler, c_adler, u_len, c_len, u_file_size = struct.unpack_from(end + "5I", data, t + 8)
    filter_, filter_cto, n_mru = data[t + 28], data[t + 29], data[t + 30] + 1
    fmt_name, machines = UPX_ELF_FORMATS[fmt]
    # 交叉证据 1：格式号 ↔ e_machine（ELF 头本身小端/大端由 EI_DATA 决定，与 UPX 格式号独立）
    e_end = "<" if data[5] == 1 else ">"
    # ELF 头 10 字段（R1 数过：type, machine, version, entry, phoff, shoff, flags, ehsize,
    # phentsize, phnum）——首版漏接 e_type 致 e_machine 实为 e_type、l_info 偏移全错（实测抓出）
    _P = "Q" if data[4] == 2 else "I"        # entry/phoff/shoff 宽度按 ELF class（同 elf.py）
    (_etype, e_machine, _v, _e, _phoff, _shoff, _fl, e_ehsize, _pes, e_phnum) = \
        struct.unpack_from(e_end + "HHI" + _P * 3 + "IHHH", data, 16)
    machine_ok = e_machine in machines
    # 交叉证据 2（仅观察，不参与判定）：l_info 紧随程序头表（linux.h），魔数/版本/
    # 格式应与尾部头一致。适用范围实测：头版本 13 真实样本 2/2 成立；版本 14（upx 5.x）
    # 0/3——p_lx_elf.cpp 显示 v14 改用 overlay 指针方案（overlay_offset - sizeof(linfo)
    # 处存 disp），布局未取源码定标 → 标 not_evaluated，不报 inconsistent 造成假象。
    li = e_ehsize + e_phnum * _pes
    l_info = None
    if version >= 14:
        l_info = {"offset": li, "consistent": None,
                  "note": "header version >=14: l_info 位置规则未定标（upx5 overlay 方案），不评估"}
    elif 0 < e_phnum < 64 and li + 12 <= n:
        _lchk, l_magic, l_lsize, l_ver, l_fmt = struct.unpack_from(e_end + "IIHBB", data, li)
        l_info = {"offset": li, "magic_ok": l_magic == 0x21585055,
                  "lsize": l_lsize, "version": l_ver, "format": l_fmt,
                  "consistent": l_magic == 0x21585055 and l_ver == version and l_fmt == fmt}
    m = UPX_ID.search(data)
    ratio = round(c_len / u_len, 4) if u_len else None
    adl = upx_elf_adler_check(data, t, u_len, c_len, c_adler, u_file_size)
    return {"family": "UPX", "criteria_tier": "verified", "semantic": "in-known-list",
            "format": "ELF", "known_families": ["UPX"],
            "evidence": ["EOF-36 PackHeader: UPX! magic",
                         "header_checksum OK (sum(p[4:31]) %% 251 = %d)" % data[t + 31],
                         "header_version %d (>=10, 32B layout)" % version,
                         "format %d = %s (e_machine %d %s)" % (
                             fmt, fmt_name, e_machine, "matches" if machine_ok else "MISMATCH"),
                         "method %d = %s, level %d, filter 0x%02x/0x%02x" % (
                             method, UPX_METHODS.get(method, "?"), level, filter_, filter_cto),
                         "l_info @%d %s" % (li, "consistent" if l_info and l_info["consistent"]
                                             else "not evaluated" if l_info and l_info["consistent"] is None
                                             else "absent/inconsistent"),
                         "stub $Id: UPX %s" % m.group(1).decode() if m else "stub $Id: absent"]
                        + (["c_adler MISMATCH：块压缩数据复算对不上头值（块或头被改动）"]
                           if adl["match"] is False else []),
            "packheader": {"offset": t, "size": 32,
                           "trailer_4": data[t + 32:n].hex(),
                           "trailer_semantic": ("overlay_offset（压缩数据起始偏移；p_unix.cpp "
                                                "find_overlay_offset）；v13 实测 == l_info+12（2/2），v14 不同（未定标）"),
                           "version": version, "format": fmt, "format_name": fmt_name,
                           "method": method, "method_name": UPX_METHODS.get(method),
                           "level": level, "filter": filter_, "filter_cto": filter_cto,
                           "n_mru": n_mru, "u_file_size": u_file_size,
                           "u_len": u_len, "c_len": c_len,
                           "c_over_u": ratio,
                           "c_over_file": round(c_len / u_file_size, 4) if u_file_size else None,
                           "u_adler": u_adler, "c_adler": c_adler,
                           "header_checksum": data[t + 31]},
            "format_matches_machine": machine_ok,
            "l_info": l_info,
            "stub_version": m.group(1).decode() if m else None,
            # 声明值 = 头里读出但本文件上未重算的字段。语义实证（2026-12-19，真实样本头版本 13，2/2）：
            #   c_adler = 全部块压缩字节按文件块序拼接的 adler32（可仅凭打包文件复算 → adler_check）
            #   u_adler = 全部块解压内容按同一顺序拼接的 adler32（需原始文件，本工具不复算）
            #   u_len/c_len = 主块（v13，2/2）；v14 头记总量：u_len == 原始文件大小（3/3），c_len 未定
            "declared_not_verified": (["u_len", "c_len", "u_adler"] + ([] if adl["match"] is True else ["c_adler"])),
            "declared_note": ("语义实证于头版本 13（真实样本 2/2）；v14 主块未定位、u_adler 不在本文件复算"
                              "（需原始文件）。已独立验证：header_checksum / u_file_size / format↔e_machine；"
                              "l_info 仅头版本 13 适用（v14 不评估）"),
            "adler_check": adl,
            # 篡改态（第三批 R3）：只用已有的校验值复算，不新增判据。
            #   intact   = 官方格式自洽且 c_adler 复算相符（未发现改动；不等于「证明未被改过」）
            #   modified = c_adler 复算不符（压缩数据被改过或损坏）
            #   unknown  = 本文件上无法复算（如 upx 5.x 的头版本 14，主块未定位）
            "tamper": {"state": {True: "intact", False: "modified"}.get(adl["match"], "unknown"),
                       "basis": "c_adler 复算（仅凭打包文件）；intact=复算相符，modified=不符，unknown=无法复算"},
            "incompleteness": ELF_INCOMPLETENESS}


def _pe_unparseable(reason):
    """PE 头读不出 → 未做判定。与 not-in-known-list（查过不在名单）严格区分。"""
    return {"family": None, "semantic": "unparseable", "scope": "PE", "format": "PE",
            "evidence": [], "known_families": list(KNOWN_FAMILIES), "error": reason,
            "incompleteness": ("PE 头不完整，节表未能读取——未做任何判定（既非未加壳也非不在名单）；"
                               "CLI 按解析级退出码 3 处理")}


# ---- ELF 家族入口点判据层（ELF 壳家族第一批，2026-12-22；TASK_elf_families_b1.md）----
# 与 PE 入口点层同理：锚在「入口点虚拟地址经 PT_LOAD 换算出的文件偏移」上，只看固定字节。
# 样本来自 dataset-packed-elf（标签=目录名，入库口径；三个壳的官方工具都不在本机，无法复核加壳事实）。
# 每条模式 48 字节全固定（5/2/3/5 个真实开发样本）。入表门槛仍是「全部负样本零误报」
# （tests/test_elf_families.py）；判别力比特是它的量化旁证，见下（执行队列批次 E，2026-12-24，
# TASK_elf_ep_bits.md）——此前写「PE 代码的字节分布对 ELF 不适用」，那是对的：所以这里用 ELF 自己的语料。
ELF_EP_BITS_MIN = 100   # 入表下限：现行最小 164.9 之下留约 65 比特余量（语料漂移动不了几十比特）；
                        # 2^-100 的碰巧匹配对任何现实语料都可忽略。只许上调。
ELF_EP_CORPUS = {"files": 67, "bytes": 8729720, "sha256_12": "e5b76e2a6046"}
ELF_EP_BITS = {         # 判别力（-log2 比特）= 固定字节在未加壳 ELF 语料里碰巧全部对上的概率；
                        # 方法与 PE 同源（tests/ep_pattern_derive.py discrimination_bits：相邻固定字节用
                        # 二元条件概率，其余用单字节分布）。语料 = 仓库 ELF fixtures + 系统未加壳 ELF64，
                        # 规则与重算见 tests/elf_ep_bits.py（不读留出集）；记录值只在同一语料上可复现。
    b"4889e553515256574889efe8030c00005f5e5a595b4831ed504831c0c30f318907895704c341524989ca48c7c0090000": 297.2,   # MidgetPack
    b"5052e8c8020000555351524801fe564889fe4889d731db31c94883cdffe85000000001db7402f3c38b1e4883eefc11db": 302.7,   # Pakkero
    b"e91bc6ffffcccccccccccccccccccccc8b7c2408b8e70000000f05c3cccccccc488b442408c70000000000bf00000000": 164.9,   # Pakkero
    b"e92bc6ffffcccccccccccccccccccccc8b7c2408b8e70000000f05c3cccccccc488b442408c70000000000bf00000000": 165.2,   # Ezuri
    b"f30f1efa31ed4989d15e4889e24883e4f0505449c7c0c05b400048c7c1205b400048c7c7901c400067e892330000f490": 299.7,   # Ward
}
ELF_PACKER_EP_SIGS = (
    ("MidgetPack", b"4889e553515256574889efe8030c00005f5e5a595b4831ed504831c0c30f318907895704c341524989ca48c7c0090000", 5),
    ("Pakkero", b"5052e8c8020000555351524801fe564889fe4889d731db31c94883cdffe85000000001db7402f3c38b1e4883eefc11db", 2),
    ("Pakkero", b"e91bc6ffffcccccccccccccccccccccc8b7c2408b8e70000000f05c3cccccccc488b442408c70000000000bf00000000", 3),
    # Ezuri（第二批 A）：5 个样本入口 VA 恒为 0x55570，48 字节全固定。与 Pakkero 形态 B 仅差 2 个字节
    # （装载器同源），两族各自仍判得准——误报面测试覆盖。
    ("Ezuri", b"e92bc6ffffcccccccccccccccccccccc8b7c2408b8e70000000f05c3cccccccc488b442408c70000000000bf00000000", 5),
    ("Ward", b"f30f1efa31ed4989d15e4889e24883e4f0505449c7c0c05b400048c7c1205b400048c7c7901c400067e892330000f490", 5),
)
ELF_KNOWN_FAMILIES = ("UPX", "MidgetPack", "Pakkero", "Ward", "Ezuri")


def _elf_entry_offset(data):
    """ELF64：入口点虚拟地址 → 文件偏移（经覆盖该地址的 PT_LOAD 换算）；ELF32 / 换算不出 → None。
    ELF32 暂不支持（首批数据集只有 amd64；如实不支持，不猜）。"""
    if len(data) < 64 or data[4] != 2:
        return None
    try:
        entry = struct.unpack_from("<Q", data, 24)[0]
        phoff = struct.unpack_from("<Q", data, 32)[0]
        phnum = struct.unpack_from("<H", data, 56)[0]
        if phoff + phnum * 56 > len(data):
            return None                        # 程序头表越界（模糊测试会构造这种头）——如实不判
        for i in range(phnum):
            typ, flags, off, va, pa, fsz, msz, al = struct.unpack_from("<IIQQQQQQ", data, phoff + i * 56)
            if typ == 1 and va <= entry < va + msz:
                return off + (entry - va)
    except (struct.error, OverflowError):
        return None
    return None


def _elf_ep_match(stub, pat):
    """十六进制文本模式（每 2 字符 = 1 字节，「..」= 1 字节通配）对入口点字节的逐位比较。"""
    raw = pat.decode("ascii")
    if len(stub) < len(raw) // 2 or len(raw) % 2:
        return False
    for i in range(0, len(raw), 2):
        tok = raw[i:i + 2]
        if tok == "..":
            continue
        if stub[i // 2] != bytes.fromhex(tok)[0]:
            return False
    return True


def detect_elf_ep_family(data):
    """ELF 家族入口点层。命中 → {family, criteria_tier, evidence, ep_samples}；否则 None。"""
    ep = _elf_entry_offset(data)
    if ep is None:
        return None
    stub = data[ep:ep + 64]
    for family, pat, n in ELF_PACKER_EP_SIGS:
        if _elf_ep_match(stub, pat):
            return {"family": family, "criteria_tier": "verified",
                    "evidence": ["ELF entry pattern @file 0x%x (%s; %d real samples)"
                                 % (ep, pat.decode("ascii"), n)],
                    "ep_samples": n}
    return None


def _pe_attach_upx_header(res, data):
    """PE 任一层判出 UPX 后，头部结构能解析就附上头部字段与篡改态（队列批次 D，2026-12-24）。

    此前篡改态只在「头部结构层自己命中」时才有——节名没被抹的普通 UPX 文件走节名层先返回，
    一项结论都不带；同一文件不应因为「哪一层先认出」而少一项结论。不新增判据：
    头部解析不出来（WinUpack 这类改过的 UPX、头部被抹）就原样返回。
    """
    if res.get("family") == "UPX" and "tamper" not in res:
        ph = upx_pe_packheader(data)
        if ph:
            for k in ("packheader", "adler_check", "tamper"):
                res[k] = ph[k]
    return res


def detect_packer_family(data):
    """PE 壳家族节名匹配（纯静态、可证伪）。

    返回 dict：命中 → {family, criteria_tier, evidence, semantic}；
    未命中 → {family: None, semantic, known_families, incompleteness}。
    节名集为空/PE 头损坏 → 与未命中同形状（如实含 evidence=[]），
    不猜、不冒充安全结论。
    """
    # 格式闸门（2026-12-19 ELF 恶意样本校准）：非 PE 未做任何判定——不得报
    # not-in-known-list（字面=「查过不在名单」，对 ELF 是假陈述；MCP 通道曾对
    # UPX 加壳 ELF 返回该语义）。对齐 tail 的 unsupported 诚实降级；CLI 入口
    # 早已按格式退出码 2，本闸门让 MCP/库调用两个入口同一诚实度。
    if data[:4] == b"\x7fELF":
        hit = upx_elf_packheader(data)
        if hit:
            hit["known_families"] = list(ELF_KNOWN_FAMILIES)
            return hit
        ep_hit = detect_elf_ep_family(data)
        if ep_hit:
            ep_hit["semantic"] = "in-known-list"
            ep_hit["known_families"] = list(ELF_KNOWN_FAMILIES)
            return ep_hit
        return {"family": None, "semantic": "not-in-known-list", "scope": "ELF",
                "format": "ELF", "evidence": [], "known_families": list(ELF_KNOWN_FAMILIES),
                "incompleteness": ELF_INCOMPLETENESS}
    if data[:2] != b"MZ":
        return {"family": None, "semantic": "out-of-scope", "scope": "PE-only",
                "evidence": [], "known_families": list(KNOWN_FAMILIES),
                "incompleteness": ("判据为 PE 节名 + 入口点 stub 专属，本文件非 PE——未做判定；"
                                   "ELF 的 UPX 壳见 binowl_info（fp 模块）")}
    # 2026-12-19 模糊测试抓出：短 MZ（<64B）让本函数抛 struct.error——CLI 兜成 exit 3，
    # 但 HTML 报告与 MCP 通道对同一份字节直接崩；文档早写「PE 头损坏不猜不冒充」，实现未做到。
    # 修：读不出节表 → 第四种语义 unparseable（未做判定；既非未加壳也非不在名单）。
    try:
        names = _pe_section_names(data)
    except Exception as e:  # noqa: BLE001 —— 库函数对任意字节不得抛（test_fuzz_parsers F1）
        return _pe_unparseable("%s: %s" % (type(e).__name__, e))
    if names is None:                               # MZ 但无合法 PE 签名 / e_lfanew 越界
        return _pe_unparseable("no PE signature at e_lfanew or e_lfanew out of range")
    evidence = []
    if names:
        for family, sigs, need, tier in PACKER_SECTION_SIGS:
            # 节名 8B 定长，C 字符串语义=首 NUL 截止（真实 MEW 样本节名 "MEW\0F\x12…"——
            # 只 rstrip 尾部 NUL 会把后续字节并进名字，12-19 B2 首跑即漏）
            short = [s.split("\x00")[0] for s in names]
            hit = [s for s in sigs if s in short]
            if len(hit) >= need:
                # known_families：HTML/MCP 消费端读该键——命中态原缺失致 HTML 对任何
                # 壳命中样本 KeyError 崩（12-16 潜伏 bug，2026-12-19 加壳 ELF 校准抓出）
                return _pe_attach_upx_header(
                    {"family": family, "criteria_tier": tier,
                     "evidence": hit, "semantic": "in-known-list", "hit_layer": "节名命中",
                     "known_families": list(KNOWN_FAMILIES)}, data)
    # 节表结构层：不看节名、不看入口点字节（Enigma / NSPack 的入口点靠不住）
    st = detect_section_struct_family(data)
    if st:
        st.update(semantic="in-known-list", known_families=list(KNOWN_FAMILIES), hit_layer="节表结构命中")
        return _pe_attach_upx_header(st, data)
    # 入口点 stub 字节层：节名层未命中才查——stub 字节是节名被改名/抹除时的兜底
    ep_hit = detect_ep_family(data)
    if ep_hit:
        ep_hit.update(semantic="in-known-list", known_families=list(KNOWN_FAMILIES), hit_layer="入口点字节命中")
        return _pe_attach_upx_header(ep_hit, data)
    # UPX 头部结构层：放在最后——WinUpack 是改过的 UPX，先让它的节名/入口点判据说话
    ph = upx_pe_packheader(data)
    if ph:
        ph.update(semantic="in-known-list", known_families=list(KNOWN_FAMILIES), hit_layer="头部结构命中")
        return ph
    return {"family": None, "semantic": "not-in-known-list",
            "scope": "PE-only",
            "known_families": list(KNOWN_FAMILIES),
            "incompleteness": INCOMPLETENESS,
            "evidence": evidence}


def render(res):
    """CLI 渲染：命中报家族+证据+判据等级；未命中报 not-in-known-list 语义。"""
    out = ["packers: PE 壳家族判据表（节名 %d 族 + 入口点 stub %d 族；verified=真实样本实证 · documented=文献级）"
           % (len(PACKER_SECTION_SIGS), len(PACKER_EP_SIGS))]
    if res.get("semantic") == "unparseable":
        out.append("family: unknown（semantic: unparseable——未做判定）")
        out.append("reason: %s" % res.get("error"))
        out.append("incompleteness: %s" % res["incompleteness"])
        return "\n".join(out) + "\n"
    if res.get("format") == "ELF" and res["family"] and "packheader" in res:
        out = ["packers: ELF 壳判据（EOF-36 UPX PackHeader + 家族入口点模式）"] + out[1:]
        out.append("family: %s（criteria_tier=%s，判据实证等级）" %
                   (res["family"], res["criteria_tier"]))
        ph = res["packheader"]
        out.append("packheader: version %d | format %d (%s) | method %d (%s) | level %d | "
                   "filter 0x%02x/0x%02x | n_mru %d" % (
                       ph["version"], ph["format"], ph["format_name"], ph["method"],
                       ph["method_name"], ph["level"], ph["filter"], ph["filter_cto"], ph["n_mru"]))
        out.append("            u_file_size %d（已独立验证语义） | u_len %d c_len %d（声明值）"
                   " | c_len/u_len %s" % (ph["u_file_size"], ph["u_len"], ph["c_len"], ph["c_over_u"]))
        _ov, _li = res["adler_check"]["overlay_offset"], res.get("l_info")
        _eq = bool(_li) and _li.get("consistent") is not None and _ov == _li["offset"] + 12
        out.append("            头后 4 字节 = overlay_offset %d（压缩数据起始偏移；%s）" % (
            _ov, "实测 == l_info+12" if _eq else "≠ l_info+12（v14 布局未定标）"))
        for ev in res["evidence"]:
            out.append("evidence: %s" % ev)
        out.append("stub_version: %s（$Id: UPX 串，壳自身版本）" % (res["stub_version"] or "absent"))
        ac = res["adler_check"]
        out.append("adler_check: c_adler 复算 = %s（%d 块） → %s" % (
            ("%08x" % ac["recomputed"]) if ac["recomputed"] is not None else "n/a",
            ac["blocks_found"], "MATCH" if ac["match"] else ("MISMATCH" if ac["match"] is False else ac["note"])))
        out.append("declared_not_verified: %s" % ", ".join(res["declared_not_verified"]))
        out.append("tamper: %s（%s）" % (res["tamper"]["state"], res["tamper"]["basis"]))
        out.append("semantic: in-known-list")
        out.append("incompleteness: %s" % res["incompleteness"])
        return "\n".join(out) + "\n"
    if res.get("format") == "ELF" and res["family"]:
        # 家族入口点层命中（ELF 壳家族第一批）：无 PackHeader / 校验值复算，只有入口点证据
        out = ["packers: ELF 壳判据（EOF-36 UPX PackHeader + 家族入口点模式）"] + out[1:]
        out.append("family: %s（criteria_tier=%s，判据实证等级）" %
                   (res["family"], res["criteria_tier"]))
        out.append("evidence: 入口点字节命中 %s" % ", ".join(res["evidence"]))
        out.append("semantic: in-known-list")
        out.append("incompleteness: %s" % res["incompleteness"])
        return "\n".join(out) + "\n"
    if res["family"]:
        out.append("family: %s（criteria_tier=%s，判据实证等级）" %
                   (res["family"], res["criteria_tier"]))
        # 证据属于哪一层就写哪一层——此前一律写「节名命中」，入口点 / 节表结构 / 头部结构的命中也被这么标（第三批 R3 顺手改正）
        # 命中层由各判据函数显式写出（队列批次 D，2026-12-24：附带头部字段后不能再靠 packheader 键推断——
        # 节名层命中的 UPX 曾被误标成「头部结构命中」）；ELF 路径没有该键，沿用键推断
        layer = res.get("hit_layer") or (
            "入口点字节命中" if "ep_samples" in res else "节表结构命中" if "struct_samples" in res
            else "头部结构命中" if "packheader" in res else "节名命中")
        out.append("evidence: %s %s" % (layer, ", ".join(res["evidence"])))
        if res.get("tamper"):
            out.append("tamper: %s（%s）" % (res["tamper"]["state"], res["tamper"]["basis"]))
        out.append("semantic: in-known-list")
    elif res.get("format") == "ELF":
        out = ["packers: ELF 壳结构判据（EOF-36 UPX PackHeader；表内仅 UPX）"] + out[1:]
        out.append("family: unknown（semantic: not-in-known-list）")
        out.append("known_families: %s" % ", ".join(res["known_families"]))
        out.append("incompleteness: %s" % res["incompleteness"])
        return "\n".join(out) + "\n"
    elif res["semantic"] == "out-of-scope":
        out.append("family: unknown（semantic: out-of-scope——非 PE，未做判定；"
                   "ELF 的 UPX 壳见 binowl_info）")
        out.append("known_families: %s" % ", ".join(res["known_families"]))
        out.append("incompleteness: %s" % res["incompleteness"])
        return "\n".join(out) + "\n"
    else:
        out.append("family: unknown（semantic: not-in-known-list）")
        out.append("known_families: %s" % ", ".join(res["known_families"]))
        out.append("incompleteness: %s" % res["incompleteness"])
    return "\n".join(out) + "\n"


def main(argv=None):
    """`binowl packers <file>`：壳家族判据视图（PE 节名层 + ELF UPX PackHeader 结构层）。

    退出码：0 成功（PE/ELF 命中或未命中皆 0）/ 2 文件级（不存在、非 PE·ELF——
    格式分诊）/ 3 解析级（MZ 无合法 PE 头、截断）——R30 语义分层（iat.py 先例）。
    2026-12-19 变更：ELF 输入由 exit 2（非 PE）→ exit 0（进入判据范围）。
    """
    import argparse
    import os
    import sys

    argv = sys.argv[1:] if argv is None else list(argv)
    ap = argparse.ArgumentParser(
        prog="binowl packers",
        description="壳家族判据：PE 节名签名表（verified/documented 双层）+ ELF UPX PackHeader 结构判据；"
                    "not-in-known-list 输出语义（R77）；非 PE·ELF → out-of-scope")
    ap.add_argument("file", help="待分析的 PE 文件")
    args = ap.parse_args(argv)
    if not os.path.exists(args.file):
        print("binowl: %s: 文件不存在" % args.file, file=sys.stderr)
        return 2
    data = open(args.file, "rb").read()
    if data[:4] == b"\x7fELF":
        print(render(detect_packer_family(data)), end="")
        return 0
    if data[:2] != b"MZ":
        print("binowl packers: %s: 非 PE·ELF（判据为 PE 节名 / ELF UPX PackHeader 专属结构）" % args.file,
              file=sys.stderr)
        return 2
    # 库函数对任意字节不抛（2026-12-19 模糊测试 F1）：PE 头损坏 → semantic=unparseable
    res = detect_packer_family(data)
    print(render(res), end="")
    return 3 if res["semantic"] == "unparseable" else 0    # R30：解析级退出码


if __name__ == "__main__":
    import sys
    sys.exit(main())
