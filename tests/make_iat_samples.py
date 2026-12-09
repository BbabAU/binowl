#!/usr/bin/env python3
# make_iat_samples.py — M3.2/M3.3 自构造 IAT 样本（与 binowl/iat.py 互不引用，双向验证）
# 以 minipe.exe 布局为底（ILT/IAT @RVA 0x2060/0x2040 → RAW 0x660/0x640，1 条 ExitProcess），
# 改 IAT[0] 的存储值制造绑定态：
#   iat_bound.exe  : IAT[0] = IMAGE_BASE+0x1000 = 0x140001000（绑定风格绝对地址）
#   iat_hijack.exe : IAT[0] = 0x41414141（模拟壳 stub / dump 残留改写）
# minipe.exe 本身即 normal 态（IAT==INT），不重复生成。
# M3.3① NOILT 态（改 descriptor.OFT 而非 IAT 值——ILT 被抹，IAT 保持未绑定 RVA）：
#   iat_noilt.exe  : descriptor @RAW0x600 的 OriginalFirstThunk 0x2060 → 0
#                    （真实脱壳场景常态：ILT 抹除后 IAT-only 布局，加载器/解析器须沿 IAT 读名）
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
base = open(os.path.join(HERE, "minipe.exe"), "rb").read()

IAT_RAW = 0x640  # minipe 布局：IAT 数组首条目文件偏移（见 make_minipe.py 注释）
ILT_RVA_RAW = 0x600  # minipe 布局：导入 descriptor 首字段 OriginalFirstThunk 的文件偏移

for name, val in (("iat_bound.exe", 0x140001000), ("iat_hijack.exe", 0x41414141)):
    buf = bytearray(base)
    struct.pack_into("<Q", buf, IAT_RAW, val)
    out = os.path.join(HERE, "fixtures", name)
    open(out, "wb").write(bytes(buf))
    print("%s written, %d bytes, IAT[0]=0x%x" % (out, len(buf), val))

# M3.3① NOILT：抹 descriptor.OFT，IAT 值不动（仍 = 未绑定 RVA 0x2100）
buf = bytearray(base)
struct.pack_into("<I", buf, ILT_RVA_RAW, 0)
out = os.path.join(HERE, "fixtures", "iat_noilt.exe")
open(out, "wb").write(bytes(buf))
print("%s written, %d bytes, OFT=0 (IAT[0] unchanged 0x%x)" %
      (out, len(buf), struct.unpack_from("<Q", buf, IAT_RAW)[0]))

# M3.3③ PE32 32 位（minipe32.exe 布局同构，IAT 数组 @RAW0x640 为 4B thunk）：
#   iat32_hijack.exe : IAT[0] = 0x41414141（4 字节写，壳 stub 风格）→ entry[1] 序号导入保持 UNBOUND
base32 = open(os.path.join(HERE, "minipe32.exe"), "rb").read()
buf = bytearray(base32)
struct.pack_into("<I", buf, IAT_RAW, 0x41414141)          # IAT[0] 4B 写
out = os.path.join(HERE, "fixtures", "iat32_hijack.exe")
open(out, "wb").write(bytes(buf))
print("%s written, %d bytes, IAT[0]=0x%x (4B) ordinal entry @0x644 keeps 0x%x" %
      (out, len(buf), 0x41414141, struct.unpack_from("<I", buf, 0x644)[0]))
