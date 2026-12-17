#!/usr/bin/env python3
"""make_tail_samples.py — M3.4② 容器尾部 blob 判据库样本构造器（2026-12-14）。

三格式各构造正负样本（R2：先画地址表再写字节；R71：数值先预演算）：

  PNG : sig(8)+IHDR(25)+IDAT(22，zlib.compress(b"\\x00\\x00")=10B 实测锚定)+IEND(12)=67B clean；+190B blob = 257B
  PE  : minipe.exe（节表 RAW 后无追加=clean 对照）+190B=pe_tail；
        +8B 假 DER 证书 + DataDirs[4] 指向 = pe_cert（cert 合法居民案例）
  GGUF: magic(4)+ver(4)+tensor_count(8)+kv_count(8)=24B；KV[0]=42B
        （key"general.architecture"=20 字符→28B+type4B+str"L3"10B）；
        tensor info[0]=33B（name"T"9B+n_dims4B+dims8B+type4B+off8B）；
        infos_end=99；data_start=align(99,32)=128；张量 2×F32=8B →
        tensor_end=136；clean=136B；+190B blob=326B

[postcheck] 构造即验证：每样本调 binowl.tail 对应判据函数对拍（构造器与
判据模块双向独立——R3 金标准延续）。任何 FAIL → exit 1。
幂等：纯 bytes 计算，重跑字节恒定（sha256 两次全等 = A1）。
"""
import hashlib
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(ROOT, "tests", "fixtures")
sys.path.insert(0, ROOT)

from binowl import tail as tailmod  # noqa: E402 —— 构造器与判据对拍（R3 独立双源）

BLOB = b"huai-remote-config-v1-marker" + b"\x00" * (190 - 28)  # 190B：银狐 MuMu 配置区致敬（marker=28 字符）


# ---- PNG（字段：len 4B BE + type 4B + data + crc 4B） ----
def png_chunk(typ, data):
    return struct.pack(">I", len(data)) + typ + data + \
        struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF)


def make_png(with_tail):
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)      # 1×1 灰度 8bit
    idat = zlib.compress(b"\x00\x00")                           # 1 行：filter 0 + 1 像素
    buf = (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr)
           + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b""))
    assert len(png_chunk(b"IHDR", ihdr)) == 25 and len(png_chunk(b"IEND", b"")) == 12  # R71 预演算
    assert len(buf) == 67, "PNG clean 应为 67B，实为 %d" % len(buf)
    return buf + BLOB if with_tail else buf


# ---- PE（minipe 基底；cert 目录 va 字段=文件偏移 PE 特例） ----
def make_pe_tail():
    d = bytearray(open(os.path.join(FIX, "minipe.exe"), "rb").read())
    res = tailmod.pe_tail(bytes(d))
    assert res["segments"] is None, "minipe 基底应 clean，实有 %r" % res["segments"]
    return bytes(d) + BLOB


def make_pe_cert():
    d = bytearray(open(os.path.join(FIX, "minipe.exe"), "rb").read())
    e = struct.unpack_from("<I", d, 0x3C)[0]
    magic = struct.unpack_from("<H", d, e + 24)[0]
    optsz = struct.unpack_from("<H", d, e + 20)[0]
    n_sec = struct.unpack_from("<H", d, e + 6)[0]
    sec_off = e + 24 + optsz
    sections_end = 0
    for i in range(n_sec):
        rs, rp = struct.unpack_from("<II", d, sec_off + i * 40 + 16)
        if rs:
            sections_end = max(sections_end, rp + rs)
    cert = b"\x30\x82\x04\xac\x00\x00\x00\x00"                # 8B 假 DER 头（内容真伪超判据）
    dir_off = e + 24 + (112 if magic == 0x20B else 96) + 4 * 8  # DataDirs[4]=SECURITY
    struct.pack_into("<II", d, dir_off, sections_end, len(cert))  # va=文件偏移（PE 特例）
    return bytes(d) + cert


# ---- GGUF（v3：1 KV + 1 张量 F32[2]；预演算见 docstring） ----
def make_gguf(with_tail):
    def u64(v):
        return struct.pack("<Q", v)

    def s_(b):
        return u64(len(b)) + b

    kv_key = s_(b"general.architecture")
    kv = kv_key + struct.pack("<I", 8) + s_(b"L3")             # type 8=string
    tinfo = s_(b"T") + struct.pack("<I", 1) + u64(2) + \
        struct.pack("<I", 0) + u64(0)                          # 1 维 [2] F32 offset 0
    head = GGUF_MAGIC_PLACEHOLDER + struct.pack("<I", 3) + u64(1) + u64(1)
    infos_end = 24 + len(kv) + len(tinfo)
    data_start = (infos_end + 31) // 32 * 32
    assert infos_end == 99 and data_start == 128, "GGUF 预演算失败：%d/%d" % (infos_end, data_start)
    tensor = struct.pack("<2f", 1.0, 2.0)                     # 2×F32=8B → tensor_end=136
    buf = head + kv + tinfo + b"\x00" * (data_start - infos_end) + tensor
    assert len(buf) == 136, "GGUF clean 应为 136B，实为 %d" % len(buf)
    return buf + BLOB if with_tail else buf


GGUF_MAGIC_PLACEHOLDER = b"GGUF"


def main():
    samples = {
        "png_clean.png": make_png(False),
        "png_tail.png": make_png(True),
        "pe_tail.exe": make_pe_tail(),
        "pe_cert.exe": make_pe_cert(),
        "gguf_clean.gguf": make_gguf(False),
        "gguf_tail.gguf": make_gguf(True),
    }
    ok = fail = 0
    for name, buf in samples.items():
        p = os.path.join(FIX, name)
        with open(p, "wb") as f:
            f.write(buf)
        # [postcheck] 构造即验证（构造器 ↔ 判据模块独立对拍）
        res = tailmod.detect_tail(buf)
        segs = res.get("segments")
        exp_blob = name.endswith(("_tail.png", "_tail.exe", "_tail.gguf"))
        if exp_blob:
            good = segs and len(segs) == 1 and segs[0]["length"] == 190
        elif name == "pe_cert.exe":
            good = (not segs) and res.get("known_tail") and \
                res["known_tail"]["kind"] == "certificate"
        else:
            good = not segs
        tag = "PASS" if good else "FAIL"
        ok, fail = ok + (good), fail + (not good)
        print("%s %-15s %7dB  sha256=%s  segments=%s known_tail=%s" % (
            tag, name, len(buf), hashlib.sha256(buf).hexdigest()[:16],
            [(s["start"], s["length"]) for s in (segs or [])],
            (res.get("known_tail") or {}).get("kind")))
    print("postcheck: %d/%d PASS" % (ok, ok + fail))
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
