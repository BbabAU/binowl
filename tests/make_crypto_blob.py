#!/usr/bin/env python3
"""M3.5③ 第二刀 B4：cryptolib 判据常量合成正例 fixture 生成器（2026-12-23）。

自构造、零第三方版权（判据常量为公开密码学标准常量，拼接即合成样本）：
wolfSSL 版本串（documented 库层）+ ChaCha sigma（verified 强常量）+ AES S-box
前 16B（verified）+ TEA delta 4B（documented weak）+ CRC32 反射表前 16B（verified）。
布局：前 0x40 字节零填充垫底——0x3C 处为四个零字节（非 PE、无 Rich 可解码，
build_samples.py --check 的 rich_compiler_of 路径安全得 None）。
用法：python3 tests/make_crypto_blob.py [输出路径]
"""
import pathlib
import sys

_HEAD = b"wolfSSL 5.6.6-stable" + b"expand 32-byte k"
BLOB = (_HEAD
        + b"\x00" * (0x40 - len(_HEAD))                          # 垫零至 0x40
        + bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")       # AES S-box 前 16B
        + b"\x11\x22\x33\x44"
        + bytes.fromhex("b979379e")                               # TEA delta（weak）
        + b"\x00" * 8
        + bytes.fromhex("00000000963007772c610eeeba510999"))      # CRC32 反射表前 16B

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/crypto_sig.blob"
    pathlib.Path(out).write_bytes(BLOB)
    print("wrote %s (%d bytes)" % (out, len(BLOB)))
