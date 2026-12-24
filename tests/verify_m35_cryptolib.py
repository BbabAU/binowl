#!/usr/bin/env python3
"""M3.5③ 第二刀 verify：CLI + MCP + fixtures 登记自包含验收（2026-12-23）。

复验 TASK_m35 第二刀验收标准 B1（CLI 三点）/B2（MCP 三接线）/B4（fixture 登记）
+ 第一刀核心语义抽样（合成正例 / 负基线 / 弱判据分级）。全 PASS 退出码 0；
任一 FAIL 退出码 1 并打印明细。纯标准库 + binowl（零第三方依赖）。
"""
import contextlib
import hashlib
import io
import json
import os
import sys

from binowl import cryptolib, mcp, registry

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
BLOB = os.path.join(FIX, "crypto_sig.blob")
BIN_LS = os.path.join(FIX, "bin_ls.elf")
PNG = os.path.join(FIX, "png_clean.png")

RESULTS = []


def check(name, cond, note=""):
    RESULTS.append((name, bool(cond), note))
    print("%s %s%s" % ("PASS" if cond else "FAIL", name, ("——" + note) if note else ""))


def _cli_out(path):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cryptolib.main([path])
    return rc, buf.getvalue()


def v1_cli_hit():
    rc, out = _cli_out(BLOB)
    check("V1 CLI 正例 rc=0", rc == 0)
    check("V1 输出双层命中", "library: wolfSSL" in out and "algorithm: ChaCha20" in out)
    check("V1 semantic 行", "semantic: in-known-list" in out)
    check("V1 incompleteness 行（R77 恒在）", "incompleteness:" in out)
    check("V1 弱判据外显", "confidence=weak" in out and "limitation: weak-criteria" in out)


def v2_cli_file_level():
    rc, _ = _cli_out("/nonexistent_zzz_m35.bin")
    check("V2 文件级退出码 2", rc == 2)


def v3_cli_any_container():
    rc, out = _cli_out(PNG)
    check("V3 任意容器同权（PNG rc=0 + not-in-known-list）",
          rc == 0 and "semantic: not-in-known-list" in out)


def v4_registry():
    entry = registry.discover().get("cryptolib")
    check("V4 conformance 零违规", entry is not None and entry["conformance"] == [])
    check("V4 子命令解析", registry.resolve_subcommand("cryptolib") is not None)


def v5_mcp():
    names = [t["name"] for t in mcp.TOOLS]
    check("V5 TOOLS 含 binowl_cryptolib", "binowl_cryptolib" in names)
    check("V5 分发键在位", "binowl_cryptolib" in mcp._TOOL_FUNCS)
    r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "binowl_cryptolib",
                               "arguments": {"path": BLOB}}})
    pl = json.loads(r["result"]["content"][0]["text"])
    check("V5 call 载荷 semantic", pl["semantic"] == "in-known-list")
    check("V5 载荷 incompleteness 一等公民", bool(pl["incompleteness"]))
    r2 = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "binowl_cryptolib",
                                "arguments": {"path": BIN_LS}}})
    pl2 = json.loads(r2["result"]["content"][0]["text"])
    check("V5 负基线经 MCP 通道", pl2["semantic"] == "not-in-known-list")


def v6_first_knife_semantics():
    r = cryptolib.detect_cryptolibs(open(BLOB, "rb").read())
    wolf = [l for l in r["libraries"] if l["family"] == "wolfSSL"]
    tea = [a for a in r["algorithms"] if "TEA" in a["algorithm"]]
    check("V6 wolfSSL=documented 层（不冒充 verified）", bool(wolf) and wolf[0]["tier"] == "documented")
    check("V6 TEA=weak 分级", bool(tea) and tea[0]["confidence"] == "weak")
    neg = cryptolib.detect_cryptolibs(open(BIN_LS, "rb").read())
    check("V6 负基线 not-in-known-list", neg["semantic"] == "not-in-known-list")


def v7_manifest():
    with open(os.path.join(HERE, "m2_manifest.json")) as f:
        man = json.load(f)
    ent = [s for s in man["samples"] if s["name"] == "crypto_sig.blob"]
    ok = bool(ent) and ent[0].get("sha256") == hashlib.sha256(
        open(BLOB, "rb").read()).hexdigest()
    check("V7 manifest 登记（sha256 复算一致）", ok)


if __name__ == "__main__":
    for fn in (v1_cli_hit, v2_cli_file_level, v3_cli_any_container,
               v4_registry, v5_mcp, v6_first_knife_semantics, v7_manifest):
        fn()
    npass = sum(1 for _, ok, _ in RESULTS if ok)
    print("verify_m35: %d/%d PASS" % (npass, len(RESULTS)))
    sys.exit(0 if npass == len(RESULTS) else 1)
