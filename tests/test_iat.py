"""M3.2 IAT thunk 层视图回归（三态判定 / 修复雏形 / pefile 权威对拍 / CLI 负路径）。

自构造三态样本：minipe.exe=UNBOUND 基线 / iat_bound.exe=绑定风格 / iat_hijack.exe=壳改写风格
（再生：tests/make_iat_samples.py，minipe 布局同构造器 make_minipe.py）。
"""
import os
import struct

FOLLOWS_MODULE = "iat"  # BMP v1 MP-3④：模块与测试同进退（拆卸 iat 时本文件整体跳过）
import subprocess
import sys

import pytest

from binowl import iat

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def _p(name):
    return os.path.join(FIX, name)


def _data(name):
    return open(_p(name), "rb").read()


def _states(name):
    out = {}
    for d in iat.parse_iat(_data(name)):
        for e in d["entries"]:
            out[e["state"]] = out.get(e["state"], 0) + 1
    return out


# ---- A2 三态判定矩阵（自构造样本，可分发） ----

def test_state_normal_unbound():
    """minipe.exe：IAT==ILT → UNBOUND×1，iat_value==ilt_value==0x2100。"""
    d = iat.parse_iat(_data("minipe.exe"))
    assert len(d) == 1 and d[0]["dll"] == "KERNEL32.dll"
    e = d[0]["entries"][0]
    assert e["state"] == "UNBOUND" and e["name"] == "ExitProcess"
    assert e["iat_value"] == e["ilt_value"] == 0x2100


@pytest.mark.parametrize("sample,val", [("iat_bound.exe", 0x140001000),
                                        ("iat_hijack.exe", 0x41414141)])
def test_state_mismatch(sample, val):
    """bound（ImageBase+0x1000 绝对地址风格）/ hijack（0x41414141 壳 stub 风格）→ MISMATCH×1。"""
    d = iat.parse_iat(_data(sample))
    e = d[0]["entries"][0]
    assert e["state"] == "MISMATCH" and e["iat_value"] == val
    assert e["ilt_value"] == 0x2100          # ILT 幸存，源可写回


# ---- M3.3① NOILT 路径（ilt_rva=0：ILT 被抹，IAT-only 布局沿 IAT 读名） ----

def test_state_noilt():
    """iat_noilt.exe：OFT=0 → state=NOILT、ilt_value=None、名字沿 IAT 读出 ExitProcess。"""
    d = iat.parse_iat(_data("iat_noilt.exe"))
    assert len(d) == 1 and d[0]["dll"] == "KERNEL32.dll"
    assert d[0]["ilt_rva"] == 0 and d[0]["iat_rva"] == 0x2040
    e = d[0]["entries"][0]
    assert e["state"] == "NOILT" and e["ilt_value"] is None
    assert e["name"] == "ExitProcess" and e["iat_value"] == 0x2100  # 名字沿 IAT ref 读出


def test_noilt_nameset_equals_minipe():
    """NOILT 不丢函数名：与 minipe 原样解析的名字集全等（路径覆盖的核心收益）。"""
    def names(p):
        return sorted(e["name"] for d in iat.parse_iat(_data(p))
                      for e in d["entries"] if e["name"])
    assert names("iat_noilt.exe") == names("minipe.exe") == ["ExitProcess"]


def test_noilt_pefile_crosscheck():
    """pefile 对 OFT=0 用 FirstThunk 兜底：(dll,name) 与 binowl 全等（权威对拍）。"""
    pefile = pytest.importorskip("pefile")
    pf = pefile.PE(_p("iat_noilt.exe"), fast_load=True)
    pf.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    theirs = {(imp.dll.decode(), i.name.decode())
              for imp in pf.DIRECTORY_ENTRY_IMPORT for i in imp.imports}
    mine = {(d["dll"], e["name"])
            for d in iat.parse_iat(_data("iat_noilt.exe"))
            for e in d["entries"] if e["name"]}
    assert mine == theirs == {("KERNEL32.dll", "ExitProcess")}


def test_repair_noilt_zero_writes():
    """NOILT 无源可写回：repair n=0 且输出与输入字节全等（如实跳过语义）。"""
    out, n = iat.repair_iat(_data("iat_noilt.exe"))
    assert n == 0 and out == _data("iat_noilt.exe")


# ---- A3 修复雏形（静态字节级） ----

@pytest.mark.parametrize("sample", ["iat_bound.exe", "iat_hijack.exe"])
def test_repair_roundtrip(sample):
    """repair 后：①IAT 字节==ILT 字节 ②复跑 parse_iat 全 UNBOUND ③返回条数==MISMATCH 数。"""
    data = _data(sample)
    out, n = iat.repair_iat(data)
    assert n == 1
    assert out[0x640:0x648] == out[0x660:0x668]          # IAT[0] == ILT[0]
    after = [e["state"] for d in iat.parse_iat(out) for e in d["entries"]]
    assert after == ["UNBOUND"]
    assert len(out) == len(data)                          # 只改 IAT 不动布局


def test_repair_idempotent_on_unbound():
    """UNBOUND 文件 repair：n=0（无 MISMATCH 可修），字节不变。"""
    out, n = iat.repair_iat(_data("minipe.exe"))
    assert n == 0 and out == _data("minipe.exe")


def test_repair_keeps_pefile_parseable():
    """修复后文件 pefile 仍可解析导入表（结构完好，N/A 边界的静态替代证据）。"""
    pefile = pytest.importorskip("pefile")
    out, _ = iat.repair_iat(_data("iat_bound.exe"))
    tmp = _p("iat_bound_repaired.tmp")
    open(tmp, "wb").write(out)
    try:
        pe = pefile.PE(tmp)
        imp = pe.DIRECTORY_ENTRY_IMPORT[0]
        assert imp.dll == b"KERNEL32.dll"
        assert imp.imports[0].name == b"ExitProcess"
    finally:
        os.remove(tmp)


# ---- A1 权威对拍（真实样本，分发边界 skip） ----

CLI64 = "cli-64.exe"
needs_cli64 = pytest.mark.skipif(not os.path.exists(_p(CLI64)),
                                 reason="cli-64.exe 不随包分发（provenance 见 README）")


@needs_cli64
def test_pefile_crosscheck_cli64():
    """cli-64.exe 64 函数 (dll, name) 与 pefile 全等；iat_rva == pefile.address - image_base。"""
    pefile = pytest.importorskip("pefile")
    data = _data(CLI64)
    pe = pefile.PE(data=data)
    mine = {(d["dll"], e["name"], e["iat_rva"])
            for d in iat.parse_iat(data) for e in d["entries"]}
    theirs = {(d.dll.decode(), imp.name.decode(), imp.address - pe.OPTIONAL_HEADER.ImageBase)
              for d in pe.DIRECTORY_ENTRY_IMPORT for imp in d.imports}
    assert mine == theirs and len(mine) == 64


def test_empty_imports_minidll():
    """minidll.dll 0 导入 → []（边界：空表不崩）。"""
    assert iat.parse_iat(_data("minidll.dll")) == []


# ---- A5 CLI 负路径 + 正路径 ----

def _cli(*args):
    return subprocess.run([sys.executable, "-m", "binowl.cli", "iat", *args],
                          capture_output=True, text=True, cwd=HERE + "/..",
                          env=dict(os.environ, PYTHONPATH=HERE + "/.."))


def test_cli_render_and_repair(tmp_path):
    """正路径：exit 0 + state= 行 + --repair 落盘 n=1。"""
    out = tmp_path / "r.exe"
    r = _cli(_p("iat_hijack.exe"), "--repair", str(out))
    assert r.returncode == 0 and "state=MISMATCH" in r.stdout
    assert "repair: 1 MISMATCH entry written back" in r.stdout
    assert out.exists()


def test_cli_negative_text():
    """text 文件 → exit 2（分诊）。"""
    open(_p("neg_text.txt"), "w").write("not a pe")
    try:
        assert _cli(_p("neg_text.txt")).returncode == 2
    finally:
        os.remove(_p("neg_text.txt"))


def test_cli_negative_elf():
    """ELF → exit 2（IAT 为 PE 专属，格式分诊不误入）。"""
    assert _cli(_p("minipe.exe").replace("minipe.exe", "dyn_pie")).returncode == 2


def test_cli_negative_truncated():
    """截断 PE（MZ 头后即断）→ exit 3（解析级）。"""
    data = _data("minipe.exe")[:0x60]
    t = _p("neg_trunc.tmp")
    open(t, "wb").write(data)
    try:
        assert _cli(t).returncode == 3
    finally:
        os.remove(t)


def test_render_format():
    """render 输出含头行与 state 字段（CLI 与模块直调同源）。"""
    txt = iat.render(iat.parse_iat(_data("iat_bound.exe")))
    assert txt.startswith("IAT view: 1 DLL") and "KERNEL32.dll" in txt
    assert "ExitProcess" in txt and "state=MISMATCH" in txt


# ---- M3.3③ PE32 32 位路径（magic 0x10B / thunk 4B / ord_flag 1<<31 / ndirs@opt+92）----
# 样本族：fixtures/minipe32.exe（UNBOUND×2：名字+序号混合导入）+
#         fixtures/iat32_hijack.exe（MISMATCH×1 + UNBOUND×1：4B 选择性修复）
# 再生：tests/make_minipe32.py（独立构造，与 iat.py 互不引用）+ tests/make_iat_samples.py 尾段

def test_pe32_layout_and_states():
    """minipe32.exe：1 DLL × 2 entries 全 UNBOUND——PE32 分支首获真实样本覆盖。"""
    d = iat.parse_iat(_data("minipe32.exe"))
    assert len(d) == 1 and d[0]["dll"] == "KERNEL32.dll"
    assert d[0]["ilt_rva"] == 0x2060 and d[0]["iat_rva"] == 0x2040
    assert [e["state"] for e in d[0]["entries"]] == ["UNBOUND", "UNBOUND"]
    e0, e1 = d[0]["entries"]
    assert e0["name"] == "ExitProcess" and e0["hint"] == 0 and e0["ordinal"] is None
    assert e0["iat_value"] == e0["ilt_value"] == 0x2100        # 名字导入 4B 路径


def test_pe32_ordinal_path():
    """entry[1] ilt=iat=0x80000005：bit31=1 → ordinal=5 / name=None（1<<31 序号路径）。"""
    d = iat.parse_iat(_data("minipe32.exe"))
    e1 = d[0]["entries"][1]
    assert e1["ilt_value"] == e1["iat_value"] == 0x80000005
    assert e1["ordinal"] == 5 and e1["name"] is None and e1["hint"] is None


def test_pe32_repair_4byte_selective():
    """iat32_hijack.exe：MISMATCH 仅 name 条目 → repair n=1，4 字节写回，序号条目不动。"""
    data = _data("iat32_hijack.exe")
    d = iat.parse_iat(data)
    assert [e["state"] for e in d[0]["entries"]] == ["MISMATCH", "UNBOUND"]
    out, n = iat.repair_iat(data)
    assert n == 1
    assert struct.unpack_from("<I", out, 0x640)[0] == 0x2100   # IAT[0] 4B 写回
    assert struct.unpack_from("<I", out, 0x644)[0] == 0x80000005  # 序号条目字节不动
    after = [e["state"] for d_ in iat.parse_iat(out) for e in d_["entries"]]
    assert after == ["UNBOUND", "UNBOUND"]
    assert len(out) == len(data)
    assert sum(a != b for a, b in zip(data, out)) == 4          # 恰 4 字节差异（R71 预演算）


def test_pe32_pefile_crosscheck():
    """A2 权威对拍：双样本 (dll, name|ordinal, iat_rva) vs pefile 全等（PE32 原生）。"""
    pefile = pytest.importorskip("pefile")
    for sample in ("minipe32.exe", "iat32_hijack.exe"):
        data = _data(sample)
        pe = pefile.PE(data=data)
        mine = {(d["dll"], e["name"], e["ordinal"], e["iat_rva"])
                for d in iat.parse_iat(data) for e in d["entries"]}
        theirs = {(d.dll.decode(), imp.name.decode() if imp.name else None,
                   imp.ordinal if imp.ordinal else None,
                   imp.address - pe.OPTIONAL_HEADER.ImageBase)
                  for d in pe.DIRECTORY_ENTRY_IMPORT for imp in d.imports}
        assert mine == theirs and len(mine) == 2


def test_pe32_cli_render_ordinal():
    """CLI 渲染：ord#5 出现在 32 位样本输出（render 序号格式覆盖）。"""
    r = _cli(_p("minipe32.exe"))
    assert r.returncode == 0 and "ord#5" in r.stdout and "2 entries" in r.stdout
