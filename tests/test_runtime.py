"""test_runtime.py — M3.1b 运行时基址对拍的 pytest 验收（TASK_m31b_runtime.md A5，2026-11-25）。

分发边界：仅依赖可分发自构造样本（dyn_pie/dyn_nopie/dyn_static，均见 tests/m2_manifest.json）；
平台守卫：非 Linux skip（/proc + ptrace 语义）；ASLR 关闭环境自动降级（/proc/sys 读数为准）。
"""
import os
import re

FOLLOWS_MODULE = "runtime"  # BMP v1 MP-3④：模块与测试同进退（拆卸 runtime 时本文件整体跳过）
import subprocess
import sys

import pytest

from binowl import elf, runtime

pytestmark = pytest.mark.skipif(
    sys.platform != "linux",
    reason="runtime 对拍依赖 /proc/<pid>/maps 与 ptrace，Linux 专属")

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
PERMS_RE = re.compile(r"^[r-][w-][x-][ps]$")


def _fix(name):
    """fixture 绝对路径（realpath：内核 maps 里以规范化路径呈现）。"""
    return os.path.realpath(os.path.join(FIX, name))


def _aslr_enabled():
    """本机 ASLR 开关（randomize_va_space != 0）；读不到按 False 降级。"""
    try:
        with open("/proc/sys/kernel/randomize_va_space") as fh:
            return fh.read().strip() != "0"
    except OSError:
        return False


def test_parse_maps_self():
    """A1：真实 /proc/self/maps 全行解析 + 不变式（start<end、perms 模式、offset 合法）。"""
    rows = runtime.parse_maps(runtime.read_maps(os.getpid()))
    assert len(rows) >= 10
    assert all(r["start"] < r["end"] for r in rows)
    assert all(PERMS_RE.match(r["perms"]) for r in rows)
    assert all(r["offset"] >= 0 for r in rows)


def test_parse_maps_synthetic_and_anon():
    """A1：合成文本（含匿名行）字段级解析正确性。"""
    text = ("7f0000001000-7f0000002000 rw-p 00000000 00:00 0 \n"
            "555555554000-555555555000 r-xp 00001000 08:01 123456 /usr/bin/demo\n")
    rows = runtime.parse_maps(text)
    assert rows[0]["path"] == "" and rows[0]["inode"] == 0
    assert rows[1]["path"] == "/usr/bin/demo" and rows[1]["offset"] == 0x1000
    assert rows[1]["end"] - rows[1]["start"] == 0x1000


def test_read_maps_dead_pid():
    """A1 边界：已退出 pid 的 read_maps 抛 FileNotFoundError（fail fast 不返回垃圾）。"""
    p = subprocess.Popen(["/bin/true"])
    p.wait()
    with pytest.raises(FileNotFoundError):
        runtime.read_maps(p.pid)


@pytest.mark.parametrize("name", ["dyn_pie", "dyn_nopie", "dyn_static"])
def test_runtime_diff_matches_static(name):
    """A2/A3：spawn_stopped 后静态 PT_LOAD ↔ 运行时行组全对拍（span/perms/offset 全等、
    base 唯一；PIE 非零〔ASLR 开启时〕/ 非 PIE 为零）。"""
    if not os.access(_fix(name), os.X_OK):
        pytest.skip("fixture %s 不可执行（平台/checkout 权限差异）" % name)
    r = elf.parse(_fix(name))
    pid = runtime.spawn_stopped(_fix(name))
    try:
        rows = runtime.parse_maps(runtime.read_maps(pid))
        diff = runtime.elf_runtime_diff(r, rows, _fix(name))
    finally:
        runtime.kill_stopped(pid)
    assert diff["loads"], "无 PT_LOAD 文件段"
    assert all(seg["ok"] for seg in diff["loads"])
    assert diff["base"] is not None
    if r["security"]["pie"] == "yes":
        assert diff["base"] != 0 or not _aslr_enabled()
    else:
        assert diff["base"] == 0


def test_aslr_two_spawns_differ():
    """A2 附：ASLR 生效实证——两次 spawn 装载基址必须不同（关闭环境降级 skip）。"""
    if not _aslr_enabled():
        pytest.skip("本机 ASLR 关闭（randomize_va_space=0），实证不适用")
    bases = []
    for _ in range(2):
        pid = runtime.spawn_stopped(_fix("dyn_pie"))
        try:
            rows = runtime.parse_maps(runtime.read_maps(pid))
            diff = runtime.elf_runtime_diff(elf.parse(_fix("dyn_pie")), rows, _fix("dyn_pie"))
        finally:
            runtime.kill_stopped(pid)
        assert diff["base"] is not None
        bases.append(diff["base"])
    assert bases[0] != bases[1]
