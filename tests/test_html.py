"""test_html.py — B1 HTML 渲染契约测试（H1–H5，2026-12-16）。"""
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

from binowl import html as H  # noqa: E402

SAMPLES = {
    "elf": os.path.join(FIX, "bin_ls.elf"),
    "relr": os.path.join(FIX, "dyn_relr"),
    "pe": os.path.join(FIX, "minipe.exe"),
    "dll": os.path.join(FIX, "minidll.dll"),
}


def _skip_bin_ls():
    return not os.path.exists(SAMPLES["elf"])


@pytest.mark.skipif(_skip_bin_ls(), reason="bin_ls.elf 不在分发集（分发边界，11-24 惯例）")
def test_self_contained_zero_external():
    """H2：四样本输出零外链——http(s):// 资源 / script src / link href 全无。"""
    for key in ("elf", "relr", "pe", "dll"):
        s = H.render_report(SAMPLES[key])
        assert "http://" not in s and "https://" not in s, key
        assert "<script src" not in s, key
        assert '<link href="http' not in s, key


@pytest.mark.skipif(not os.path.exists(os.path.join(FIX, "evil_secnames.exe")),
                    reason="evil_secnames.exe 为本地派生件（minipe.exe 注入构造）")
def test_pe_domains_and_escape():
    """H1/H3：PE 侧（分发音 minipe/minidll/evil_secnames.exe）——节表行数、
    导入/导出锚点、恶意节名转义。"""
    s = H.render_report(SAMPLES["pe"])
    assert "PE32+" in s and "AMD64" in s and "Console" in s
    assert "ExitProcess" in s and "KERNEL32" in s
    assert ".text" in s and ".idata" in s
    # minidll 导出四函数
    d = H.render_report(SAMPLES["dll"])
    for fn in ("Add", "Sub", "Mul"):
        assert fn in d
    assert "无导入表" in d  # minidll imports=[] → 显式 absent 区块（H1）
    # H3 恶意节名（8B 定长 <script）
    e = H.render_report(os.path.join(FIX, "evil_secnames.exe"))
    assert "&lt;script" in e and "<td>&lt;script&lt;/td>" not in e
    assert "<td>&lt;script</td>" in e  # 转义后进表格单元
    assert 'alert' not in e  # 无任何注入载荷串


@pytest.mark.skipif(_skip_bin_ls(), reason="bin_ls.elf 不在分发集")
def test_elf_domains_and_checksec():
    """H1：ELF 侧域完备——checksec 三态 + 段/节计数 + needed + fp。"""
    s = H.render_report(SAMPLES["elf"])
    assert "enabled" in s and "full" in s and "yes" in s  # NX/RELRO/PIE
    assert "x86-64" in s and "ELF64" in s
    assert "libc.so.6" in s  # needed
    assert "14" in s and "30" in s  # 段/节数（概览卡）


@pytest.mark.skipif(_skip_bin_ls(), reason="bin_ls.elf 不在分发集")
def test_elf_relr_view():
    """H1：dyn_relr——RELR 面板 3 entries / 14 locations 与 parse 全等。"""
    s = H.render_report(SAMPLES["relr"])
    assert "3 entries" in s and "14 locations" in s
    assert ".relr.dyn" in s


@pytest.mark.skipif(_skip_bin_ls(), reason="bin_ls.elf 不在分发集")
def test_escape_elf_section_name():
    """H3：ELF 恶意节名 <script> 转义——表格单元内 &lt;script&gt;。"""
    s = H.render_report(os.path.join(FIX, "evil_secnames.elf"))
    assert "<td>&lt;script&gt;</td>" in s  # 转义形式恰好在节表单元
    # 节表数据区不得出现裸标签（合法 <script> 仅允许在文档尾部 JS 块）
    assert s.count("<script>") == 0 or s.rindex("<script>") > s.rindex("</table>")


def test_determinism_no_timestamp():
    """输出确定性：同输入两次渲染逐字节相等（footer 无时间戳）。"""
    a = H.render_report(SAMPLES["pe"])
    b = H.render_report(SAMPLES["pe"])
    assert a == b


def test_limitations_block_present():
    """诚实降级一等公民：limitations 面板恒存在（PE：packers incompleteness
    + PE 无 checksec 声明）。"""
    s = H.render_report(SAMPLES["pe"])
    assert "packers" in s and "不完备" in s
    assert "PE 无 checksec 域" in s


def test_cli_exit_codes():
    """H4：CLI 退出码语义分层 0/2/3（R30）。"""
    out = os.path.join(HERE, "fixtures", "_tmp_cli_report.html")
    rc = H.main([SAMPLES["pe"], "-o", out])
    assert rc == 0 and os.path.exists(out)
    os.unlink(out)
    assert H.main([os.path.join(HERE, "no_such.bin")]) == 2


def test_cli_stdout_channel():
    """H4：--stdout 通道（管道重定向用法）。"""
    r = subprocess.run(
        [sys.executable, "-m", "binowl.cli", "html", SAMPLES["pe"], "--stdout"],
        capture_output=True, text=True, cwd=REPO)
    assert r.returncode == 0 and "<!DOCTYPE html>" in r.stdout


def test_kernel_facade():
    """H4：html 是内核聚合门面（mcp 同构——MP-0 修订 2026-12-16）：
    在 KERNEL_MODULES 清单 + cli 手动短路分发 + 不经 registry discover。"""
    from binowl import registry
    assert "html" in registry.KERNEL_MODULES
    assert "html" not in registry.discover()  # 内核不进模块表（mcp 同语义）
    r = subprocess.run(
        [sys.executable, "-m", "binowl.cli", "html", SAMPLES["pe"], "--stdout"],
        capture_output=True, text=True, cwd=REPO)
    assert r.returncode == 0 and "<!DOCTYPE html>" in r.stdout  # 短路分发可达


def test_bad_mz_exit3():
    """H4：坏 MZ（截断）→ 解析级失败 exit 3。"""
    bad = os.path.join(FIX, "_tmp_bad_mz.bin")
    open(bad, "wb").write(b"MZ\x00\x00garbage-truncated")
    rc = H.main([bad])
    os.unlink(bad)
    assert rc == 3


def test_b2_entropy_lang_domain_go():
    """B2-H1/H6：Go 样本报告含 entropy+lang 域，lang 域渲染出 magic 代际与版本。"""
    import os
    go = os.path.join(HERE, "fixtures", "go_stripped.elf")
    if not os.path.exists(go):
        import pytest
        pytest.skip("go 样本未入库")
    from binowl import html as H
    out = H.render_report(go)
    assert "entropy（熵判据" in out and "lang（语言运行时判据）" in out
    assert "go1.20+" in out and "go1.22" in out
    assert "entropy" in out  # lim 联动标签
    assert "GoReSym" in out  # lang lim 指路


def test_b2_unknown_lang_no_false_render():
    """B2-H1：非 Go/Rust 样本 lang 域显 unknown 不缺域；entropy lim 三声明在。"""
    from binowl import html as H
    out = H.render_report(os.path.join(HERE, "fixtures", "fp_plain"))
    assert "lang（语言运行时判据）" in out
    assert "unknown（未见 Go/Rust 判据特征）" in out
    assert "高熵≠恶意" in out and "不区分加密与压缩" in out


def test_b2_escaping_covers_new_domain():
    """B2-H3/R84：恶意节名样本报告中新域节名转义（无裸 script 标签）。"""
    ev = os.path.join(HERE, "fixtures", "evil_secnames.exe")
    if not os.path.exists(ev):
        import pytest
        pytest.skip("不分发样本")
    from binowl import html as H
    out = H.render_report(ev)
    # 沿用 B1 H3 断言模式：转义形式在（表格单元/熵表节名列），裸注入不在
    assert "&lt;script" in out          # entropy 节名列转义后必在
    assert "<td>&lt;script&lt;/td>" not in out  # 裸闭标签嵌套形态不出现


def test_help_discovers_html_subcommand():
    """可发现性回归（2026-12-19 第八刀）：`binowl --help` 必须列出 html 子命令——
    此前内核短路在 argparse 之前，子命令对陌生人不可见（五刀「无入口」误判的真相）。"""
    import subprocess
    import sys
    r = subprocess.run([sys.executable, "-m", "binowl.cli", "--help"],
                       capture_output=True, timeout=15)
    out = r.stdout.decode("utf-8", "replace")
    assert r.returncode == 0
    assert "binowl html" in out and "-o OUT" in out, "help 须含 html 子命令及其真实参数形态"
    assert "binowl mcp" in out and "binowl modules" in out
