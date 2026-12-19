"""binowl.registry — BMP v1 模块自动发现与契约校验（MP-2/MP-7 的机器实现）。

发现机制：文件系统扫描（零注册）——包内非内核 *.py 一律视为候选模块，
importlib 防御式加载（单模块失败标记 BROKEN 不影响主程序），收集模块级
MODULE_META 作为唯一注册点（MP-1）。主键 = 文件名（去 .py）。

用法：python3 -m binowl.registry  （打印注册表，MP-2⑥ 自省命令）
"""
import importlib
import os
import re
import sys

# MP-0 内核清单（修订内核 = TASKLOG 必记；2026-12-16 +html：HTML 聚合门面，mcp 同构）
KERNEL_MODULES = ("cli", "elf", "pe", "mcp", "registry", "html")
KEY_RE = re.compile(r"^[a-z][a-z0-9_]*$")
META_REQUIRED = ("key", "title", "since")


def _pkg_dir():
    """包目录绝对路径（registry.py 所在目录）。"""
    return os.path.dirname(os.path.abspath(__file__))


def _candidate_files(pkg_dir):
    """MP-2③ 确定性扫描：按文件名排序，跳过内核、__init__.py 与 `_` 前缀内部模块
    （协议 v1.3 修订 2026-12-19：`_` 前缀=私有实现细节（Python 惯例），非功能模块——
    不得提供 CLI/MCP 面、不参与 conformance；首例 _render.py 打印层共享 sanitize）。"""
    out = []
    for f in sorted(os.listdir(pkg_dir)):
        if (f.endswith(".py") and f[:-3] not in KERNEL_MODULES
                and f[:-3] != "__init__" and not f.startswith("_")):
            out.append(f[:-3])
    return out


def _load(name):
    """MP-2② 防御式加载：单模块失败 → BROKEN 条目（error 串入册），不崩主程序。"""
    try:
        return importlib.import_module("binowl." + name), None
    except Exception as e:  # noqa: BLE001 —— 防御边界：任何模块级事故都不得拖垮发现流程
        return None, "%s: %s" % (type(e).__name__, e)


def _meta_of(mod, name):
    """取模块自描述（MP-1）；缺失/非 dict 返回 None（由 conformance 定性）。"""
    meta = getattr(mod, "MODULE_META", None)
    return meta if isinstance(meta, dict) else None


def discover(pkg_dir=None):
    """返回注册表 {文件名: entry}。entry = {"name", "meta", "error", "_mod", "conformance"}。

    表以文件名为主键（文件名天然唯一）；META.key 必须等于文件名（MP-1），
    重复 META.key = conformance 违规（MP-9 主键唯一）。BROKEN/缺 META 条目
    照样入表——「坏了也看得见」（排障优先于静默）。
    """
    pkg_dir = pkg_dir or _pkg_dir()
    table = {}
    seen_keys = {}
    for name in _candidate_files(pkg_dir):
        mod, err = _load(name)
        entry = {"name": name, "meta": None, "error": err, "_mod": mod}
        if err is None:
            entry["meta"] = _meta_of(mod, name)
        table[name] = entry
    for entry in table.values():
        cf = conformance(entry)
        meta = entry.get("meta") or {}
        key = meta.get("key")
        if isinstance(key, str) and not entry.get("error"):
            if key in seen_keys:
                cf.append("META.key(%s) 与 %s 冲突——主键必须唯一（MP-9）" % (key, seen_keys[key]))
            else:
                seen_keys[key] = entry["name"]
        entry["conformance"] = cf
    return table


def conformance(entry):
    """MP-7 契约校验：返回违规列表（空 = 合规 = 接入合法）。"""
    bad = []
    meta, name = entry.get("meta"), entry.get("name")
    if entry.get("error"):
        return ["BROKEN import: %s" % entry["error"]]
    if meta is None:
        return ["缺 MODULE_META（MP-1 唯一注册点）"]
    for field in META_REQUIRED:
        if not isinstance(meta.get(field), str) or not meta.get(field):
            bad.append("META.%s 缺失或非非空字符串" % field)
    key = meta.get("key")
    if not isinstance(key, str) or not KEY_RE.match(key or ""):
        bad.append("META.key 不合规（^%s）" % KEY_RE.pattern)
    elif key != name:
        bad.append("META.key(%s) ≠ 文件名(%s)——MP-1 防双源漂移" % (key, name))
    cli_key = meta.get("cli_key")
    if cli_key is not None and not isinstance(cli_key, str):
        bad.append("META.cli_key 必须 None 或字符串")
    if cli_key:
        main = getattr(entry.get("_mod"), "main", None)
        if not callable(main):
            bad.append("cli_key=%s 但 main 不可调用（MP-3①）" % cli_key)
        if cli_key in KERNEL_MODULES:
            bad.append("cli_key=%s 撞内核保留字（MP-9）" % cli_key)
    if not isinstance(meta.get("deps", []), list):
        bad.append("META.deps 必须列表")
    return bad


def subcommands(table=None):
    """MP-2/分发用：{cli_key: entry}，仅收合规模块（BROKEN/缺 META 不进子命令表）。"""
    table = table or discover()
    out = {}
    for key, entry in table.items():
        meta = entry.get("meta")
        if meta and meta.get("cli_key") and not entry["conformance"]:
            out[meta["cli_key"]] = entry
    return out


def resolve_subcommand(word, table=None):
    """cli 分发解析：子命令名 → 模块（未命中返回 None，落默认文件分诊）。"""
    return subcommands(table).get(word)


def main(argv=None):
    """MP-2⑥ 自省命令：打印注册表（key / 状态 / title / since / cli_key / conformance）。"""
    argv = sys.argv[1:] if argv is None else list(argv)
    table = discover()
    print("binowl modules (BMP v1): %d discovered" % len(table))
    for key, entry in table.items():
        meta = entry.get("meta") or {}
        state = "BROKEN(%s)" % entry["error"] if entry.get("error") else (
            "CONFORMANCE-FAIL(%s)" % "; ".join(entry["conformance"]) if entry["conformance"] else "ok")
        print("  %-12s %-28s %-10s cli=%-8s since=%s" % (
            key, state[:28], (meta.get("title") or "-")[:10],
            str(meta.get("cli_key") or "-"), meta.get("since") or "-"))
    nbad = sum(1 for e in table.values() if e["conformance"])
    print("conformance: %d ok / %d violation" % (len(table) - nbad, nbad))
    return 1 if nbad else 0


if __name__ == "__main__":
    sys.exit(main())
