"""test_protocol.py — BMP v1 契约自检（PROTOCOL.md MP-7）：「符合规则就能接入」的机器可验证面。

校验对象 = registry.discover() 全量条目：
  ①无 BROKEN 导入（MP-2②）
  ②META 契约（必填字段/key≡文件名/cli_key↔main/保留字）——registry.conformance
  ③主键唯一（MP-9）
  ④无横向依赖（AST import 扫描，MP-4：模块只准依赖 stdlib ∪ 内核）
  ⑤内核清单在位（MP-0）
"""
import ast
import os

from binowl import registry

TABLE = registry.discover()
PKG = os.path.dirname(registry.__file__)


def test_kernel_in_place():
    """MP-0：内核五文件必须在包内（修订内核须 TASKLOG）。"""
    for name in registry.KERNEL_MODULES:
        assert os.path.exists(os.path.join(PKG, name + ".py")), "内核缺失: %s" % name


def test_no_broken_imports():
    """MP-2②：当前包内不允许存在 BROKEN 模块（防御机制存在 ≠ 可以烂在里面）。"""
    broken = {n: e["error"] for n, e in TABLE.items() if e["error"]}
    assert not broken, "BROKEN 模块：%r" % broken


def test_meta_contract():
    """MP-1/MP-3/MP-9：全量 conformance 违规即 fail——接入合法性的断言面。"""
    bad = {n: e["conformance"] for n, e in TABLE.items() if e["conformance"]}
    assert not bad, "conformance 违规：%r" % bad


def test_keys_unique():
    """MP-9：主键全表唯一。"""
    keys = [e["meta"]["key"] for e in TABLE.values() if e.get("meta")]
    assert len(keys) == len(set(keys)), "主键重复: %r" % keys


def test_no_horizontal_imports():
    """MP-4：模块只准依赖 stdlib ∪ 内核（binowl.cli/elf/pe/registry）；AST import 扫描。
    内核文件不在候选扫描面（_candidate_files 已跳过），mcp 门面的横向 import 天然豁免。"""
    allowed_exact = {"binowl", "binowl.cli", "binowl.elf", "binowl.pe", "binowl.registry"}
    bad = []
    for name in registry._candidate_files(PKG):
        src = open(os.path.join(PKG, name + ".py"), encoding="utf-8").read()
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name.startswith("binowl") and a.name not in allowed_exact:
                        bad.append("%s -> %s" % (name, a.name))
            elif isinstance(node, ast.ImportFrom) and node.level >= 1:
                if node.module:  # from .cli import resolve_format
                    tgt = "binowl." + node.module
                    if tgt not in allowed_exact:
                        bad.append("%s -> %s" % (name, tgt))
                else:  # from . import elf, pe
                    for a in node.names:
                        full = "binowl." + a.name
                        if full not in allowed_exact:
                            bad.append("%s -> %s" % (name, full))
    assert not bad, "横向依赖违规（MP-4）：%r" % bad


def test_subcommands_resolve():
    """MP-2/分发语义：声明的 cli_key 都能被 resolve_subcommand 命中，且 main 可调用。"""
    subs = registry.subcommands(TABLE)
    assert subs, "子命令表为空（协议未生效？）"
    for cli_key, entry in subs.items():
        assert callable(entry["_mod"].main), "%s.main 不可调用" % cli_key
        assert registry.resolve_subcommand(cli_key, TABLE) is entry
