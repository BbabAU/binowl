# tests/conftest.py — 分发边界共享判定（O3 建仓引入，2026-11-22）
# CHARTER #4：系统二进制不得随包分发；第三方捆绑物来源登记后方可分发。
# 本地开发环境（17 样本）全量跑；公开克隆/CI 环境（14 样本）对缺失样本自动 skip，
# 理由明示，不静默——M2.5d 审计完成后以替代样本恢复全量。
import os

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def has_sample(name):
    return os.path.exists(os.path.join(FIX, name))


SKIP_BIN_LS = None  # 已解除（M2.5d：bin_ls.elf → 自构造 dyn_ls 替代，锚点重定标完成）

SKIP_CLI = ("cli-64.exe / cli64_upx.exe excluded from repo (M2.5d decision b): "
            "setuptools-wheel bundled launcher + UPX derivative, provenance "
            "registered in manifest; self-built MSVC replacement queued (O1 batch)")


def pytest_ignore_collect(collection_path, config):
    """BMP v1 MP-3④（2026-12-01）：测试与模块同进退——测试文件头部声明
    FOLLOWS_MODULE = "<key>"，对应 binowl/<key>.py 缺席时整体跳过该测试文件
    （拆卸零残留；理由经 -rs 明示）。未声明者永远收集。"""
    import re as _re
    name = getattr(collection_path, "name", "")
    if not (name.startswith("test_") and name.endswith(".py")):
        return None
    try:
        head = open(str(collection_path), encoding="utf-8").read(2048)
    except OSError:
        return None
    m = _re.search(r'^FOLLOWS_MODULE\s*=\s*["\']([a-z][a-z0-9_]*)["\']', head, _re.M)
    if not m:
        return None
    pkg = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "binowl")
    if not os.path.exists(os.path.join(pkg, m.group(1) + ".py")):
        print("conftest: skip %s — FOLLOWS_MODULE binowl/%s.py 缺席（模块已拆卸，MP-3④）"
              % (name, m.group(1)))
        return True
    return None
