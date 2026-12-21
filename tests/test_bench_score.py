"""校准回路评分器的自检（TASK_calibration_loop A2，2026-12-19）。

评分器本身也会错——首跑时它把 readelf 的说明文字当库名、把三个 ELF 字段全判成「无法判定」，
差一点当成 binowl 的成绩报出去。所以评分器的三件事在这里钉死：
  1. 期望提取：对已知样本，readelf 口径的字段值必须是对的（不是「跑通了」而是「值对」）；
  2. 计分口径：召回 / 误报 / 不计分的算术，用假定的 binowl 输出逐项验算（R71：先预演算）；
  3. 集完整性：样本被改动（sha256 不符）时必须拒绝评分，而不是给一个错的分。
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench_score as bs  # noqa: E402

DYN_PIE = os.path.join(HERE, "fixtures", "dyn_pie")


def _fake(monkeypatch, family=None, facts=None, compiler=None):
    monkeypatch.setattr(bs, "binowl_family", lambda p: (family(p) if callable(family) else family, "x"))
    monkeypatch.setattr(bs, "binowl_facts", lambda p: facts(p) if callable(facts) else facts)
    monkeypatch.setattr(bs, "binowl_compiler", lambda p: compiler(p) if callable(compiler) else compiler)


def test_readelf_expect_values_are_right_not_just_parsed():
    e = bs.readelf_expect(DYN_PIE)
    assert e["machine"] == 62 and e["type"] == 3 and e["entry"] == 4160
    assert e["needed"] == ["libc.so.6"]          # 首跑曾解出 ['Shared']（说明文字当库名）


def test_binowl_matches_readelf_on_dyn_pie():
    e, b = bs.readelf_expect(DYN_PIE), bs.binowl_facts(DYN_PIE)
    for f in bs.ELF_FIELDS:
        assert b[f] == e[f], f


def test_arithmetic_recall_false_alarm_unjudged(monkeypatch):
    # 期望正 3（命中 2）、期望负 3（误报 1）、未知 2 —— 手算：召回 2/3，误报 1/3，未知不计
    S = lambda n, st, v=None: {"path": n, "sha256": "0", "family": {"status": st, "value": v}}  # noqa: E731
    bench = {"name": "t", "samples": [S("a", "positive", "UPX"), S("b", "positive", "UPX"), S("c", "positive", "UPX"),
                                       S("d", "negative"), S("e", "negative"), S("f", "negative"),
                                       S("g", "unknown"), S("h", "unknown")]}
    got = {"a": "UPX", "b": "UPX", "c": None, "d": "UPX", "e": None, "f": None, "g": "UPX", "h": None}
    _fake(monkeypatch, family=lambda p: got[os.path.basename(p)])
    s, rows = bs.score(bench, {})
    assert (s["packer"]["recall_pct"], s["packer"]["false_alarm_pct"]) == (66.7, 33.3)
    assert (s["packer"]["TP"], len(s["packer"]["FN"]), len(s["packer"]["FP"]), s["packer"]["TN"]) == (2, 1, 1, 2)
    assert s["packer"]["unjudged"] == 2 and rows[6]["family"]["result"] == "unjudged"


def test_zero_denominator_is_null_not_zero_percent(monkeypatch):
    bench = {"name": "t", "samples": [{"path": "a", "sha256": "0", "family": {"status": "unknown"}}]}
    _fake(monkeypatch)
    s, _ = bs.score(bench, {})
    assert s["packer"]["recall_pct"] is None and s["packer"]["false_alarm_pct"] is None
    assert "n/a" in bs.table(s)


def test_dev_set_is_intact_and_scores():
    # 开发集引用仓库外的对照样本（learning/samples，不分发）——克隆环境里没有就跳过，不假失败
    if not os.path.isdir(bs.SAMP):
        pytest.skip("对照样本目录不在（非本机环境）")
    bench = bs.load_set("dev_existing.json")
    assert not bench["sealed"] and len(bench["samples"]) >= 30
    expect = {bs.resolve(s["path"]): bs.readelf_expect(bs.resolve(s["path"]))
              for s in bench["samples"]}
    s, _ = bs.score(bench, expect)
    p = s["packer"]
    assert p["false_alarm_pct"] == 0.0 and len(p["FP"]) == 0          # 现有样本上壳判据零误报
    assert p["recall_pct"] == 100.0 and not p["FN"]             # B2 入表后：FSG/MEW 4 个漏报清零（第二历史点）
    for f in bs.ELF_FIELDS:
        assert s["elf_facts"][f]["accuracy_pct"] == 100.0, f


def test_sealed_holdout_set_is_intact_and_scores():
    """留出集（2026-12-19 封存，30 样本）：完整性过、首评数字钉住。改判据后分数变化=正常；
    样本被改动/丢失=测试失败（那是集坏了，不是判据变了）。"""
    if not os.path.isdir(os.path.join(bs.SAMP, "2026-12-19_holdout")):
        pytest.skip("留出集目录不在（非本机环境）")
    bench = bs.load_set("holdout_2026-12-19.json")
    assert bench["sealed"] and len(bench["samples"]) == 30
    stored = json.load(open(os.path.join(bs.SETDIR, "holdout_elf_expect.json"), encoding="utf-8"))
    elf_shas = {x["sha256"] for x in bench["samples"]
                if open(bs.resolve(x["path"]), "rb").read(4) == b"\x7fELF"}
    assert set(stored) == elf_shas and len(elf_shas) == 14
    s, _ = bs.score(bench, {bs.resolve(x["path"]): stored[x["sha256"]] for x in bench["samples"]
                            if x["sha256"] in stored})
    p = s["packer"]
    assert p["false_alarm_pct"] == 0.0 and len(p["FP"]) == 0        # 首评：22 个已知未加壳零误报
    assert p["recall_pct"] == 100.0 and not p["FN"]                 # 首评：3 个 upx 加壳件全命中
    for f in bs.ELF_FIELDS:
        assert s["elf_facts"][f]["accuracy_pct"] == 100.0, f


def test_holdout_v2_is_intact_and_has_zero_false_alarms(monkeypatch):
    """留出集 v2（2026-12-19 封存，55 条目 = v1 的 30 + 新 25）：结构与完整性钉住，零误报钉住。
    召回率不钉——判据改动后它本来就该变，变化正是要看的东西。"""
    if not os.path.isdir(os.path.join(bs.SAMP, "2026-12-19_holdout_v2")):
        pytest.skip("留出集 v2 目录不在（非本机环境）")
    bench = bs.load_set("holdout_v2_2026-12-19.json")
    st = {}
    for s in bench["samples"]:
        st[s["family"]["status"]] = st.get(s["family"]["status"], 0) + 1
    assert bench["sealed"] and len(bench["samples"]) == 55
    assert st == {"positive": 22, "negative": 28, "unknown": 5}
    stored = json.load(open(os.path.join(bs.SETDIR, "holdout_v2_elf_expect.json"), encoding="utf-8"))
    expect = {}
    for s in bench["samples"]:
        p = bs.resolve(s["path"])
        if open(p, "rb").read(4) == b"\x7fELF":
            assert s["sha256"] in stored                      # 封存的期望必须齐（评分器拒绝现算）
            expect[p] = stored[s["sha256"]]
    assert len(expect) == 29
    for ablate in (False, True):
        monkeypatch.setattr(bs, "ABLATE", ablate)
        s, _ = bs.score(bench, expect)
        assert s["packer"]["false_alarm_pct"] == 0.0 and not s["packer"]["FP"], ablate
        for f in bs.ELF_FIELDS:
            assert s["elf_facts"][f]["accuracy_pct"] == 100.0, (f, ablate)


def test_holdout_v3_new_families_were_sealed_before_the_criteria(monkeypatch):
    """留出集 v3（61 条目 = v2 的 55 + NSPack / PECompact / WinUpack 各 2 个）。
    这 6 个样本在 binowl 对三族有任何判据之前就已封存（集文件 sealed_at 早于判据改动），
    是文件级的样本外检验。结构与零误报钉住；节名原样时三族必须全部认出。"""
    if not os.path.isdir(os.path.join(bs.SAMP, "2026-12-19_holdout_v3")):
        pytest.skip("留出集 v3 目录不在（非本机环境）")
    bench = bs.load_set("holdout_v3_2026-12-19.json")
    st = {}
    for s in bench["samples"]:
        st[s["family"]["status"]] = st.get(s["family"]["status"], 0) + 1
    assert bench["sealed"] and bench["sealed_at"] <= "2026-12-19T19:56:20"
    assert len(bench["samples"]) == 61 and st == {"positive": 28, "negative": 28, "unknown": 5}
    stored = json.load(open(os.path.join(bs.SETDIR, "holdout_v3_elf_expect.json"), encoding="utf-8"))
    expect = {}
    for s in bench["samples"]:
        p = bs.resolve(s["path"])
        if open(p, "rb").read(4) == b"\x7fELF":
            assert s["sha256"] in stored
            expect[p] = stored[s["sha256"]]
    assert len(expect) == 29
    for ablate in (False, True):
        monkeypatch.setattr(bs, "ABLATE", ablate)
        s, _ = bs.score(bench, expect)
        assert s["packer"]["false_alarm_pct"] == 0.0 and not s["packer"]["FP"], ablate
    monkeypatch.setattr(bs, "ABLATE", False)
    s, _ = bs.score(bench, expect)
    assert s["packer"]["recall_pct"] == 100.0 and not s["packer"]["FN"]   # 28/28


def test_holdout_v4_third_batch_samples_were_sealed_before_the_criteria(monkeypatch):
    """留出集 v4（72 条目 = v3 的 61 + 第三批封存件 5 + 第二批封存件 6）。
    第三批的 5 个封存件（NSPack / Themida / Enigma 各 1 个、upx 5.0.2 加壳件 2 个）封存于 20:21:39，
    早于第三批任何判据改动——节名原样与抹除后都必须认出。第二批的 6 个还没有判据，不计入。"""
    if not os.path.isdir(os.path.join(bs.SAMP, "2026-12-19_holdout_v4")):
        pytest.skip("留出集 v4 目录不在（非本机环境）")
    bench = bs.load_set("holdout_v4_2026-12-19.json")
    st = {}
    for s in bench["samples"]:
        st[s["family"]["status"]] = st.get(s["family"]["status"], 0) + 1
    assert bench["sealed"] and bench["sealed_at"] <= "2026-12-19T20:21:39"
    assert len(bench["samples"]) == 72 and st == {"positive": 39, "negative": 28, "unknown": 5}
    stored = json.load(open(os.path.join(bs.SETDIR, "holdout_v4_elf_expect.json"), encoding="utf-8"))
    expect = {}
    for s in bench["samples"]:
        p = bs.resolve(s["path"])
        if open(p, "rb").read(4) == b"\x7fELF":
            assert s["sha256"] in stored
            expect[p] = stored[s["sha256"]]
    assert len(expect) == 29
    third = ("ds__NSPack__nspack_whois.exe", "ds__Themida__themida_psping.exe",
             "ds__Enigma__enigmavb_psping.exe", "upx502__win32gui.pyd", "upx502__perfmon.pyd")
    for ablate in (False, True):
        monkeypatch.setattr(bs, "ABLATE", ablate)
        s, _ = bs.score(bench, expect)
        assert s["packer"]["false_alarm_pct"] == 0.0 and not s["packer"]["FP"], ablate
        assert s["packer"]["TP"] == 33 and len(s["packer"]["FN"]) == 6, ablate      # 6 个 = 第二批封存件
        assert not any(n in fn for n in third for fn in s["packer"]["FN"]), ablate


def test_holdout_v5_elf_families_were_sealed_before_the_criteria(monkeypatch):
    """留出集 v5（78 条目 = v4 的 72 + ELF 三族封存件 6）。封存于 2026-12-22T00:43:46，
    早于 ELF 家族判据的任何改动——MidgetPack / Pakkero / Ward 的 6 个封存件在节名原样与抹除
    （.shstrtab 清零）两种状态下都必须认出。第二批的 6 个 PE 封存件还没有判据，不计入。"""
    if not os.path.isdir(os.path.join(bs.SAMP, "2026-12-22_holdout_v5")):
        pytest.skip("留出集 v5 目录不在（非本机环境）")
    bench = bs.load_set("holdout_v5_2026-12-22.json")
    st = {}
    for s in bench["samples"]:
        st[s["family"]["status"]] = st.get(s["family"]["status"], 0) + 1
    assert bench["sealed"] and bench["sealed_at"] <= "2026-12-22T00:43:46"
    assert len(bench["samples"]) == 78 and st == {"positive": 45, "negative": 28, "unknown": 5}
    stored = json.load(open(os.path.join(bs.SETDIR, "holdout_v5_elf_expect.json"), encoding="utf-8"))
    expect = {}
    for s in bench["samples"]:
        p = bs.resolve(s["path"])
        if open(p, "rb").read(4) == b"\x7fELF":
            assert s["sha256"] in stored
            expect[p] = stored[s["sha256"]]
    elf_names = ("ds__midgetpack__", "ds__pakkero__", "ds__ward__")
    for ablate in (False, True):
        monkeypatch.setattr(bs, "ABLATE", ablate)
        s, _ = bs.score(bench, expect)
        assert s["packer"]["false_alarm_pct"] == 0.0 and not s["packer"]["FP"], ablate
        assert s["packer"]["TP"] == 39 and len(s["packer"]["FN"]) == 6, ablate     # 6 个 = 第二批封存件
        assert not any(n in fn for n in elf_names for fn in s["packer"]["FN"]), ablate


def test_tampered_sample_is_refused(tmp_path, monkeypatch):
    real = os.path.join(HERE, "fixtures", "dyn_pie")
    d = tmp_path / "s"
    d.mkdir()
    (d / "x.json").write_text(json.dumps({"name": "t", "samples": [
        {"path": real, "sha256": "0" * 64, "family": {"status": "negative"}}]}), encoding="utf-8")
    monkeypatch.setattr(bs, "SETDIR", str(d))
    with pytest.raises(SystemExit) as ex:
        bs.load_set("x.json")
    assert ex.value.code == 2


def test_sealed_set_without_stored_expectation_is_refused(tmp_path, monkeypatch):
    real = os.path.join(HERE, "fixtures", "dyn_pie")
    d = tmp_path / "s"
    d.mkdir()
    ent = {"path": real, "sha256": bs.sha256(real), "family": {"status": "negative"}}
    (d / "x.json").write_text(json.dumps({"name": "t", "sealed": True, "samples": [ent]}), encoding="utf-8")
    monkeypatch.setattr(bs, "SETDIR", str(d))
    monkeypatch.setattr(sys, "argv", ["bench_score.py", "--set", "x.json"])
    with pytest.raises(SystemExit) as ex:
        bs.main()
    assert ex.value.code == 2
