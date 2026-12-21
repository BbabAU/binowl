#!/usr/bin/env python3
"""holdout_seal_v2.py — 留出集封存（逐版扩展；TASK_holdout_v2.md / TASK_new_families.md，2026-12-19）。

把上一版集文件的条目原样并入（不重拷、期望不变）+ 一个材料目录里的新材料（清单由
holdout_collect_v2.py --stage <目录> 生成）。v2、v3…都走这一个脚本。
封存后纪律不变：改判据时不得读留出集样本的字节，只允许 bench_score.py 对它评分。
期望：壳家族来自材料清单里的来源（官方工具输出 / 官方包 / 入库族名）；ELF 事实由 readelf 在封存时
算好锁进文件（评分时不再现算）。样本名必须唯一（v1 同名覆盖的教训）。

用法：python3 tests/bench/holdout_seal_v2.py --stage v3 --name holdout_v3 \
          --base holdout_v2_2026-12-19.json --base-expect holdout_v2_elf_expect.json \
          --note "..." [--tag 2026-12-19]
"""
import argparse
import collections
import datetime
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import bench_score as bs  # noqa: E402


def sha(p):
    return bs.sha256(p)


def is_elf(p):
    return open(p, "rb").read(4) == b"\x7fELF"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default=datetime.date.today().isoformat())
    ap.add_argument("--stage", default="v2", help="材料目录（/tmp/ho/<stage>/manifest.json）")
    ap.add_argument("--name", default="holdout_v2", help="新集的名字：集文件 <name>_<tag>.json、样本目录 <tag>_<name>")
    ap.add_argument("--base", default="holdout_2026-12-19.json", help="被并入的上一版集文件")
    ap.add_argument("--base-expect", default="holdout_elf_expect.json", help="上一版封存的 ELF 期望文件")
    ap.add_argument("--note", default="留出评测集：上一版全部条目 + 新材料。评分须带 --elf-expect。")
    a = ap.parse_args()
    src_dir = os.path.join("/tmp/ho", a.stage)
    base = json.load(open(os.path.join(bs.SETDIR, a.base), encoding="utf-8"))
    stored = json.load(open(os.path.join(bs.SETDIR, a.base_expect), encoding="utf-8"))
    man = json.load(open(os.path.join(src_dir, "manifest.json"), encoding="utf-8"))
    dest = os.path.join(bs.SAMP, "%s_%s" % (a.tag, a.name))
    os.makedirs(dest, exist_ok=True)
    for n in os.listdir(dest):
        os.chmod(os.path.join(dest, n), 0o644)     # 重跑时先解开上次的只读位
    samples = [dict(s, origin=a.base) for s in base["samples"]]
    for m in man:
        src = os.path.join(src_dir, m["file"])
        if sha(src) != m["sha256"]:
            print("材料与清单不符，拒绝封存：%s" % m["file"], file=sys.stderr)
            return 2
        dst = os.path.join(dest, m["file"])
        shutil.copyfile(src, dst)
        h = sha(dst)
        samples.append({"path": os.path.relpath(dst, bs.ROOT), "sha256": h, "family": m["family"],
                        "compiler": None, "note": m["note"], "origin": a.name,
                        "expect_source": m.get("source")})
        if is_elf(dst):
            stored[h] = bs.readelf_expect(dst)
    names = [s["path"].rsplit("/", 1)[1] for s in samples]
    assert len(names) == len(set(names)), "样本名重复"
    kinds = collections.Counter(
        s["family"]["status"] + (":" + s["family"]["value"] if s["family"].get("value") else "")
        + ("/" + s["path"].rsplit("/", 1)[1].split("__")[0]) for s in samples)
    bench = {"name": "%s_%s" % (a.name, a.tag), "sealed": True,
             "sealed_at": datetime.datetime.now().isoformat(timespec="seconds"),
             "note": "%s 评分须带 --elf-expect %s_elf_expect.json。" % (a.note, a.name),
             "samples": samples}
    sp = os.path.join(bs.SETDIR, "%s_%s.json" % (a.name, a.tag))
    json.dump(bench, open(sp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    json.dump(stored, open(os.path.join(bs.SETDIR, "%s_elf_expect.json" % a.name), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    for n in os.listdir(dest):
        os.chmod(os.path.join(dest, n), 0o444)
    print("%s 封存 %d 条目（上一版 %s %d 条 + 新 %d 条）→ %s" % (
        a.name, len(samples), a.base, len(base["samples"]), len(man), dest))
    for k, v in sorted(kinds.items()):
        print("  %-34s %d" % (k, v))
    print("封存时间：%s（先封存后推导：判据改动必须晚于这个时间）" % bench["sealed_at"])
    print("集文件：%s" % sp)


if __name__ == "__main__":
    sys.exit(main())
