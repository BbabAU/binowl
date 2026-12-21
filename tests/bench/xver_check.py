#!/usr/bin/env python3
"""xver_check.py — 跨版本检验（TASK_calibration_b3.md 的 R2，2026-12-19）。

同一个官方加壳工具的多个版本，对同样的良性输入各加壳一遍，逐个记录 binowl 认不认得。
目的：留出集里的样本和推导样本出自同一批加壳工具，检验不出「换个版本还认不认」。

规矩：
  - 「加壳版本事实」只取官方工具自己的输出（`--version` 首行、`--fileinfo`），不取 DiE 的版本号。
  - 加壳失败就把报错原文记下来（某个版本不支持某种输入，是事实，不是故障）。
  - 每个样本记：节名原样 / 节名抹除两种状态下 binowl 的判定；漏报如实记为「版本敏感判据」。
  - 结果写进 bench_history.jsonl 时，set 以 `xver_` 开头，不混进主趋势线。

用法：
  python3 tests/bench/xver_check.py --upx 3.96=/path/upx-3.96 --upx 5.0.2=/path/upx \\
      --input pe32=/path/a.pyd --input elf64:/usr/bin/du \\
      --out "$WS/learning/samples/2026-12-19_xver" \\
      --history "$WS/learning/dashboard/bench_history.jsonl"   （WS = 工作区根目录）
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from binowl import packers as P  # noqa: E402
import bench_score as bs  # noqa: E402


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def first_line(s):
    return (s or "").strip().splitlines()[0] if (s or "").strip() else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upx", action="append", default=[], help="版本标签=可执行文件路径，可重复")
    ap.add_argument("--input", action="append", default=[], help="输入类别=良性文件路径，可重复")
    ap.add_argument("--out", required=True, help="加壳样本的存放目录")
    ap.add_argument("--history", help="评分历史 jsonl（每个版本追加一行，set 以 xver_ 开头）")
    ap.add_argument("--family", default="UPX", help="期望的壳族名")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rows, by_ver = [], {}
    for spec in a.upx:
        label, upx = spec.split("=", 1)
        ver_line = first_line(subprocess.run([upx, "--version"], capture_output=True, text=True).stdout)
        for ispec in a.input:
            kind, src = ispec.split("=", 1)
            name = "xver__%s__%s__%s" % (label, kind, os.path.basename(src))
            dst = os.path.join(a.out, name)
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o755)                 # 复制会丢执行位——upx 对没有执行位的文件直接拒包
            r = subprocess.run([upx, "-q", dst], capture_output=True, text=True)
            row = {"version_label": label, "tool_version": ver_line, "input_kind": kind,
                   "input": os.path.basename(src), "input_sha256": sha(src), "sample": name}
            if r.returncode != 0:
                row.update(status="pack_failed", reason=first_line(r.stderr or r.stdout), detected=None)
                os.remove(dst)
                rows.append(row)
                continue
            fi = subprocess.run([upx, "--fileinfo", dst], capture_output=True, text=True).stdout
            d = open(dst, "rb").read()
            row.update(status="packed", sha256=sha(dst), size=len(d),
                       fileinfo=[l.strip() for l in fi.splitlines() if l.strip()][:5],
                       detected=P.detect_packer_family(d).get("family"),
                       detected_names_erased=P.detect_packer_family(bs.ablate_section_names(d)).get("family"))
            row["hit"] = row["detected"] == a.family and row["detected_names_erased"] == a.family
            rows.append(row)
            v = by_ver.setdefault(label, {"n": 0, "hit": 0, "pack_failed": 0})
            v["n"] += 1
            v["hit"] += 1 if row["hit"] else 0
            v["pack_failed"] += 0
        v = by_ver.setdefault(label, {"n": 0, "hit": 0, "pack_failed": 0})
        v["pack_failed"] += sum(1 for x in rows if x["version_label"] == label and x["status"] == "pack_failed")
    out_json = os.path.join(a.out, "xver_results.json")
    json.dump({"family": a.family, "generated": datetime.datetime.now().isoformat(timespec="seconds"),
               "rows": rows}, open(out_json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("跨版本检验（%s）——加壳版本事实取自官方工具输出" % a.family)
    for label, v in by_ver.items():
        packed = v["n"]
        print("  %-8s 加壳成功 %d，认出 %d；加壳失败 %d" % (label, packed, v["hit"], v["pack_failed"]))
    for x in rows:
        if x["status"] == "pack_failed":
            print("    [加壳失败] %s %s：%s" % (x["version_label"], x["input"], x["reason"]))
        elif not x["hit"]:
            print("    [漏报·版本敏感判据] %s %s：节名原样=%s 抹名后=%s" % (
                x["version_label"], x["input"], x["detected"], x["detected_names_erased"]))
    if a.history:
        with open(a.history, "a", encoding="utf-8") as f:
            for label, v in by_ver.items():
                f.write(json.dumps({"ts": datetime.datetime.now().isoformat(timespec="seconds"),
                                    "set": "xver_%s_%s" % (a.family.lower(), label), "sealed": False,
                                    "n_samples": v["n"] + v["pack_failed"], "recall_pct":
                                    round(100.0 * v["hit"] / v["n"], 1) if v["n"] else None,
                                    "false_alarm_pct": None, "n_pos": v["n"], "n_neg": 0, "ablated": False,
                                    "xver": True, "pack_failed": v["pack_failed"],
                                    "note": "跨版本检验：%s，加壳成功 %d、认出 %d" % (label, v["n"], v["hit"])},
                                   ensure_ascii=False) + "\n")
    print("明细：%s" % out_json)


if __name__ == "__main__":
    sys.exit(main())
