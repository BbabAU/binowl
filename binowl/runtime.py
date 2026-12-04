#!/usr/bin/env python3
"""binowl.runtime — M3.1b：运行时基址对拍（/proc/<pid>/maps vs 静态视图，2026-11-25）。

把 map.py 的静态装载视图与内核真实映射对拍，回答：加载器实际把 ELF 铺到了哪、基址滑了多少？
  spawn_stopped(path)     PTRACE_TRACEME + exec：子进程停在 exec 完成点（SIGTRAP），
                          映射已就位且无竞态——读 maps 的稳定窗口。
  read_maps(pid)          读 /proc/<pid>/maps 原文文本；pid 不存在时抛 FileNotFoundError。
  parse_maps(text)        行解析 → dict(start, end, perms, offset, dev, inode, path)。
  elf_runtime_diff(r, rows, path_hint)  静态 PT_LOAD ↔ 运行时行对拍：
                          base = row.start - (p_vaddr 页对齐)——PIE 下应为唯一非零常数；
                          row.offset 应等于 p_offset 页对齐；row.perms 应等于 p_flags 映射。
  kill_stopped(pid)       SIGKILL + waitpid 回收（ptrace 停止中 SIGKILL 有效）。

结论边界（limitations，观察实测 2026-11-25，内核 6.x）：
  - Linux 专属：/proc 语义 + ptrace，非 Linux 平台调用即抛 OSError/RuntimeError；
  - A4 观察项：[vaddr+filesz, vaddr+memsz) 零填充尾在内核侧的形态（并入文件行 / 独立匿名行 /
    无行）是加载器行为，本模块如实上报不判对错（diff 返回 anon_tail 表）；
  - 不解析 PT_LOAD 之外的运行时布局（vdso/vvar/stack/heap 属内核自主决策）；
  - PE 不适用（Windows 无段级 /proc 语义），留待 M3.2 之后的策略。
  附注（R64 实证）：TRACEME 停驻同时占据 tracer 位——本运行平台存在 ephemeral prober
  （对未占位进程做 <1ms 事件驱动 attach，见 artifacts/2026-11-25 知识卡），本模块的
  采集模式天然免疫其干扰。
"""
import ctypes
import os
import warnings
import re
import signal
import sys

MODULE_META = {
    "key": "runtime",
    "title": "运行时基址对拍（spawn 停驻读 maps × 静态 PT_LOAD；纯库模块）",
    "since": "2026-11-25",
    "cli_key": None,
    "deps": [],
}

PAGE = 0x1000
PTRACE_TRACEME = 0

_MAPS_LINE = re.compile(
    r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+([0-9a-f]+)\s+(\S+)\s+(\d+)\s*(.*)$")


def _ptrace(request, pid=0, addr=None, data=None):
    """ctypes 包装的单次 ptrace 调用。request 传 PTRACE_TRACEME 时仅子进程内使用。"""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = (ctypes.c_ulong, ctypes.c_ulong,
                            ctypes.c_void_p, ctypes.c_void_p)
    rc = libc.ptrace(request, pid, addr, data)
    if rc != 0:
        raise OSError(ctypes.get_errno(), "ptrace(%d) failed" % request)
    return rc


def spawn_stopped(path):
    """fork + exec 目标 ELF，子进程以 PTRACE_TRACEME 停在 exec 完成点，返回其 pid。

    停住时内核已完成 ELF 装载（段映射/基址选择都定案）但未执行任何用户代码——
    读 /proc/<pid>/maps 的无竞态窗口。exec 失败（文件不可执行/存在性问题）时子进程
    _exit(127)，本函数抛 RuntimeError。用毕 kill_stopped(pid) 收尾。
    fork 安全边界：子进程 fork 后仅执行 ptrace/dup2/execv（无 Python 对象分配/锁），
    py3.12 的多线程 fork DeprecationWarning 在此模式下无死锁窗口，局部抑制。
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:                                    # 子进程：TRACEME 后 exec → SIGTRAP 停
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, 1)
            os.dup2(devnull, 2)
            _ptrace(PTRACE_TRACEME)
            os.execv(path, [path])
        except Exception:
            os._exit(127)
        os._exit(127)                               # 不可达，防御
    _pid, status = os.waitpid(pid, 0)               # 父进程：等 exec-stop
    if os.WIFEXITED(status):
        raise RuntimeError("spawn_stopped: %s exec 失败（exit %d）"
                           % (path, os.WEXITSTATUS(status)))
    if not os.WIFSTOPPED(status):
        raise RuntimeError("spawn_stopped: 非预期状态 0x%x" % status)
    return pid


def kill_stopped(pid):
    """SIGKILL 一个 spawn_stopped 产出的（或任意）pid 并回收，防僵尸。进程已死则静默。"""
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass


def read_maps(pid):
    """读 /proc/<pid>/maps 原文。pid 不存在/权限不足 → FileNotFoundError/PermissionError。"""
    with open("/proc/%d/maps" % pid, "r") as fh:
        return fh.read()


def parse_maps(text):
    """/proc/<pid>/maps 文本 → 行 dict 列表（start/end/int、perms/str、offset/int、dev/str、inode/int、path/str 可空）。

    行格式：`start-end perms offset dev inode [pathname]`，匿名行 pathname 为空。
    真实 maps 不含空行；遇格式异常行抛 ValueError（fail fast，不静默丢行）。
    """
    rows = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = _MAPS_LINE.match(line)
        if not m:
            raise ValueError("maps 行 %d 格式异常: %r" % (lineno, line))
        start, end, perms, offset, dev, inode, path = m.groups()
        rows.append({"start": int(start, 16), "end": int(end, 16),
                     "perms": perms, "offset": int(offset, 16),
                     "dev": dev, "inode": int(inode), "path": path.strip()})
    return rows


def _perms_of_flags(fl):
    """ELF p_flags(R=4/W=2/X=1) → maps 三字符 perms（缺位 '-'，不含共享位）。"""
    return (("r" if fl & 4 else "-") + ("w" if fl & 2 else "-")
            + ("x" if fl & 1 else "-"))


def _path_matches(row_path, path_hint):
    """行 path 与 spawn 路径匹配（容忍内核 "(deleted)" 后缀；路径规范化由调用方传 realpath 规避）。"""
    if row_path == path_hint:
        return True
    return row_path.endswith(" (deleted)") and row_path[:-len(" (deleted)")] == path_hint


def elf_runtime_diff(r, rows, path_hint):
    """静态 PT_LOAD ↔ 运行时 maps 行对拍。输入 elf.parse() 结果、parse_maps() 行、spawn 绝对路径。

    两步法（2026-11-25 首轮实测教训：va 与 off 差非整页时两个 PT_LOAD 共享同一文件页偏移，
    单纯 offset 匹配会张冠李戴——dyn_pie 的 LOAD#4/#5 同为 off 页 0x2000）：
      step1  每个有文件背衬的段用「行.start - 段.page_start」算候选 base，取全段候选交集——
             恰一个值才是装载基址（PIE≠0 / 非PIE=0），多于一个 = 对拍失败证据；
      step2  每段取 [base+page_start, base+page_end) 的行组：首尾对齐、文件行 offset 连续递增、
             文件行 perms 并集 == p_flags 期望（RELRO 拆行等 mprotect 是 exec-stop 之后的
             ld.so 用户态行为，本对拍停在纯内核装载视图，故并集语义已足够严格）。
    返回 {"pie", "base", "loads", "anon_tail"}：
      loads  每个有文件背衬的 PT_LOAD 一条：index/vaddr/page_start/exp_perms、行组 rows 摘要、
             span_ok（区间对齐）/perms_ok（并集全等）/offset_ok（连续）/ok（三者与 base 均就绪）；
      base   全段一致时为该常数（int），否则 None；
      anon_tail  A4 观察项：[vaddr+filesz, vaddr+memsz) 零填充尾被哪些行覆盖（含匿名行）。
    p_filesz==0 的段无文件行，只进 anon_tail（N/A 口径见 TASK 卡）。
    """
    loads, tails = [], []
    mine = [row for row in rows if _path_matches(row["path"], path_hint)]

    def load_phdrs():
        for i, (t, fl, off, va, fsz, msz) in enumerate(r["phdrs"]):
            if t == 1:
                yield i, fl, off, va, fsz, msz

    # ---- step1: base 候选交集 ----
    cand_sets = []
    for i, fl, off, va, fsz, msz in load_phdrs():
        if fsz == 0:
            continue
        exp_off = off & ~(PAGE - 1)
        ps = va & ~(PAGE - 1)
        cands = {row["start"] - ps for row in mine if row["offset"] == exp_off}
        if cands:
            cand_sets.append(cands)
    inter = set.intersection(*cand_sets) if cand_sets else set()
    base = inter.pop() if len(inter) == 1 else None

    # ---- step2: 每段区间行组对拍 ----
    for i, fl, off, va, fsz, msz in load_phdrs():
        if msz > fsz:                               # A4：零填充尾的覆盖行（不判对错）
            z_lo, z_hi = va + fsz, va + msz
            tails.append({"index": i, "zero_fill": (z_lo, z_hi), "covers": [
                {"start": row["start"], "end": row["end"], "perms": row["perms"],
                 "path": row["path"] or "<anon>"}
                for row in rows if row["start"] < z_hi and z_lo < row["end"]][:2]})
        if fsz == 0:
            continue
        exp_off = off & ~(PAGE - 1)
        exp_perms = _perms_of_flags(fl)
        ps, pe = va & ~(PAGE - 1), (va + msz + PAGE - 1) & ~(PAGE - 1)
        seg = {"index": i, "vaddr": va, "page_start": ps, "page_end": pe,
               "exp_perms": exp_perms, "rows": [], "span_ok": False,
               "perms_ok": False, "offset_ok": False, "ok": False, "base": base}
        if base is not None:
            group = sorted((row for row in rows
                            if row["start"] < base + pe and base + ps < row["end"]),
                           key=lambda x: x["start"])
            seg["rows"] = [{"start": row["start"], "end": row["end"],
                            "perms": row["perms"], "offset": row["offset"],
                            "path": row["path"] or "<anon>"} for row in group]
            file_rows = [row for row in group if _path_matches(row["path"], path_hint)]
            seg["span_ok"] = (bool(group) and group[0]["start"] == base + ps
                              and group[-1]["end"] == base + pe
                              and all(a["end"] == b["start"]
                                      for a, b in zip(group, group[1:])))
            seg["perms_ok"] = (_union_perms([x["perms"] for x in file_rows])
                               == exp_perms) if file_rows else False
            seg["offset_ok"] = (file_rows[0]["offset"] == exp_off
                                and all(b["offset"] - a["offset"] == b["start"] - a["start"]
                                        for a, b in zip(file_rows, file_rows[1:]))) \
                if file_rows else False
            seg["ok"] = seg["span_ok"] and seg["perms_ok"] and seg["offset_ok"]
        loads.append(seg)
    return {"pie": r["security"]["pie"], "base": base, "loads": loads, "anon_tail": tails}


def _union_perms(perms_list):
    """文件行组 perms 并集：逐位取『任一行出现即置位』（r/w/x 三位，共享位取第一行）。"""
    if not perms_list:
        return ""
    bits = 0
    for p in perms_list:
        for bit, ch in ((4, "r"), (2, "w"), (1, "x")):
            if ch in p[:3]:
                bits |= bit
    return _perms_of_flags(bits)


def main(argv=None):
    """开发中：`binowl runtime <file>` CLI 收口留待 M3.2（本日取小，纯模块 API + pytest 验收）。"""
    print("binowl runtime: 模块 API（spawn_stopped/read_maps/parse_maps/elf_runtime_diff），"
          "CLI 子命令 M3.2 统一收口")
    return 0


if __name__ == "__main__":
    sys.exit(main())
