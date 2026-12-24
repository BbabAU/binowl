"""binowl.html — 单文件自包含交互式 HTML 报告渲染（B 线首刀 B1，2026-12-16）。

数据全部来自既有 parse 函数（elf/pe/fingerprint/packers/tail）——本模块零
重复解析逻辑（MP-6 拆卸语义：deps 声明聚合消费，拆卸任一依赖 = 本模块
受影响面在册）。

转义契约（H3，同频 SiYuan XSS 12-07 收录的「不可信输入」判据族）：
二进制元数据（节名/dll 名/函数名/needed/evidence 文本）是攻击者可控
输入——恶意节名 <script> 必须以 html.escape(quote=True) 转义进 DOM，
报告工具自身不得成为 XSS 载体（Ghidra zip bomb 线的同族教训：
分析工具自身成靶）。

确定性：输出不含时间戳——同输入恒同输出（footer 只含版本串）。
"""
import argparse
import html as _h
import os
import sys

MODULE_META = {
    "key": "html",
    "title": "单文件自包含交互式 HTML 报告渲染",
    "since": "2026-12-16",
    "cli_key": "html",
    "deps": ["elf", "pe", "fingerprint", "packers", "tail", "entropy", "lang"],
}

ELF_TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
ELF_MACHINES = {0x03: "i386", 0x28: "ARM", 0x3E: "x86-64",
                0xB7: "AArch64", 0xF3: "RISC-V", 0x8C4: "LoongArch64"}
PT_TYPES = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE",
            0x6474e550: "EH_FRAME", 0x6474e551: "GNU_STACK",
            0x6474e552: "GNU_RELRO"}


def _esc(x):
    """H3 转义契约：所有二进制来源字符串入 DOM 前必经此函数。"""
    return _h.escape(str(x), quote=True)


def _hex(x):
    return "0x%X" % x


def _kv(label, value, cls=""):
    return '<div class="kv %s"><div class="k">%s</div><div class="v">%s</div></div>' % (
        cls, _esc(label), _esc(value))


def _card(title, body, cls=""):
    return '<div class="card %s"><h3>%s</h3>%s</div>' % (cls, _esc(title), body)


def _table(headers, rows, sortable=True):
    """行数据为字符串列表（调用方已完成 _esc）。"""
    cls = "sortable" if sortable else ""
    th = "".join("<th>%s</th>" % _esc(h) for h in headers)
    trs = []
    for r in rows:
        tds = "".join("<td>%s</td>" % c for c in r)
        trs.append("<tr>%s</tr>" % tds)
    return '<table class="tbl %s"><thead><tr>%s</tr></thead><tbody>%s</tbody></table>' % (
        cls, th, "".join(trs))


def _pill(text, tone="neutral"):
    return '<span class="pill %s">%s</span>' % (tone, _esc(text))


def _plain(value):
    return _esc(value)


def _render_elf(r, path):
    """ELF 侧视图：概览卡 / checksec 卡 / 段表 / 节表 / needed / relr。"""
    from .elf import PT_LOAD
    fname = os.path.basename(path)
    sec_n = len(r["sections"])
    ph_n = len(r["phdrs"])
    loads = [p for p in r["phdrs"] if p[0] == PT_LOAD]
    mach = ELF_MACHINES.get(r["machine"], "machine=%s" % _hex(r["machine"]))
    et = ELF_TYPES.get(r["type"], _hex(r["type"]))
    bits = 64  # elf.parse 为 ELF64 专属（M1 范围；32 位 ELF 为 M 系候选）
    overview = "".join([
        _kv("文件", fname),
        _kv("格式", "ELF%d" % bits),
        _kv("类型", et),
        _kv("架构", mach),
        _kv("入口", _hex(r["entry"])),
        _kv("段/节", "%d 段(%d LOAD) / %d 节" % (ph_n, len(loads), sec_n)),
    ])
    cs = r["security"]
    cs_body = "".join([
        _kv("NX", cs["nx"], "good" if cs["nx"] == "enabled" else "bad"),
        _kv("RELRO", cs["relro"], "good" if cs["relro"] == "full" else "warn"),
        _kv("PIE", cs["pie"], "good" if cs["pie"] == "yes" else "warn"),
    ])
    if cs["wx_segments"]:
        cs_body += '<div class="lim-item">%s</div>' % _esc(
            "W+X 段: " + ", ".join(_hex(x) for x in cs["wx_segments"]))
    return {
        "overview": overview,
        "checksec": _card("checksec（三态）", cs_body),
        "segments": _table(
            ["Type", "Flags", "Offset", "VirtAddr", "FileSz", "MemSz"],
            [[_esc(PT_TYPES.get(p[0], _hex(p[0]))),
              _esc("".join(c for c, b in zip("RWE", (4, 2, 1)) if p[1] & b)),
              _esc(_hex(p[2])), _esc(_hex(p[3])),
              _esc(str(p[4])), _esc(str(p[5]))] for p in r["phdrs"]]),
        "sections": _table(
            ["Name", "Type", "Addr", "Offset", "Size"],
            [[_esc(s[0]), _esc(s[1]), _esc(_hex(s[2])),
              _esc(_hex(s[3])), _esc(str(s[4]))] for s in r["sections"]]),
        "needed": (r.get("dynamic") or {}).get("needed", []),
        "relr": r.get("relr"),
    }


def _render_pe(p, path):
    """PE 侧视图：概览卡 / Rich 卡 / 节表 / 导入 / 导出。"""
    fname = os.path.basename(path)
    overview = "".join([
        _kv("文件", fname),
        _kv("格式", "PE32+" if p["magic"] == 0x20B else "PE32"),
        _kv("架构", p["machine"]),
        _kv("入口 (RVA)", _hex(p["entry"])),
        _kv("ImageBase", _hex(p["image_base"])),
        _kv("子系统", p["subsystem"]),
        _kv("节数", str(p["nsect"])),
    ])
    rich = p.get("rich")
    if rich:
        pairs = rich.get("pairs") or rich.get("entries") or []
        rb = _kv("comp.id 对数", str(len(pairs))) + _kv(
            "family", rich.get("family") or "-")
        rich_card = _card("Rich 头（MSVC 指纹）", rb)
    else:
        rich_card = _card("Rich 头", '<div class="lim-item">无 Rich 头（非 MSVC 或已剥离）</div>')
    imports = p.get("imports") or []
    imp_rows = []
    for (dll, funcs) in imports:
        names = ", ".join(_esc(f) if isinstance(f, str) else _esc(f) for f in funcs)
        imp_rows.append("<tr><td>%s</td><td>%d</td><td>%s</td></tr>" % (
            _esc(dll), len(funcs), names))
    imp_tbl = ('<table class="tbl"><thead><tr><th>DLL</th><th>导入数</th>'
               '<th>函数</th></tr></thead><tbody>%s</tbody></table>'
               % "".join(imp_rows)) if imp_rows else \
              '<div class="lim-item">无导入表</div>'
    exp = p.get("exports")
    if exp and exp.get("exports"):
        exp_tbl = _table(
            ["名字", "Ordinal", "RVA"],
            [[_esc(e[0]) if e[0] else "<i>(纯序号)</i>", _esc(str(e[1])),
              _esc(_hex(e[2]))] for e in exp["exports"]])
        exp_tbl = _kv("DLL", exp.get("dll") or "-") + exp_tbl
    else:
        exp_tbl = '<div class="lim-item">无导出表</div>'
    return {
        "overview": overview,
        "rich": rich_card,
        "sections": _table(
            ["Name", "VirtAddr", "VSize", "RawPtr", "RawSize"],
            [[_esc(s[4]), _esc(_hex(s[0])), _esc(str(s[1])),
              _esc(_hex(s[2])), _esc(str(s[3]))] for s in p["sections"]]),
        "imports": imp_tbl,
        "exports": exp_tbl,
        "needed": [],
        "relr": None,
    }


_CSS = """
:root{--bg:#0e1116;--card:#161b22;--line:#21262d;--fg:#c9d1d9;--dim:#8b949e;
--acc:#58a6ff;--good:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.55 -apple-system,"Segoe UI","Noto Sans SC",sans-serif}
.topbar{padding:18px 28px;border-bottom:1px solid var(--line);
display:flex;align-items:center;gap:14px}
.logo{font-weight:700;color:#fff;font-size:18px}
.logo span{color:var(--acc)}
.fname{font-family:ui-monospace,Consolas,monospace;color:var(--dim);
word-break:break-all}
.pill{border:1px solid var(--line);border-radius:999px;padding:2px 12px;
font-size:12px;color:var(--dim)}
.pill.elf,.pill.pe{color:var(--acc);border-color:var(--acc)}
.tabs{display:flex;gap:4px;padding:12px 28px 0;border-bottom:1px solid var(--line)}
.tab{padding:8px 16px;cursor:pointer;color:var(--dim);border:1px solid
transparent;border-bottom:none;border-radius:6px 6px 0 0;font-size:13px}
.tab.on{color:#fff;background:var(--card);border-color:var(--line)}
main{padding:22px 28px}
.view{display:none}.view.on{display:block}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;
padding:14px 18px}
.card h3{margin:0 0 10px;font-size:12px;letter-spacing:.12em;
text-transform:uppercase;color:var(--dim)}
.kv{display:flex;justify-content:space-between;padding:3px 0;
border-bottom:1px dashed #1c2430;font-size:13px}
.kv .k{color:var(--dim)}.kv .v{font-family:ui-monospace,Consolas,monospace}
.kv.good .v{color:var(--good)}.kv.warn .v{color:var(--warn)}
.kv.bad .v{color:var(--bad)}
.tbl{border-collapse:collapse;width:100%;font-size:12.5px;
font-family:ui-monospace,Consolas,monospace;margin-top:6px}
.tbl th{text-align:left;color:var(--dim);border-bottom:1px solid var(--line);
padding:4px 10px;cursor:pointer;user-select:none;white-space:nowrap}
.tbl td{border-bottom:1px solid #1a212b;padding:4px 10px;max-width:420px;
word-break:break-all}
.tbl tr:hover td{background:#1a2029}
h2{font-size:14px;color:var(--dim);margin:26px 0 6px;
letter-spacing:.08em;text-transform:uppercase}
.lim-item{background:#1c1116;border:1px solid #3d1d24;color:#e6bfc8;
border-radius:6px;padding:8px 12px;margin:6px 0;font-size:13px}
.ok-item{color:var(--good);padding:4px 0}
footer{padding:16px 28px;border-top:1px solid var(--line);color:var(--dim);
font-size:12px}
details{margin:6px 0}summary{cursor:pointer;color:var(--acc)}
"""

_JS = """
function selTab(id){
  var tabs=document.querySelectorAll('.tab'),views=document.querySelectorAll('.view');
  for(var i=0;i<tabs.length;i++){tabs[i].classList.remove('on')}
  for(var i=0;i<views.length;i++){views[i].classList.remove('on')}
  document.getElementById('tab-'+id).classList.add('on');
  document.querySelector('.tab[data-t="'+id+'"]').classList.add('on');
}
document.querySelectorAll('.tab').forEach(function(t){
  t.addEventListener('click',function(){selTab(t.getAttribute('data-t'))})});
document.querySelectorAll('table.sortable th').forEach(function(th,ci){
  th.addEventListener('click',function(){
    var tb=th.closest('table').tBodies[0],rows=[].slice.call(tb.rows),asc=th.dataset.asc!=='1';
    th.dataset.asc=asc?'1':'';
    rows.sort(function(a,b){
      var x=a.cells[ci].textContent,y=b.cells[ci].textContent;
      var nx=parseFloat(x),ny=parseFloat(y);
      if(!isNaN(nx)&&!isNaN(ny))return (nx-ny)*(asc?1:-1);
      return x.localeCompare(y)*(asc?1:-1);});
    rows.forEach(function(r){tb.appendChild(r)});});});
"""

_PAGE = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>binowl 报告 · %(fname)s</title><style>%(css)s</style></head>
<body>
<header class="topbar">
  <div class="logo">bin<span>owl</span>&nbsp;🦉</div>
  <div class="fname">%(fname)s</div>
  <span class="pill %(fmt)s">%(fmt)s %(bits)s</span>
  <span class="pill">%(size)s bytes</span>
</header>
<nav class="tabs">
  <div class="tab on" data-t="overview">概览</div>
  <div class="tab" data-t="mem">段与节</div>
  <div class="tab" data-t="link">动态链接</div>
  <div class="tab" data-t="lim">判据与边界</div>
</nav>
<main>
<section class="view on" id="tab-overview">
  <div class="grid">
    %(c_basic)s %(c_sec)s %(c_fp)s %(c_packers)s %(c_tail)s %(c_ent)s %(c_lang)s
  </div>
</section>
<section class="view" id="tab-mem">
  <h2>程序头（段表）</h2>%(segments)s
  <h2>节表</h2>%(sections)s
</section>
<section class="view" id="tab-link">
  %(link_body)s
</section>
<section class="view" id="tab-lim">
  <h2>诚实降级与不完备性声明（limitations 一等公民）</h2>
  %(lim_body)s
</section>
</main>
<footer>binowl %(version)s · 单文件自包含报告（零外链，离线可读） ·
数据源：elf/pe/fingerprint/packers/tail/entropy/lang 既有 parse（零重复解析）</footer>
<script>%(js)s</script></body></html>"""


def render_report(path):
    """聚合既有 parse → 完整 HTML 字符串（确定性输出：无时间戳）。"""
    from . import elf as _elf, pe as _pe, fingerprint as _fp, packers as _pk, tail as _tl
    from . import __version__
    data = open(path, "rb").read()
    is_elf = data[:4] == b"\x7fELF"
    is_pe = data[:2] == b"MZ"
    fname = os.path.basename(path)
    fmt = "elf" if is_elf else "pe"

    fp_res = _fp.fingerprint(path)
    pk_res = _pk.detect_packer_family(data)
    if data[:8] == b"\x89PNG\r\n\x1a\n" or data[:2] == b"MZ" or data[:4] == b"GGUF":
        try:
            tl_res = _tl.detect_tail(data)
        except Exception as e:  # noqa: BLE001 —— 渲染层防御：tail 崩不拖垮整页
            tl_res = {"error": "%s: %s" % (type(e).__name__, e)}
    else:
        tl_res = None  # ELF 等非三格式容器

    if is_elf:
        r = _elf.parse(path)
        v = _render_elf(r, path)
        c_sec = v["checksec"]
        segments = v["segments"]
        bits = 64
    elif is_pe:
        p = _pe.parse(path)
        v = _render_pe(p, path)
        c_sec = v["rich"]
        segments = '<div class="lim-item">PE 无程序头表——节表即映射单元（见「段与节」）</div>'
        bits = 64 if p["magic"] == 0x20B else 32
    else:
        raise ValueError("非 ELF / 非 PE")

    fp_body = "".join([
        _kv("family", fp_res["family"] or "(none)"),
        _kv("compiler", fp_res["compiler"] or "(none)"),
        _kv("stripped", "是" if fp_res["stripped"] else "否"),
    ])
    if fp_res.get("evidence"):
        fp_body += '<div class="ok-item">证据：%s</div>' % _esc("; ".join(fp_res["evidence"][:4]))

    pk_body = _kv("family", pk_res["family"] or "(none)")
    pk_body += _kv("判据语义", pk_res["semantic"])
    # 消费端防御读取：命中态曾缺 known_families → 任何壳命中样本渲染 KeyError
    # （12-16 潜伏 bug，2026-12-19 加壳 ELF 校准抓出；返回形状已同步补全）
    pk_body += _kv("已知家族表", ", ".join(pk_res.get("known_families", [])) or "(n/a)")
    _ph = pk_res.get("packheader")
    if _ph:   # UPX PackHeader 事实（ELF 2026-12-19 M3.4③；PE 队列批次 D 2026-12-24）：已验证语义与声明值分列，不混写
        pk_body += _kv("头版本 / 格式", "%d / %d (%s)" % (_ph["version"], _ph["format"], _ph["format_name"]))
        pk_body += _kv("压缩方法 / 级别", "%s / %d" % (_ph["method_name"], _ph["level"]))
        pk_body += _kv("原始大小 u_file_size", "%d（%s）" % (_ph["u_file_size"], _ph.get("size_semantics", "已独立验证语义")))
        pk_body += _kv("u_len / c_len", "%d / %d（声明值，语义未独立验证）" % (_ph["u_len"], _ph["c_len"]))
        pk_body += _kv("壳自身版本", pk_res.get("stub_version") or "(n/a)")
    if pk_res.get("tamper"):   # UPX 篡改态（ELF 2026-12-19；PE 队列批次 D 2026-12-24）
        pk_body += _kv("UPX 篡改态", {"intact": "intact（校验值复算相符；不等于证明未被改过）",
                                    "modified": "modified（校验值复算不符：压缩数据被改过或损坏）"}.get(
                                        pk_res["tamper"]["state"], "unknown（本文件上无法复算，不等于未被改过）"))

    if tl_res is None:
        tl_body = '<div class="lim-item">%s</div>' % _esc(
            "tail 判据不适用：非 PNG/PE/GGUF 三格式容器")
    elif "error" in tl_res:
        tl_body = '<div class="lim-item">tail 判据解析防御性失败：%s</div>' % _esc(tl_res["error"])
    else:
        segs = ", ".join("%s+%s" % (_hex(s["start"]), _hex(s["length"]))
                         for s in (tl_res.get("segments") or []))
        tl_body = _kv("container_end", _hex(tl_res.get("container_end", 0)))
        if segs:
            tl_body += _kv("尾部区段", segs)
        if tl_res.get("known_tail"):
            tl_body += _kv("known_tail", _esc(tl_res["known_tail"]))
        if not (tl_res.get("segments") or []):
            tl_body += '<div class="ok-item">容器收口无尾部 blob</div>'

    # ---- limitations 聚合（诚实降级一等公民）----
    lims = []
    if pk_res.get("incompleteness"):
        lims.append(("packers", pk_res["incompleteness"]))
    if isinstance(tl_res, dict):
        for l in tl_res.get("limitations", []):
            lims.append(("tail", (l.get("detail") if isinstance(l, dict) else str(l))))
    adh = fp_res.get("anti_debug_hints") or {}
    for o in (adh.get("observations") or []):
        lims.append(("anti_debug_hints(观察层)",
                     "%s：%s" % (o.get("family", "?"), o.get("evidence", ""))))
    if not is_elf:
        lims.append(("html 视图", "PE 无 checksec 域（ELF 专属三态卡）"))
    if fp_res.get("family") is None and not fp_res.get("evidence"):
        lims.append(("fingerprint", "无指纹证据（非已知家族或已剥离）"))

    # ---- entropy 域（M3.5①，B2 接入）+ lang 域（M2.6，B2 接入）----
    from . import entropy as _ent, lang as _lg
    try:
        e_fmt, e_rows = _ent.section_entropies(path, data)
        e_ov = _ent.overall(path, data)
        ent_body = "".join([
            _kv("全文件块中位熵", "%.3f bit/byte" % e_ov["overall_median"]),
            _kv("判定", _pill(e_ov["verdict"], "high" if e_ov["verdict"] == "high" else "ok")),
            _kv("R45 判据", "块级中位熵判定（全文件熵仅展示）"),
        ]) + _table(["节名", "熵", "块中位", "判定", "大小"],
                    [[_esc(n), "%.3f" % e,
                      ("%.3f" % m) if m is not None else "—",
                      _ent.verdict(m)[0] if m is not None else "块不足",
                      str(s)] for (n, e, m, s) in e_rows],
                    sortable=True) if e_rows else "<div class=ok-item>无节级数据</div>"
        for d in ("高熵≠恶意（合法压缩/加密资源同域）",
                  "not-high≠未加壳（低熵 stub 家族）",
                  "熵不区分加密与压缩（区分=packers/tail 职责）"):
            lims.append(("entropy", d))
    except Exception as e:  # noqa: BLE001
        ent_body = '<div class="lim-item">entropy 域不可用（%s）</div>' % _esc(str(e))
        lims.append(("entropy", "域解析失败：%s" % str(e)))
    lg_lang, lg_info = _lg.analyze(path)
    if lg_lang:
        lg_body = "".join([
            _kv("语言", lg_lang),
            _kv("判据代际/版本", _esc(str(lg_info.get("pclntab_generation")
                                         or lg_info.get("rustc_version") or "—"))),
            _kv("strip 态", _esc(str(lg_info.get("stripped", "—")))),
        ])
        if lg_info.get("goversion"):
            lg_body += _kv("Go 版本", _esc(lg_info["goversion"]))
            if lg_info.get("goos"):
                lg_body += _kv("GOOS/GOARCH", _esc("%s/%s" % (lg_info["goos"], lg_info["goarch"])))
        if lg_info.get("symbol_family"):
            lg_body += _kv("符号族", _esc(", ".join(lg_info["symbol_family"])))
        lims.append(("lang", "magic/字符串判据=必要非充分；深解析→GoReSym/redress"))
    else:
        lg_body = '<div class="ok-item">unknown（未见 Go/Rust 判据特征）</div>'
        lims.append(("lang", "未命中≠非 Go/Rust（判据必要非充分，可剥离/混淆）"))
    # PE 非 MSVC 工具链字符串提示（B1，文献层）——已加壳时字符串可能属于壳 stub
    try:
        tc = _lg.toolchain_hints(data, bool((pk_res or {}).get("family")))
    except Exception as e:  # noqa: BLE001
        tc = []
        lims.append(("lang", "toolchain_hints 不可用：%s" % str(e)))
    if tc:
        lg_body += "".join(
            _kv("工具链提示（documented）", _esc("%s｜%s｜%s" % (
                h["toolchain"], "; ".join(h["evidence"]), h["scope"]))) for h in tc)
        lims.append(("lang", "工具链提示=字符串级文献判据，可剥离可伪造；已加壳文件的字符串可能属于壳"
                             "stub 而非原程序；未命中≠MSVC——R77"))
    lim_body = "".join(
        '<div class="lim-item"><b>[%s]</b> %s</div>' % (_esc(src), _esc(d))
        for src, d in lims) or '<div class="ok-item">无 limitations（各域无保留）</div>'

    # ---- 动态链接 tab ----
    if is_elf:
        needed = v["needed"]
        need_body = ("<h2>DT_NEEDED（依赖库 %d）</h2>" % len(needed)) + (
            _table(["库"], [[_esc(n)] for n in needed], sortable=False)
            if needed else '<div class="ok-item">无（静态或无动态段）</div>')
        relr = v["relr"]
        if relr:
            relr_body = ("<h2>DT_RELR（打包重定位）</h2>") + "".join([
                _kv("条目/重定位点", "%d entries / %d locations" % (
                    relr["n_entries"], relr["n_locations"])),
                _kv("节名", relr.get("section", "-")),
            ]) + _table(["地址"], [[_esc(_hex(a))] for a in relr["addresses"]],
                        sortable=False)
        else:
            relr_body = "<h2>DT_RELR（打包重定位）</h2><div class=ok-item>无（未启用 -z pack-relative-relocs）</div>"
        link_body = need_body + relr_body
    else:
        link_body = ("<h2>导入表（IAT）</h2>" + v["imports"] +
                     "<h2>导出表（EAT）</h2>" + v["exports"])

    return _PAGE % {
        "fname": _esc(fname), "fmt": fmt, "bits": bits,
        "size": len(data), "css": _CSS, "js": _JS,
        "c_basic": _card("基本信息", v["overview"]),
        "c_sec": c_sec,
        "c_fp": _card("fingerprint（编译器/壳指纹）", fp_body),
        "c_packers": _card("packers（壳家族判据）", pk_body),
        "c_tail": _card("tail（容器尾部 blob）", tl_body),
        "c_ent": _card("entropy（熵判据·R45 块中位）", ent_body),
        "c_lang": _card("lang（语言运行时判据）", lg_body),
        "segments": segments, "sections": v["sections"],
        "link_body": link_body, "lim_body": lim_body,
        "version": __version__,
    }


def main(argv=None):
    """`binowl html <file> [-o OUT]`：生成交互式 HTML 报告。

    退出码：0 成功 / 2 文件级（不存在、非 ELF/PE）/ 3 解析级（R30）。
    默认输出 <file>.html；--stdout 时打印到标准输出（可管道重定向）。
    """
    argv = sys.argv[2:] if argv is None else list(argv)
    ap = argparse.ArgumentParser(
        prog="binowl html",
        description="单文件自包含交互式 HTML 报告（零外链离线可读）")
    ap.add_argument("file", help="待分析的 ELF/PE 文件")
    ap.add_argument("-o", "--out", help="输出路径（默认 <file>.html）")
    ap.add_argument("--stdout", action="store_true", help="输出到标准输出")
    args = ap.parse_args(argv)
    if not os.path.exists(args.file):
        print("binowl html: %s: 文件不存在" % args.file, file=sys.stderr)
        return 2
    data = open(args.file, "rb").read(2)
    is_pe = data[:2] == b"MZ"
    is_elf = data == b"\x7fE"
    if not (is_elf or is_pe):
        print("binowl html: %s: 非 ELF / 非 PE" % args.file, file=sys.stderr)
        return 2
    try:
        html_str = render_report(args.file)
    except Exception as e:  # noqa: BLE001 —— 解析级失败一行可读报告
        print("binowl html: %s: 渲染失败(%s: %s)" % (
            args.file, type(e).__name__, e), file=sys.stderr)
        return 3
    if args.stdout:
        sys.stdout.write(html_str)
        return 0
    out = args.out or (args.file + ".html")
    with open(out, "w", encoding="utf-8") as f:
        f.write(html_str)
    # 2026-12-20：此前打印的是字符数（含中文时小于磁盘字节数），改为按 UTF-8 字节数，与磁盘一致
    print("binowl html: 报告已生成 %s（%d bytes，单文件自包含）" % (out, len(html_str.encode("utf-8"))))
    return 0
