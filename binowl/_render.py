"""打印层共享 sanitize（内部模块——非 BMP 功能模块，不注册 MODULE_META）。

R84「渲染层强制转义」的 CLI stdout 面镜像：节名/导入名/导出名/符号名 = 攻击者可控
数据（R84/R85 同族：元数据=不可信输入），原始非可打印字节直接上终端 = 转义序列
注入风险（2026-12-19 MEW 真实样本实测：stdout 431B 含 25 个非可打印字节，含 NUL
与 U+FFFD 替换——多样本 CLI 回归抓出）。

纪律：**数据层保真不动**（pe.parse/elf.parse 返回原始解码串供 map/json/mcp 消费），
只在本打印层转义——与 html.py 的 html.escape(quote=True) 对称设计。
"""
import re

_SAFE = re.compile(r"[\x20-\x7e]*")   # 必须全串匹配：不能写 "^…$"——$ 会放过末尾换行，让它不转义


def p(s):
    """可打印 ASCII 保留，其余 → \\xNN 转义（含 NUL/DEL/高位/控制序列）。"""
    s = str(s)
    if _SAFE.fullmatch(s):       # 等价加速（2026-12-24，TASK_perf_elf_parity.md）：全可打印时原结果就是它本身
        return s
    return "".join(c if 0x20 <= ord(c) < 0x7f else "\\x%02x" % ord(c) for c in str(s))
