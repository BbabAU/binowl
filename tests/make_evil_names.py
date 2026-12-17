"""make_evil_names.py — H3 转义边界 fixture 构造器（B1 白银，2026-12-16）。

恶意节名注入：节名是攻击者可控输入（同频 SiYuan XSS 12-07「不可信输入」
判据族）——报告工具把二进制元数据渲染进 DOM 时自身不得成为 XSS 载体。

  evil_secnames.elf : bin_ls.elf 的 .shstrtab 节名串（唯一出现）等长替换
                      为 <script>\\x00（9B→9B，NUL 终止保持有效节名）
  evil_secnames.exe: minipe.exe 的 .text 节名（8B 定长字段）替换为
                      <script\\x00（8B；PE 节名无终止符约定，rstrip 后
                      名字即 <script）

等长替换 = 不动任何结构偏移（节表/字符串表布局零扰动）；两串在源文件
中唯一出现（构造时断言）。evil_secnames.elf 依赖不分发的 bin_ls.elf →
测试侧 skipif 守卫（分发边界纪律，11-24 起惯例）。
"""
import hashlib
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")


def make():
    outs = []
    # ELF: .shstrtab -> <script>\x00（等长 9B）
    src = os.path.join(FIX, "bin_ls.elf")
    dst = os.path.join(FIX, "evil_secnames.elf")
    data = open(src, "rb").read()
    assert data.count(b".shstrtab") == 1, "注入串必须唯一出现"
    data = data.replace(b".shstrtab", b"<script>\x00")
    open(dst, "wb").write(data)
    outs.append(dst)
    # PE: .text\x00.. -> <script\x00（8B 定长）
    src2 = os.path.join(FIX, "minipe.exe")
    dst2 = os.path.join(FIX, "evil_secnames.exe")
    d2 = open(src2, "rb").read()
    assert d2.count(b".text\x00") == 1, "注入串必须唯一出现"
    d2 = d2.replace(b".text\x00\x00\x00", b"<script\x00")
    open(dst2, "wb").write(d2)
    outs.append(dst2)
    for p in outs:
        print("%s  sha256=%s  %d bytes" % (
            os.path.basename(p), hashlib.sha256(open(p, "rb").read()).hexdigest(),
            os.path.getsize(p)))
    return outs


if __name__ == "__main__":
    make()
