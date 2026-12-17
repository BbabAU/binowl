"""binowl.tail — 容器尾部 blob 判据库（M3.4②，2026-12-14）。

「合法容器尾部藏载荷」判据族三格式（12-11 定案；素材 4 例三例门槛满足）：

  PNG IEND 后   : 火绒 ComfyUI 仿冒站（12-09）——IEND 后附加密文 EXE
  PE 尾 overlay  : 银狐 MuMu 末尾 190B 配置区（11-27）——节表 RAW 之后的追加区
  GGUF 末张量后 : Mir2k RAT（11-30）——运行时只按文件头偏移读数据，尾部不加载

**R77 输出语义（tail=None ≠ 文件干净）**：像素层 stego（IDAT 内，TerminalFix
2026-12-14 快扫）/伪 IDAT（灰鹦 G04，IEND 前合法 chunk）/壳内藏载/聊天模板
投毒均不在本判据内——incompleteness 一等公民字段，黑名单语义永不冒充安全结论。

**诚实降级（R70 区分不了不猜）**：
  - ggml bytes/element 只标定 F32/F16/Q4_0/Q4_1/Q8_0 五型；Q_K 系遇之
    tail=None + limitation 入列（判据表可扩展，扩展时按 R79 双层登记）
  - PE cert 目录只做区间覆盖判定（证书真伪/签名验证超静态判据）
  - PNG chunk 损坏（截断/长度越界/无 IEND）→ tail=None + limitation，不猜

字段表（R1 计数先行，写码前已数）：
  PNG chunk = len(4B BE) + type(4B) + data(len) + crc(4B) = 12+len
  PE 节表项 40B：Name(8)+VSize(4)+VA(4)+RawSize(4)+RawPtr(4)+…（max(ptr+size)
    为 overlay 起点）；DataDirs[4]=SECURITY（va 字段=文件偏移 PE 特例）
  GGUF 头 = magic(4)+version(u32)+tensor_count(u64)+kv_count(u64)=24B；
  KV = key(u64 len+bytes)+type(u32)+value；tensor info = name(str)+n_dims(u32)
  +dims(u64×n)+ggml_type(u32)+offset(u64)；data_start 按 general.alignment
  （默认 32）对齐。

归一化输出（render/main 共用）：{format, container_end, segments:[{start,
length}], known_tail|None, limitations[{code, detail}]}——三格式同形状。
节表读取为本模块自有轻量实现（MP-6 拆卸零残留，不依赖任何非内核模块）。
"""
import struct

MODULE_META = {
    "key": "tail",
    "title": "容器尾部 blob 判据库（PNG IEND 后 / PE overlay / GGUF 末张量后）",
    "since": "2026-12-14",
    "cli_key": "tail",
    "deps": [],
}

INCOMPLETENESS = ("tail=None ≠ 文件干净：像素层 stego（IDAT 内）/伪 IDAT（IEND 前）"
                  "/壳内藏载/聊天模板投毒均不在本判据内（黑名单语义，R77）")

GGUF_MAGIC = b"GGUF"
GGUF_TYPE_SIZE = {  # KV value 定长表；变长 8=string / 9=array 见 _gguf_skip_value
    0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8,
}
GGML_BPE = {  # ggml bytes/element 五型标定（block_bytes, elems_per_block）；Q_K 未标定→降级
    0: (4, 1),   # F32
    1: (2, 1),   # F16
    2: (18, 32),  # Q4_0：fp16 d(2) + 32×4bit(16) = 18B/32elem
    3: (20, 32),  # Q4_1：fp16 d + fp16 m + 16 = 20B/32elem
    7: (34, 32),  # Q8_0：fp16 d + 32×int8 = 34B/32elem
}
DEFAULT_ALIGNMENT = 32


def _limit(code, detail):
    return {"code": code, "detail": detail}


def _seg(start, data_slice):
    return {"start": start, "length": len(data_slice)}


def png_tail(data):
    """PNG IEND 后尾部 blob（chunk 顺序 walk，不搜字节串）。"""
    lims = []
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return {"format": "png", "container_end": None, "segments": None,
                "known_tail": None, "limitations": [_limit("not-png", "PNG 签名缺失")]}
    off = 8
    container_end = None
    while off < len(data):
        if off + 12 > len(data):
            lims.append(_limit("truncated-chunk", "chunk 头越界@0x%x" % off))
            break
        (ln,) = struct.unpack_from(">I", data, off)
        typ = data[off + 4:off + 8]
        end = off + 12 + ln
        if end > len(data):
            lims.append(_limit("chunk-overrun", "%s 长度 %d 越界@0x%x" %
                               (typ.decode(errors="replace"), ln, off)))
            break
        if typ == b"IEND":
            container_end = end
            break
        off = end
    if container_end is None:
        lims.append(_limit("no-iend", "未走到结构化 IEND——尾部语义不可定"))
        return {"format": "png", "container_end": None, "segments": None,
                "known_tail": None, "limitations": lims}
    segs = [_seg(container_end, data[container_end:])] if len(data) > container_end else None
    return {"format": "png", "container_end": container_end, "segments": segs,
            "known_tail": None, "limitations": lims}


def pe_tail(data):
    """PE overlay 检测（节表 RAW 之后追加区；cert 目录=已知合法尾部居民）。

    DataDirs[4]=SECURITY：va 字段为文件偏移（PE 特例非 RVA）、size 为长度。
    overlay 减 cert 区间后非空 → blob 段；全落在 cert 内 → 仅 known_tail。
    """
    lims = []
    if data[:2] != b"MZ":
        return {"format": "pe", "container_end": None, "segments": None,
                "known_tail": None, "limitations": [_limit("not-pe", "MZ 缺失")]}
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e:e + 4] != b"PE\x00\x00":
        return {"format": "pe", "container_end": None, "segments": None,
                "known_tail": None,
                "limitations": [_limit("bad-pe-head", "MZ 但无 PE\\0\\0")]}
    try:
        n_sec = struct.unpack_from("<H", data, e + 6)[0]
        optsz = struct.unpack_from("<H", data, e + 20)[0]
        magic = struct.unpack_from("<H", data, e + 24)[0]
        sec_off = e + 24 + optsz
        sections_end = 0
        for i in range(n_sec):
            raw_size = struct.unpack_from("<I", data, sec_off + i * 40 + 16)[0]
            raw_ptr = struct.unpack_from("<I", data, sec_off + i * 40 + 20)[0]
            if raw_size:
                sections_end = max(sections_end, raw_ptr + raw_size)
        if sections_end == 0:
            lims.append(_limit("zero-raws", "节表全零 RAW——overlay 语义不可定"))
            return {"format": "pe", "container_end": None, "segments": None,
                    "known_tail": None, "limitations": lims}
        dir_off = e + 24 + (112 if magic == 0x20B else 96) + 4 * 8  # DataDirs[4]
        cert_off, cert_size = struct.unpack_from("<II", data, dir_off)
    except (IndexError, struct.error) as ex:
        lims.append(_limit("truncated", "PE 头/节表截断: %s" % ex))
        return {"format": "pe", "container_end": None, "segments": None,
                "known_tail": None, "limitations": lims}
    known_tail, blob_ranges = None, []
    if len(data) > sections_end:
        cert = (cert_off, cert_off + cert_size) if (
            cert_size and cert_off >= sections_end
            and cert_off + cert_size <= len(data)) else None
        s = sections_end
        if cert:
            if cert[0] > s:
                blob_ranges.append((s, cert[0]))
            known_tail = {"kind": "certificate", "start": cert[0],
                          "length": cert[1] - cert[0]}
            s = max(s, cert[1])
        if len(data) > s:
            blob_ranges.append((s, len(data)))
        if known_tail:
            lims.append(_limit("cert-unverified",
                               "cert 区间仅做覆盖判定，内容真伪/签名不验证（超静态判据）"))
    segs = [{"start": st, "length": en - st} for st, en in blob_ranges] or None
    return {"format": "pe", "container_end": sections_end, "segments": segs,
            "known_tail": known_tail, "limitations": lims}


def _gguf_skip_value(data, off, vtype, lims):
    """跳读一个 KV value（返回新 off；8=string 9=array 递归；失败 → None）。"""
    try:
        if vtype == 8:
            (n,) = struct.unpack_from("<Q", data, off)
            return off + 8 + n
        if vtype == 9:
            etype, n = struct.unpack_from("<IQ", data, off)
            off += 12
            for _ in range(n):
                off = _gguf_skip_value(data, off, etype, lims)
                if off is None:
                    return None
            return off
        size = GGUF_TYPE_SIZE.get(vtype)
        if size is None:
            raise ValueError("未知 KV 类型 %d" % vtype)
        return off + size
    except (IndexError, struct.error, ValueError) as ex:
        lims.append(_limit("gguf-kv-truncated", "KV 跳读越界@0x%x: %s" % (off, ex)))
        return None


def gguf_tail(data):
    """GGUF 末张量后尾部 blob（walk 头/KV/tensor infos，按 spec 布局推导）。

    data_start = tensor infos 结束后按 general.alignment 对齐；张量区终点 =
    data_start + max(offset) + size(末张量)。ggml type 未标定（Q_K 系）→
    tail=None + limitation（张量区终点不可定则不猜，防把张量数据误报 blob）。
    """
    lims = []
    if data[:4] != GGUF_MAGIC:
        return {"format": "gguf", "container_end": None, "segments": None,
                "known_tail": None, "limitations": [_limit("not-gguf", "GGUF 魔数缺失")]}
    try:
        version, tensor_count, kv_count = struct.unpack_from("<IQQ", data, 4)
        off = 24
        alignment = DEFAULT_ALIGNMENT
        for _ in range(kv_count):
            (klen,) = struct.unpack_from("<Q", data, off)
            key = data[off + 8:off + 8 + klen]
            off += 8 + klen
            (vtype,) = struct.unpack_from("<I", data, off)
            off += 4
            nxt = _gguf_skip_value(data, off, vtype, lims)
            if nxt is None:
                return {"format": "gguf", "container_end": None, "segments": None,
                        "known_tail": None, "limitations": lims + [
                            _limit("gguf-kv-bad", "KV 区损坏——尾判据降级")]}
            if key == b"general.alignment" and vtype == 4:
                (alignment,) = struct.unpack_from("<I", data, off)
            off = nxt
        last_off, last_size = None, None
        for _ in range(tensor_count):
            (nlen,) = struct.unpack_from("<Q", data, off)
            off += 8 + nlen
            n_dims = struct.unpack_from("<I", data, off)[0]
            off += 4
            dims = struct.unpack_from("<%dQ" % n_dims, data, off) if n_dims else ()
            off += 8 * n_dims
            ggml_type, toff = struct.unpack_from("<IQ", data, off)
            off += 12
            bpe = GGML_BPE.get(ggml_type)
            if bpe is None:
                lims.append(_limit("ggml-type-%d-unknown" % ggml_type,
                                   "ggml type %d bytes/element 未标定（Q_K 系）——张量区终点不可定，不猜" % ggml_type))
                return {"format": "gguf", "container_end": None, "segments": None,
                        "known_tail": None, "limitations": lims}
            if last_off is None or toff > last_off:
                size = 1
                for d in dims:
                    size *= d
                last_off, last_size = toff, (size * bpe[0] + bpe[1] - 1) // bpe[1]
        if last_off is None:
            lims.append(_limit("no-tensor", "无张量——尾部语义不可定"))
            return {"format": "gguf", "container_end": None, "segments": None,
                    "known_tail": None, "limitations": lims}
        tensor_end_off = off  # tensor infos 结束位置（循环推进后的 off）
    except (IndexError, struct.error) as ex:
        lims.append(_limit("gguf-truncated", "GGUF 头/张量表截断: %s" % ex))
        return {"format": "gguf", "container_end": None, "segments": None,
                "known_tail": None, "limitations": lims}
    data_start = (tensor_end_off + alignment - 1) // alignment * alignment
    tensor_end = data_start + last_off + last_size
    if tensor_end > len(data):
        lims.append(_limit("tensor-overrun", "张量声明超文件长（%d > %d）" %
                           (tensor_end, len(data))))
        return {"format": "gguf", "container_end": None, "segments": None,
                "known_tail": None, "limitations": lims}
    segs = [_seg(tensor_end, data[tensor_end:])] if len(data) > tensor_end else None
    return {"format": "gguf", "container_end": tensor_end, "segments": segs,
            "known_tail": None, "limitations": lims}


def detect_tail(data):
    """容器分诊（magic）：PNG / PE / GGUF → 各自判据；其他 → unsupported。"""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return png_tail(data)
    if data[:2] == b"MZ":
        return pe_tail(data)
    if data[:4] == GGUF_MAGIC:
        return gguf_tail(data)
    return {"format": None, "container_end": None, "segments": None,
            "known_tail": None,
            "limitations": [_limit("unsupported", "非 PNG/PE/GGUF 容器")]}


def render(res, data=None):
    """CLI 渲染：blob 段报 start/length/首 16B 十六进制；无 blob 报语义边界。"""
    fmt = res.get("format") or "?"
    out = ["tail: 容器尾部 blob 判据（format=%s，PNG IEND 后 / PE overlay / GGUF 末张量后）" % fmt]
    if res.get("container_end") is not None:
        out.append("container-end: 0x%x" % res["container_end"])
    segs = res.get("segments") or []
    if segs:
        for i, sg in enumerate(segs):
            out.append("tail-blob[%d]: %d bytes at 0x%x" % (i, sg["length"], sg["start"]))
            if data is not None:
                out.append("  sample: %s" % " ".join(
                    "%02x" % b for b in data[sg["start"]:sg["start"] + 16]))
    else:
        out.append("tail-blob: none（IEND/节表 RAW/张量区之后无追加数据）")
    if res.get("known_tail"):
        kt = res["known_tail"]
        out.append("known-tail: %s（%d bytes at 0x%x——已知合法尾部居民，不报 blob）"
                   % (kt["kind"], kt["length"], kt["start"]))
    for l in res.get("limitations") or []:
        out.append("limitation: [%s] %s" % (l["code"], l["detail"]))
    out.append("incompleteness: %s" % INCOMPLETENESS)
    return "\n".join(out) + "\n"


def main(argv=None):
    """`binowl tail <file>`：容器尾部 blob 判据视图（三格式 + magic 分诊）。

    退出码：0 成功 / 2 文件级（不存在、非三格式容器）/ 3 解析级（容器损坏
    截断——含 chunk 越界/IEND 缺失/张量表越界等结构性失败）——R30 语义分层。
    """
    import argparse
    import os
    import sys

    argv = sys.argv[1:] if argv is None else list(argv)
    ap = argparse.ArgumentParser(
        prog="binowl tail",
        description="容器尾部 blob 判据：PNG IEND 后 / PE overlay（cert 合法居民）/ GGUF 末张量后")
    ap.add_argument("file", help="待分析的容器文件（PNG/PE/GGUF）")
    args = ap.parse_args(argv)
    if not os.path.exists(args.file):
        print("binowl: %s: 文件不存在" % args.file, file=sys.stderr)
        return 2
    data = open(args.file, "rb").read()
    if data[:8] != b"\x89PNG\r\n\x1a\n" and data[:2] != b"MZ" and data[:4] != GGUF_MAGIC:
        print("binowl tail: %s: 非三格式容器（PNG/PE/GGUF）" % args.file,
              file=sys.stderr)
        return 2
    try:
        res = detect_tail(data)
        print(render(res, data), end="")
    except (IndexError, struct.error) as e:
        print("binowl: %s: 解析失败(截断/损坏: %s)" % (args.file, e), file=sys.stderr)
        return 3
    # 结构性降级（损坏/无 IEND/张量越界）按解析级失败报——判据拒绝猜测
    if res.get("container_end") is None and res.get("format"):
        return 3
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
