"""Legacy private 7E 01 10 ... 04 7E frame adapter (neutral display).

Wire parsing and XOR checksum semantics are preserved from the original
engine.  The business command-name dictionary, product/model labels and
vendor code symbol are intentionally not included in the sanitized build.
"""
from __future__ import annotations

from ..diagnostics import (
    CHECKSUM_MISMATCH, Diagnostic, ERROR, INFO, LEGACY_GZIP_RAW,
    LEGACY_HEARTBEAT_NO_CHECKSUM, MISSING_DELIMITER, UNKNOWN_STRUCTURE,
    WARNING, error, warning,
)
from ..report import (
    BODY_FULL, BODY_UNSUPPORTED, INTEGRITY_FAIL, INTEGRITY_PASS,
    FrameResult, Field, bytes_hex, spaced_hex,
)


def frame_end_at(data, i):
    """Return end index of a structurally complete legacy wire candidate."""
    n = len(data)
    if n - i < 3 or data[i] != 0x7E:
        return None
    if data[i + 1] == 0x01 and data[i + 2] == 0x05:
        j = data.find(b"\x7e", i + 1)
        return j + 1 if j > i else None
    if n - i < 19 or data[i + 1] != 0x01 or data[i + 2] != 0x10:
        return None
    length = int.from_bytes(data[i + 14:i + 16], "big")
    end = i + 16 + length
    if end + 2 >= n:
        return None
    if data[end + 1] != 0x04 or data[end + 2] != 0x7E:
        return None
    return end + 3


def parse_legacy_frame(frame: bytes) -> dict:
    """Original structured parser for one private frame (neutral labels)."""
    f = frame
    has_head = f[:1] == b"\x7e"
    has_tail = f[-1:] == b"\x7e"
    base = 1 if has_head else 0
    body = f[base:-1] if has_tail else f[base:]
    info = {
        "raw": f, "body": body, "has_head": has_head, "has_tail": has_tail,
        "base": base, "fields": [], "notes": [], "warns": [], "errors": [],
        "ok": False, "kind": "unknown",
    }

    def add(off, size, name, value_hex, extra=""):
        info["fields"].append({"off": off, "size": size, "name": name,
                               "hex": value_hex, "extra": extra})

    if len(body) >= 2 and body[0] == 0x01 and body[1] == 0x05:
        info["kind"] = "heartbeat"
        info["ok"] = None
        add(base, 1, "SOH", "%02X" % body[0], "固定 01")
        add(base + 1, 1, "ENQ", "%02X" % body[1], "固定 05（心跳标识）")
        csq = body[2:-1] if len(body) >= 3 else b""
        add(base + 2, len(csq), "CSQ", csq.hex(" ").upper(),
            "信号质量（%d 字节）" % len(csq) if csq else "（无）")
        if len(body) >= 3:
            add(base + 2 + len(csq), 1, "EOT", "%02X" % body[-1],
                "固定 04" if body[-1] == 0x04 else "≠04")
        if has_tail:
            add(base + len(body), 1, "7E 帧结束", "7E")
        if body[-1:] != b"\x04":
            info["warns"].append("心跳包末尾不是 EOT(04)")
        return info

    if len(body) < 16:
        info["errors"].append(
            "报文太短（%d 字节），不足以解析字段" % len(body))
        info["kind"] = "short"
        return info

    soh, dle = body[0], body[1]
    seq = int.from_bytes(body[2:4], "big")
    dev = body[4]
    dev_id = body[5:9]
    comp = body[9]
    model = body[10]
    cmd = body[11:13]
    length = int.from_bytes(body[13:15], "big")
    info.update(soh=soh, dle=dle, seq=seq, dev=dev, dev_id=dev_id, comp=comp,
                model=model, cmd=cmd, length=length,
                cmd_str="%02X%02X" % (cmd[0], cmd[1]))
    if dle != 0x10:
        info["kind"] = "heartbeat" if dle == 0x05 else "unknown"
    else:
        info["kind"] = "command"
    data_start = 15
    data_end = data_start + length
    payload = body[data_start:min(data_end, len(body))]
    chk_in = body[data_end] if len(body) > data_end else None
    eot = body[data_end + 1] if len(body) > data_end + 1 else None

    if has_head:
        add(0, 1, "7E 帧起始", "7E")
    off = base
    add(off, 1, "SOH", "%02X" % soh, "固定 01" if soh == 0x01 else "≠01")
    off += 1
    add(off, 1, "DLE", "%02X" % dle,
        {0x10: "固定 10（命令/反馈包）", 0x05: "05（心跳包）"}.get(dle, "未知值"))
    off += 1
    add(off, 2, "包序号", body[2:4].hex(" ").upper(), "= %d" % seq)
    off += 2
    add(off, 1, "设备", "%02X" % dev, "'%s' = %s" % (
        chr(dev) if 32 <= dev < 127 else "?",
        {0x54: "Terminal 终端侧", 0x53: "Server 服务器侧"}.get(dev, "未知")))
    off += 1
    add(off, 4, "设备ID", dev_id.hex(" ").upper(), "0x%08X" % int.from_bytes(dev_id, "big"))
    off += 4
    add(off, 1, "压缩标识", "%02X" % comp,
        {0x00: "不压缩", 0x08: "Gzip 压缩"}.get(comp, "未定义值"))
    off += 1
    add(off, 1, "车型", "%02X" % model,
        {0x00: "固定 00（不用）"}.get(model, "未收录的原始枚举值"))
    off += 1
    add(off, 2, "命令字", body[11:13].hex(" ").upper(), "原始命令字 %s" % info["cmd_str"])
    off += 2
    add(off, 2, "数据长度", body[13:15].hex(" ").upper(), "= %d 字节" % length)
    off += 2
    add(off, length, "数据报文内容", "", "")
    off += length
    if chk_in is not None:
        add(off, 1, "校验和", "%02X" % chk_in)
    else:
        add(off, 1, "校验和", "—", "缺失")
    off += 1
    add(off, 1, "EOT", "%02X" % eot if eot is not None else "—",
        "固定 04" if eot == 0x04 else ("缺失（报文可能被截断）" if eot is None else "≠04"))
    if has_tail:
        add(base + len(body), 1, "7E 帧结束", "7E")
    info["payload"] = payload
    info["payload_full_len"] = length
    info["chk_in"] = chk_in
    info["eot"] = eot
    if dle == 0x10:
        calc_end = min(data_end, len(body))
        chk_calc = 0
        for b in body[1:calc_end]:
            chk_calc ^= b
        info["chk_calc"] = chk_calc
        info["chk_range"] = (1, calc_end)
        a1 = a2 = a3 = 0
        for b in body[0:calc_end]:
            a1 ^= b
        for b in (b"\x7e" if has_head else b"") + body[1:calc_end]:
            a2 ^= b
        for b in (b"\x7e" if has_head else b"") + body[0:calc_end]:
            a3 ^= b
        info["alt"] = {"soh": a1, "head": a2, "all": a3}
        if length != len(payload):
            info["errors"].append(
                "数据长度字段声明 %d 字节，实际可用 %d 字节（报文可能被截断）" % (length, len(payload)))
        if eot is None:
            info["errors"].append("缺少 EOT(04) 字节（报文可能被截断）")
        elif eot != 0x04:
            info["errors"].append("EOT 不是 0x04（实际 %02X）" % eot)
        if chk_in is None:
            info["errors"].append("缺少校验和字节")
        else:
            info["ok"] = (chk_calc == chk_in) and not info["errors"]
    if comp == 0x08:
        info["notes"].append("数据区标识为 Gzip 压缩，按原始字节展示，不做解码")
    return info


def _normalized(info: dict, raw: bytes, *, source="", input_index=1,
                wire_start=0) -> FrameResult:
    kind = info["kind"]
    frame = FrameResult(
        raw=raw, decoded=info.get("body", b""), protocol="legacy",
        envelope="legacy", version="legacy-private", schema_profile="core",
        input_index=input_index, source=source, wire_start=wire_start,
        wire_end=wire_start + len(raw),
    )
    if kind == "command":
        frame.message_id = int(info["cmd_str"], 16)
        frame.message_name = "私有格式命令/反馈包"
        frame.direction = {0x54: "终端侧→服务器侧", 0x53: "服务器侧→终端侧"}.get(
            info.get("dev"), "方向未知")
        frame.integrity = INTEGRITY_PASS if info["ok"] else INTEGRITY_FAIL
        frame.body_status = BODY_FULL if frame.integrity == INTEGRITY_PASS else BODY_UNSUPPORTED
    elif kind == "heartbeat":
        frame.message_name = "心跳包"
        frame.integrity = INTEGRITY_PASS
        frame.body_status = BODY_FULL
        frame.add(Diagnostic(LEGACY_HEARTBEAT_NO_CHECKSUM, INFO, "legacy",
                             "心跳包没有校验和字段，无需校验"))
    else:
        frame.message_name = "结构异常"
        frame.integrity = INTEGRITY_FAIL
        frame.body_status = BODY_UNSUPPORTED
    # Convert original field records into the common report model.
    for src in info["fields"]:
        name = src["name"]
        hx = src.get("hex", "")
        try:
            raw_field = bytes.fromhex(hx.replace(" ", "")) if hx and hx != "—" else b""
        except ValueError:
            raw_field = b""
        extra = src.get("extra", "")
        if name == "数据报文内容":
            raw_field = info.get("payload", b"")
            value = None
            if len(raw_field) > 0:
                preview = raw_field[:128].decode("ascii", "replace")
                extra = f"（{len(raw_field)} 字节，原始内容）"
                if len(raw_field) <= 128 and all(32 <= b < 127 for b in raw_field):
                    value = preview
            else:
                extra = "（0 字节）"
        else:
            value = None
        frame.fields.append(Field(name=name, raw=raw_field, value=value,
                                  offset=src["off"],
                                  length=src["size"], note=extra))
    frame.metadata = {
        "kind": kind,
        "legacy_ok": info["ok"],
        "cmd_hex": info.get("cmd_str"),
        "declared_body_length": info.get("length"),
        "actual_payload_length": len(info.get("payload", b"")),
        "checksum_calculated": info.get("chk_calc"),
        "checksum_received": info.get("chk_in"),
        "checksum_alternatives": info.get("alt"),
        "checksum_range_body": info.get("chk_range"),
        "gzip_marked": info.get("comp") == 0x08,
    }
    if info.get("notes"):
        for n in info["notes"]:
            frame.add(Diagnostic(LEGACY_GZIP_RAW, INFO, "legacy", n))
    for w in info.get("warns", []):
        frame.add(Diagnostic("LEGACY_HEARTBEAT_WARNING", WARNING, "legacy", w))
    for e in info.get("errors", []):
        if "校验和" in e and ("缺少" in e):
            code = CHECKSUM_MISMATCH
        elif "校验" in e and "不等" in e:
            code = CHECKSUM_MISMATCH
        else:
            code = UNKNOWN_STRUCTURE
        frame.add(error(code, e, "legacy"))
    if kind == "command" and info.get("chk_in") is not None and info.get("chk_calc") is not None:
        if info["chk_calc"] != info["chk_in"]:
            frame.add(error(CHECKSUM_MISMATCH,
                            f"异或校验计算 {info['chk_calc']:02X} ≠ 帧内 {info['chk_in']:02X}",
                            "legacy"))
            alt = info.get("alt", {})
            for key, label in (("soh", "含 SOH"), ("head", "含帧定界符 7E"),
                               ("all", "含 7E 与 SOH")):
                if info["chk_in"] == alt.get(key):
                    frame.add(Diagnostic(
                        "LEGACY_CHECKSUM_ALTERNATIVE_MATCH", WARNING, "legacy",
                        f"帧内校验值等于“{label}”的替代口径 {alt[key]:02X}，"
                        "发送端可能把不应计入的字节算入了 XOR"))
    if kind == "command":
        if not info.get("has_head"):
            frame.add(warning(MISSING_DELIMITER,
                              "输入未含起始 7E，按帧体解析；线上转义无法验证",
                              "legacy"))
        if not info.get("has_tail"):
            frame.add(warning(MISSING_DELIMITER,
                              "输入未含结束 7E，帧可能被截断", "legacy"))
    if kind == "command":
        frame.summary = (f"{frame.direction} 命令字 {info['cmd_str']} "
                         f"数据区 {info.get('length')} 字节")
    elif kind == "heartbeat":
        frame.summary = "心跳包（SOH+ENQ+CSQ+EOT），无校验和"
    else:
        frame.summary = "结构不符合旧私有帧格式，未通过校验"
    return frame


def _malformed(raw: bytes, *, source, input_index, wire_start) -> FrameResult:
    info = parse_legacy_frame(raw)
    return _normalized(info, raw, source=source, input_index=input_index,
                       wire_start=wire_start)


def scan_legacy(data: bytes, *, source="", start_index=1):
    """Return (frames, noise regions) for explicit legacy input.

    Each valid candidate is consumed.  On failure, only one byte is advanced
    and the next 7E is reconsidered as a possible opening delimiter, so a
    stray/truncated prefix cannot swallow a following valid frame.
    """
    frames: list[FrameResult] = []
    noise: list[tuple[int, int, str]] = []
    n = len(data)
    idx = start_index
    i = 0
    # A bare frame without opening delimiter is an explicitly documented
    # legacy convenience.  It is only considered at the beginning.
    if n >= 2 and data[0] != 0x7E and data[:2] in (b"\x01\x10", b"\x01\x05"):
        body = data
        # Parse the whole remainder as one frame; the parser reports missing
        # leading delimiter / truncation itself.
        frames.append(_malformed(body, source=source, input_index=idx,
                                 wire_start=0))
        return frames, noise
    while i < n:
        if data[i] != 0x7E:
            j = data.find(b"\x7e", i)
            if j < 0:
                j = n
            noise.append((i, j, "定界符前的非帧字节"))
            i = j
            continue
        end = frame_end_at(data, i)
        if end:
            raw = data[i:end]
            info = parse_legacy_frame(raw)
            frames.append(_normalized(info, raw, source=source,
                                      input_index=idx, wire_start=i))
            idx += 1
            i = end
            continue
        j = data.find(b"\x7e", i + 1)
        if j > i:
            # Candidate bounded by the next delimiter.  Report it if it is
            # not just a lone delimiter; then re-examine j as a new opening
            # delimiter (adjacent frames often share that boundary).
            raw = data[i:j + 1]
            if len(raw) > 2:
                frames.append(_malformed(raw, source=source,
                                         input_index=idx, wire_start=i))
                idx += 1
            else:
                noise.append((i, j + 1, "相邻/空的 7E 定界符"))
            i = j
            continue
        # No closing delimiter remains: a truncated candidate if it starts
        # like a legacy frame, otherwise plain noise.
        raw = data[i:]
        if len(raw) >= 3 and raw[:3] in (b"\x7e\x01\x10", b"\x7e\x01\x05"):
            frames.append(_malformed(raw, source=source, input_index=idx,
                                     wire_start=i))
            idx += 1
        else:
            noise.append((i, n, "末尾未闭合且不像旧格式帧的字节"))
        break
    return frames, noise


def looks_like_legacy(inner: bytes) -> bool:
    return inner[:2] in (b"\x01\x10", b"\x01\x05")
