"""Reference readings for frames decoded by the JT/T 1078 draft signalling table.

These observations are derived only from the fields already produced by the
1078 draft signalling decoder (:mod:`msgcheck.jt1078.signaling`).  Every
observation is marked ``authority="reference"`` / ``certainty="candidate"``
and carries the explicit draft qualifier; it never replaces core 808
semantics and never claims formal standard conformance.
"""
from __future__ import annotations

from ..jt1078 import signaling as _sig
from ..report import spaced_hex
from .model import Event, Observation

QUALIFIER = "按 1078 报批稿参考语义（非正式标准符合性）"

# (message_id, field name) -> enum label table, taken from the signalling module
# so the readable label can never drift from the decoder's own definitions.
_ENUMS: dict[tuple[int, str], dict[int, str]] = {
    (0x1003, "输入音频采样率"): _sig._SAMPLE_RATES,
    (0x1003, "输入音频采样位数"): _sig._SAMPLE_BITS,
    (0x1003, "是否支持音频输出"): _sig._AUDIO_OUTPUT,
    (0x9101, "数据类型"): _sig._REALTIME_DATA_TYPES,
    (0x9101, "码流类型"): _sig._STREAM_TYPES_MAIN_SUB,
    (0x9102, "控制指令"): _sig._REALTIME_CONTROLS,
    (0x9102, "关闭音视频类型"): _sig._REALTIME_CLOSE_TYPES,
    (0x9102, "切换码流类型"): _sig._STREAM_TYPES_MAIN_SUB,
    (0x9205, "音视频资源类型"): _sig._QUERY_RESOURCE_TYPES,
    (0x9205, "码流类型"): _sig._QUERY_STREAM_TYPES,
    (0x9205, "存储器类型"): _sig._QUERY_STORAGE_TYPES,
    (0x9201, "音视频类型"): _sig._PLAYBACK_AV_TYPES,
    (0x9201, "码流类型"): _sig._PLAYBACK_STREAM_TYPES,
    (0x9201, "存储器类型"): _sig._PLAYBACK_STORAGE_TYPES,
    (0x9201, "回放方式"): _sig._PLAYBACK_MODES,
    (0x9201, "快进或快退倍数"): _sig._PLAYBACK_SPEEDS,
    (0x9202, "回放控制"): _sig._PLAYBACK_CONTROLS,
    (0x9202, "快进或快退倍数"): _sig._PLAYBACK_SPEEDS,
    (0x9206, "音视频资源类型"): _sig._FTP_RESOURCE_TYPES,
    (0x9206, "码流类型"): _sig._FTP_STREAM_TYPES,
    (0x9206, "存储位置"): _sig._FTP_STORAGE_TYPES,
    (0x1206, "结果"): _sig._FTP_RESULTS,
    (0x9207, "上传控制"): _sig._FTP_CONTROLS,
    (0x9301, "方向"): _sig._PTZ_DIRECTIONS,
    (0x9302, "焦距调整方向"): _sig._PTZ_FOCUS,
    (0x9303, "光圈调整方式"): _sig._PTZ_APERTURE,
    (0x9304, "启停标识"): _sig._PTZ_START_STOP,
    (0x9305, "启停标识"): _sig._PTZ_START_STOP,
    (0x9306, "变倍控制"): _sig._PTZ_ZOOM,
}

_CODEC_FIELDS = {
    (0x1003, "输入音频编码方式"),
    (0x1003, "视频编码方式"),
}

# Short display prefixes for key readings (long official names stay in label).
_SHORT = {
    "服务器IP地址": "服务器 IP",
    "服务器视频通道监听端口号（TCP）": "TCP 端口",
    "服务器视频通道监听端口号（UDP）": "UDP 端口",
    "服务器音视频通道监听端口号（TCP）": "TCP 端口",
    "服务器音视频通道监听端口号（UDP）": "UDP 端口",
    "逻辑通道号": "通道号",
    "音视频通道号": "通道号",
}


def _display(mid: int, field) -> tuple[str, str]:
    """Return (display, value_type) for one decoded draft-signalling field."""
    value = field.value
    short = _SHORT.get(field.name, field.name)
    if isinstance(value, bool):
        return f"{short} {int(value)}", "bool"
    if isinstance(value, int):
        table = _ENUMS.get((mid, field.name))
        if table is not None and value in table:
            return f"{short} {value}（{table[value]}）", "enum"
        if (mid, field.name) in _CODEC_FIELDS:
            entry = _sig._PT_TABLE.get(value)
            if entry is not None:
                return f"{short} {value}（{entry[0]} {entry[1]}）", "enum"
        return f"{short} {value}", "quantity"
    if isinstance(value, str):
        if field.name in _SHORT:
            return f"{short} {value}", "text"
        return value, "text"
    if value is None:
        return spaced_hex(field.raw), "bytes"
    return str(value), "text"


def _field_ref(frame, offset: int | None, length: int):
    from .model import EvidenceRef
    if offset is None:
        return None
    return EvidenceRef(
        "field", f"frame:{frame.metadata.get('report_index', 0)}:decoded:{offset}:{offset + length}",
        f"解码后帧内 @0x{offset:04X}，{length}字节")


def _raw_ref(frame, start: int, end: int):
    from .model import EvidenceRef
    from ..framing.jt808 import unescape
    wire_start, wire_end = start, end
    if frame.protocol == "jt808" and frame.raw[:1] == b"\x7e":
        _decoded, wire_map, err = unescape(frame.raw[1:-1])
        if err is None and end > start and end - 1 < len(wire_map):
            wire_start = wire_map[start]
            wire_end = wire_map[end - 1] + 1
    return EvidenceRef(
        "raw_span", f"frame:{frame.metadata.get('report_index', 0)}:wire:{wire_start}:{wire_end}",
        f"原始线上帧内字节 [{wire_start},{wire_end})")


def decode_reference_signal(event: Event, frame) -> int:
    """Populate ``event.observations`` from decoded 1078 draft signal fields.

    Only top-level body fields (offset >= header_len) without children are
    promoted; nested records stay available in the field-detail tab.  Returns
    the number of observations added.
    """
    mid = event.message_id
    if mid is None:
        return 0
    header_len = int(frame.metadata.get("header_len", 0) or 0)
    added = 0
    for field in frame.fields:
        if field.offset is not None and field.offset < header_len:
            continue
        if field.children:
            continue
        raw = field.raw or b""
        length = len(raw) or (field.length or 0)
        display, value_type = _display(mid, field)
        refs = []
        if field.offset is not None and length > 0:
            refs.append(_field_ref(frame, field.offset, length))
            refs.append(_raw_ref(frame, field.offset, field.offset + length))
        oid = f"{event.id}:obs:{len(event.observations)}"
        event.observations.append(Observation(
            id=oid, event_id=event.id,
            path=f"reference.1078.{mid:04x}.{added}",
            label=field.name, display=display,
            raw_value=field.value, raw_hex=spaced_hex(raw),
            value=field.value, value_type=value_type,
            qualifier=QUALIFIER, authority="reference", certainty="candidate",
            prominent=("长度" not in field.name),
            group="readings", refs=[r for r in refs if r is not None],
            extra={"reference_profile": "jt1078-signal",
                   "message_id": f"0x{mid:04X}", "field_offset": field.offset},
        ))
        added += 1
    return added
