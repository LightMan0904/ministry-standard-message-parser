"""JT/T 808 multimedia and camera message bodies (2013-reference / 2019).

Pure stdlib, field-level decoders built on the shared cursor helpers.  No
network, filesystem, clock or vendor data; every note is derived only from
the supplied standard texts.

Sources (supplied texts)
-----------------------
2013 reference (old header), clauses 8.51-8.60, tables 80-90, pp. 41-44:
    0x0800 表80, 0x0801 表81, 0x8800 表82, 0x8801 表83, 0x0805 表84,
    0x8802 表85, 0x0802 表86/87, 0x8803 表88, 0x8804 表89, 0x8805 表90.
2019 (new header), clauses 8.50-8.59, tables 71-81, pp. 38-42:
    0x0800 表71, 0x0801 表72, 0x8800 表73, 0x8801 表74, 0x0805 表75,
    0x8802 表76, 0x0802 表77/78, 0x8803 表79, 0x8804 表80, 0x8805 表81.

Version differences that actually change decoding
--------------------------------------------------
* 0x0801 事件项编码: 2013 only 0-3; 2019 adds 4 打开车门, 5 关闭车门.
  (0x0800 uses the separate 0-7 event table in both versions, unchanged.)
* 0x8801 分辨率: 2013 only 0x01-0x08; 2019 adds 0x00 最低分辨率 and
  0xFF 最高分辨率.
* 0x8800: 2013 表82 defines the optional tail as BYTE 重传包总数 n at
  offset 4 plus BYTE[2*n] IDs at offset 5.  2019 表73 keeps
  DWORD 多媒体ID, BYTE 重传包总数 and "重传包ID列表" at 5, but prints the
  list's data type as "—" and only says "不超过125项，无该字段则表明已收到
  全部数据包".  The element width is therefore unresolved in 2019; it is
  NOT silently assumed to be 2013's 2-byte ID or guessed as WORD/BYTE.
  Only a 4-byte body (ID alone, no retransmission request) is fully
  decoded for 2019; any longer 2019 body keeps everything from offset 4
  (even the count byte) as raw and ends as PENDING_CONFIRMATION.
* 0x8803 通道ID: 2013 says 0 means all channels of that media type; 2019
  表79 leaves the description blank.  No value is rejected in either.
* 0x0802: 2019 表78 prints "—" as the data type of the item's
  位置信息汇报(0x0200)消息体 field.  Its 28-byte basic body (0x0200 base
  fields, no TLV; hence the 35-byte item) follows 2013 表87's BYTE[28]
  and 2019 表72's BYTE[28]; this is disclosed in the 2019 position note,
  not treated as an unresolved ambiguity.
* 0x0801 多媒体格式编码: 2013 表81 prints "其他保留" for other values;
  2019 表72 lists only 0-4.  Both warn on unknown values and keep them;
  only the 2013 note says "其他取值保留".

Text errata applied (both uniquely recoverable, reported as SOURCE_ERRATUM)
--------------------------------------------------------------------------
* 0x0805: both 2013 表84 and 2019 表75 print the ID-list start as offset 4,
  yet 结果 is BYTE at 2 and ID个数 is WORD at 3 (occupying bytes 3-4).
  The only non-overlapping contiguous layout puts the BYTE[4*n] ID list at
  offset 5; that is what both versions decode, with an info diagnostic.
  The standard is also explicit that the count/list fields are valid only
  when 结果 = 0; for any other result only the first 3 bytes are decoded
  and extra bytes surface through full() as unexpected trailing bytes.

Media payload boundary
----------------------
0x0801 carries 8 header bytes, the complete 28-byte position basic body
(0x0200 base fields only, no optional TLV) at 8..35 and then the multimedia
data packet from 36 to the end.  That packet's inner format is outside
these tables (media codec/container or vendor defined), so it is kept as
opaque raw bytes with a note plus an informational OPAQUE_PAYLOAD remark;
it is never an error.  A body shorter than 36 bytes fails at the reader
with BODY_TRUNCATED.  Large payloads may arrive reassembled from 808
subpackages; this decoder receives the complete body and imposes no size
limit of its own.

Value policy
------------
Every field keeps its original raw bytes.  Unknown enumerations and values
outside a stated range (e.g. 媒体ID = 0 where ">0" is required, camera
channel 0 where ">0" is required, quality outside 1-10) raise a warning
UNKNOWN_ENUM with the decoded value retained; they are never hard
rejected and do not by themselves make a body partial.  Structural
problems only (missing bytes, malformed BCD, extra trailing bytes) use the
shared BODY_TRUNCATED / INVALID_BCD / BODY_UNEXPECTED_TRAILING_BYTES paths.

0x8804 note: the JT/T 1078 draft says it inherits 808 except 8804, but
base 808 (both versions) still defines 0x8804; this module registers it in
core and the engine's 1078 profile keeps the base-808 interpretation
rather than inventing a different one from 1078.
"""
from __future__ import annotations

from ...diagnostics import (
    OPAQUE_PAYLOAD, PENDING_CONFIRMATION, SOURCE_ERRATUM, UNKNOWN_ENUM,
)
from ...readers import BodyCursor, PartialStop
from ...report import Field
from ._base import Schema

# ---------------------------------------------------------------- vocabularies
_MEDIA_TYPE = {0: "图像", 1: "音频", 2: "视频"}
_MEDIA_FORMAT = {0: "JPEG", 1: "TIF", 2: "MP3", 3: "WAV", 4: "WMV"}

# 0x0800 表80 / 表71: event codes 0-7 in both versions; only the wording of
# code 6 differs slightly between the two printings.
_EVENT_0800_2013 = {
    0: "平台下发指令",
    1: "定时动作",
    2: "抢劫报警触发",
    3: "碰撞侧翻报警触发",
    4: "门开拍照",
    5: "门关拍照",
    6: "车门由开变关，时速从＜20公里到超过20公里",
    7: "定距拍照",
}
_EVENT_0800_2019 = {
    0: "平台下发指令",
    1: "定时动作",
    2: "抢劫报警触发",
    3: "碰撞侧翻报警触发",
    4: "门开拍照",
    5: "门关拍照",
    6: "车门由开变关，车速从小于20km到超过20km",
    7: "定距拍照",
}

# 0x0801 表81 (0-3 only) / 表72 (adds 4 打开车门, 5 关闭车门).
_EVENT_0801_2013 = {
    0: "平台下发指令",
    1: "定时动作",
    2: "抢劫报警触发",
    3: "碰撞侧翻报警触发",
}
_EVENT_0801_2019 = {
    0: "平台下发指令",
    1: "定时动作",
    2: "抢劫报警触发",
    3: "碰撞侧翻报警触发",
    4: "打开车门",
    5: "关闭车门",
}

# 0x8802 / 0x0802 / 0x8803: retrieval event codes 0-3 in both versions.
_EVENT_SEARCH = {
    0: "平台下发指令",
    1: "定时动作",
    2: "抢劫报警触发",
    3: "碰撞侧翻报警触发",
}

_SAVE_FLAG = {0: "实时上传", 1: "保存"}
_DELETE_FLAG = {0: "保留", 1: "删除"}
_RECORD_COMMAND = {0: "停止录音", 1: "开始录音"}
_SAMPLE_RATE = {0: "8K", 1: "11K", 2: "23K", 3: "32K"}
_RESULT_0805 = {0: "成功", 1: "失败", 2: "通道不支持"}

_RESOLUTION_COMMON = {
    0x01: "320×240",
    0x02: "640×480",
    0x03: "800×600",
    0x04: "1024×768",
    0x05: "176×144（QCIF）",
    0x06: "352×288（CIF）",
    0x07: "704×288（HALF D1）",
    0x08: "704×576（D1）",
}
_RESOLUTION_2013 = dict(_RESOLUTION_COMMON)
_RESOLUTION_2019 = {
    0x00: "最低分辨率",
    **_RESOLUTION_COMMON,
    0xFF: "最高分辨率",
}

# --------------------------------------------------------------- note helpers
def _join(*parts: str) -> str:
    return "；".join(p for p in parts if p)


def _map_text(mapping: dict[int, str], *, hex_keys: bool = False) -> str:
    if hex_keys:
        return "；".join(f"0x{k:02X}：{v}" for k, v in mapping.items())
    return "；".join(f"{k}：{v}" for k, v in mapping.items())


def _u8_enum(r: BodyCursor, name: str, mapping: dict[int, str], *,
             extra: str = "", hex_keys: bool = False,
             prefix: str = "") -> int:
    """Read one BYTE, annotate its Chinese enum meaning and preserve it.

    Unknown values only raise a warning; decoding continues with the value.
    """
    start = r.offset
    value = r.u8(name)
    text = _map_text(mapping, hex_keys=hex_keys)
    if value in mapping:
        r.note_last(_join(text, extra))
    else:
        shown = f"0x{value:02X}" if hex_keys else str(value)
        r.note_last(_join(f"未知取值 {shown}（原文定义：{text}）", "保留原值", extra))
        r.warn(UNKNOWN_ENUM,
               f"{prefix}{name}={shown} 不在原文定义集合（{text}），保留原值",
               start, start + 1)
    return value


def _u8_range(r: BodyCursor, name: str, lo: int, hi: int,
              definition: str = "", *, prefix: str = "") -> int:
    """Read one BYTE constrained to [lo, hi]; out-of-range is a warning."""
    start = r.offset
    value = r.u8(name)
    if lo <= value <= hi:
        r.note_last(_join(f"原文取值范围 {lo}～{hi}", definition))
    else:
        r.note_last(_join(f"超出原文取值范围 {lo}～{hi}，保留原值", definition))
        r.warn(UNKNOWN_ENUM,
               f"{prefix}{name}={value} 超出原文取值范围 {lo}～{hi}，保留原值",
               start, start + 1)
    return value


def _u8_positive_channel(r: BodyCursor, name: str = "通道ID", *,
                         prefix: str = "") -> int:
    start = r.offset
    value = r.u8(name)
    if value == 0:
        r.note_last("原文要求 >0，实际为 0，保留原值")
        r.warn(UNKNOWN_ENUM,
               f"{prefix}{name}=0 不满足原文“>0”的要求，保留原值",
               start, start + 1)
    else:
        r.note_last("原文要求 >0")
    return value


def _u32_positive(r: BodyCursor, name: str, *, extra: str = "",
                  prefix: str = "") -> int:
    start = r.offset
    value = r.u32(name)
    if value == 0:
        r.note_last(_join("原文要求 >0，实际为 0，保留原值", extra))
        r.warn(UNKNOWN_ENUM,
               f"{prefix}{name}=0 不满足原文“>0”的要求，保留原值",
               start, start + 4)
    else:
        r.note_last(_join("原文要求 >0", extra))
    return value


def _bcd_time(r: BodyCursor, name: str, *, note: str) -> str:
    """Read BCD[6] YY-MM-DD-hh-mm-ss.

    The value stays the 12 decimal digits returned by the shared BCD reader
    (same convention as the other families); the note spells out the
    YY-MM-DD-hh-mm-ss grouping.  Invalid nibbles become INVALID_BCD.
    """
    return r.bcd(6, name, note=note)


def _nested_item(r: BodyCursor, name: str, size: int, note: str,
                 decode_children) -> Field:
    """Keep one fixed-size repeated item as a parent field with child fields.

    The parent's raw bytes are the complete item; child offsets are absolute
    frame offsets (body base + item start + local offset) and child
    diagnostics are merged back into the main cursor.
    """
    raw = r.raw(size, name, note=note)
    parent = r.last()
    sub = BodyCursor(raw, base=parent.offset or 0, ctx=r.ctx)
    decode_children(sub)
    parent.children = list(sub.fields)
    r.diagnostics.extend(sub.diagnostics)
    return parent


# ------------------------------------------------------------------- 0x0800
def _decode_0800(r: BodyCursor, version: str):
    """多媒体事件信息上传: fixed 8 bytes in both versions."""
    _u32_positive(r, "多媒体数据ID")
    _u8_enum(r, "多媒体类型", _MEDIA_TYPE)
    _u8_enum(r, "多媒体格式编码", _MEDIA_FORMAT, extra="其他取值保留")
    events = _EVENT_0800_2019 if version == "2019" else _EVENT_0800_2013
    _u8_enum(r, "事件项编码", events)
    r.u8("通道ID", note="原文未规定取值范围，保留原始字节")
    return r.full()


# ------------------------------------------------------------------- 0x0801
def _decode_0801(r: BodyCursor, version: str):
    """多媒体数据上传: 8-byte header + 28-byte position body + opaque data."""
    _u32_positive(r, "多媒体ID")
    _u8_enum(r, "多媒体类型", _MEDIA_TYPE)
    # 2013 表81 prints "其他保留" for the format row; 2019 表72 lists only
    # 0-4 without that phrase, so the note does not claim a 2019 reservation.
    _u8_enum(r, "多媒体格式编码", _MEDIA_FORMAT,
             extra="其他取值保留" if version == "2013" else "")
    events = _EVENT_0801_2019 if version == "2019" else _EVENT_0801_2013
    _u8_enum(r, "事件项编码", events)
    r.u8("通道ID", note="原文未规定取值范围，保留原始字节")
    r.raw(28, "位置基本信息",
          note="位置信息汇报（0x0200）消息体 BYTE[28]；完整 28 字节，"
               "不含附加 TLV；表示多媒体数据的位置基本信息")
    payload_off = r.offset
    payload = r.rest(
        "多媒体数据包",
        note="不透明原始字节：内容格式由媒体相关规范或厂商定义，"
             "本工具不解析，不算错误",
    )
    if payload:
        message = (f"多媒体数据包 {len(payload)} 字节按不透明原始字节保留，"
                   "不解析内容（非错误）")
    else:
        message = ("多媒体数据包为 0 字节：36 字节固定部分已完整读取，"
                   "未携带媒体内容（非错误）")
    r.info(OPAQUE_PAYLOAD, message, payload_off, payload_off + len(payload))
    return r.full()


# ------------------------------------------------------------------- 0x8800
def _decode_8800(r: BodyCursor, version: str):
    """多媒体数据上传应答.

    2013: ID + optional (BYTE n + BYTE[2*n] IDs) fully decoded.
    2019: only the ID-only 4-byte form is fully decoded; any longer body
    stops at offset 4 because the retransmission-ID element width is not
    specified by 表73 (see module docstring).
    """
    _u32_positive(r, "多媒体ID", extra="如收到全部数据包则没有后续字段")
    if r.at_end:
        return r.full()
    if version == "2019":
        raise PartialStop(
            PENDING_CONFIRMATION,
            "2019 表73 对重传包ID列表只写“不超过125项”且数据类型为“—”，"
            "未规定元素宽度（2013 表82 明确为 BYTE[2*n]）；不静默套用 2013 的"
            " 2 字节宽度，也不猜测为 WORD/BYTE，自消息体内偏移 4（重传包总数）"
            "起原样保留待确认",
        )
    count = r.u8("重传包总数", note="n：需重传的数据包个数")
    raw = r.raw(2 * count, "重传包ID列表",
                note="BYTE[2*n]；每项 2 字节大端无符号整数，表示需重传的分包序号，"
                     "按原文顺序排列")
    r.last().value = [int.from_bytes(raw[i:i + 2], "big")
                      for i in range(0, len(raw), 2)]
    if count == 0:
        r.note_last("n=0，无需重传")
    return r.full()


# ------------------------------------------------------------------- 0x8801
def _decode_8801(r: BodyCursor, version: str):
    """摄像头立即拍摄命令: fixed 12 bytes in both versions."""
    _u8_positive_channel(r, "通道ID")
    command = r.u16("拍摄命令")
    if command == 0:
        r.note_last("0：停止拍摄")
    elif command == 0xFFFF:
        r.note_last("0xFFFF：录像")
    else:
        r.note_last(f"其他取值表示拍照张数：{command} 张")
    r.u16("拍照间隔/录像时间",
          note="单位：秒（s）；0 表示按最小间隔拍照或一直录像")
    _u8_enum(r, "保存标志", _SAVE_FLAG)
    resolutions = _RESOLUTION_2019 if version == "2019" else _RESOLUTION_2013
    _u8_enum(r, "分辨率", resolutions, hex_keys=True,
             extra="终端不支持系统要求的分辨率时取最接近的分辨率拍摄并上传")
    _u8_range(r, "图像/视频质量", 1, 10,
              "1 代表质量损失最小，10 表示压缩比最大")
    _u8_range(r, "亮度", 0, 255)
    _u8_range(r, "对比度", 0, 127)
    _u8_range(r, "饱和度", 0, 127)
    _u8_range(r, "色度", 0, 255)
    return r.full()


# ------------------------------------------------------------------- 0x0805
def _decode_0805(r: BodyCursor, version: str):
    """摄像头立即拍摄命令应答.

    The printed list start (offset 4) overlaps the WORD count at offset 3;
    the uniquely recoverable layout (count at 3..4, BYTE[4*n] list at 5) is
    applied in both versions and disclosed as SOURCE_ERRATUM.
    """
    r.u16("应答流水号", note="对应平台摄像头立即拍摄命令（0x8801）的消息流水号")
    result = _u8_enum(r, "结果", _RESULT_0805,
                      extra="以下字段在结果=0时才有效")
    if result != 0:
        # Only the first three bytes are defined for non-zero results.
        # Any extra bytes are reported by full() as unexpected trailing bytes.
        return r.full()
    count = r.u16("多媒体ID个数", note="n：拍摄成功的多媒体个数")
    list_off = r.offset
    if version == "2019":
        erratum = ("2019 表75 将“ID列表”的起始字节印为 4，与 @3 的 WORD“ID个数”"
                   "（占第 3～4 字节）重叠；按连续布局唯一可还原为 @5（BYTE[4*n]），"
                   "本工具按 @5 解析，计数字段仍按 @3～4 读取")
    else:
        erratum = ("2013 表84 将“多媒体ID列表”的起始字节印为 4，与 @3 的 WORD"
                   "“多媒体ID个数”（占第 3～4 字节）重叠；按连续布局唯一可还原为 @5"
                   "（BYTE[4*n]），本工具按 @5 解析，计数字段仍按 @3～4 读取")
    r.info(SOURCE_ERRATUM, erratum, list_off, list_off + 4 * count)
    raw = r.raw(4 * count, "多媒体ID列表",
                note="BYTE[4*n]；每项 4 字节大端无符号整数，拍摄成功的多媒体ID，"
                     "按原文顺序排列")
    r.last().value = [int.from_bytes(raw[i:i + 4], "big")
                      for i in range(0, len(raw), 4)]
    return r.full()


# ------------------------------------------------------------------- 0x8802
def _decode_8802(r: BodyCursor, version: str):
    """存储多媒体数据检索: fixed 15 bytes; all-zero times mean no time limit."""
    _u8_enum(r, "多媒体类型", _MEDIA_TYPE)
    r.u8("通道ID", note="0 表示检索该媒体类型的所有通道，其余取值按原始字节保留")
    _u8_enum(r, "事件项编码", _EVENT_SEARCH)
    time_note = ("BCD[6]，格式 YY-MM-DD-hh-mm-ss；起始时间与结束时间均为全 0 时"
                 "表示不按时间范围检索（不限）")
    _bcd_time(r, "起始时间", note=time_note)
    _bcd_time(r, "结束时间", note=time_note)
    return r.full()


# ------------------------------------------------------------------- 0x0802
def _decode_retrieval_item(sub: BodyCursor, index: int, version: str):
    prefix = f"检索项[{index}]："
    _u32_positive(sub, "多媒体ID", prefix=prefix)
    _u8_enum(sub, "多媒体类型", _MEDIA_TYPE, prefix=prefix)
    sub.u8("通道ID", note="原文未规定取值范围，保留原始字节")
    _u8_enum(sub, "事件项编码", _EVENT_SEARCH, prefix=prefix)
    if version == "2019":
        position_note = (
            "位置信息汇报（0x0200）消息体 28 字节；2019 表78 该行数据类型栏"
            "印为“—”，按 0x0200 基础消息体 28 字节及 35 字节检索项结构解码；"
            "完整 28 字节，不含附加 TLV；表示拍摄或录制的起始时刻的位置基本信息"
        )
    else:
        position_note = (
            "位置信息汇报（0x0200）消息体 BYTE[28]；完整 28 字节，"
            "不含附加 TLV；表示拍摄或录制的起始时刻的位置基本信息"
        )
    sub.raw(28, "位置基本信息", note=position_note)


def _decode_0802(r: BodyCursor, version: str):
    """存储多媒体数据检索应答: WORD serial + WORD count + count * 35 bytes."""
    r.u16("应答流水号", note="对应的多媒体数据检索消息（0x8802）的流水号")
    total = r.u16("多媒体数据总项数",
                  note="满足检索条件的多媒体数据总项数；其后应跟同数量的 35 字节检索项")
    source = "2019 表77/78" if version == "2019" else "2013 表86/87"
    item_note = (f"多媒体检索项（35 字节，{source}）：多媒体ID 4B＋多媒体类型 1B"
                 "＋通道ID 1B＋事件项编码 1B＋位置基本信息 28B")
    for index in range(1, total + 1):
        _nested_item(r, f"检索项[{index}]", 35, item_note,
                     lambda sub, i=index: _decode_retrieval_item(sub, i,
                                                                  version))
    return r.full()


# ------------------------------------------------------------------- 0x8803
def _decode_8803(r: BodyCursor, version: str):
    """存储多媒体数据上传命令: fixed 16 bytes in both versions."""
    _u8_enum(r, "多媒体类型", _MEDIA_TYPE)
    if version == "2019":
        r.u8("通道ID", note="2019 表79 未注明通道ID取值含义，按原始字节保留")
    else:
        r.u8("通道ID", note="0 表示检索该媒体类型的所有通道，其余取值按原始字节保留")
    _u8_enum(r, "事件项编码", _EVENT_SEARCH)
    time_note = "BCD[6]，格式 YY-MM-DD-hh-mm-ss"
    _bcd_time(r, "起始时间", note=time_note)
    _bcd_time(r, "结束时间", note=time_note)
    _u8_enum(r, "删除标志", _DELETE_FLAG)
    return r.full()


# ------------------------------------------------------------------- 0x8804
def _decode_8804(r: BodyCursor, version: str):
    """录音开始命令: fixed 5 bytes; base-808 semantics in both profiles."""
    _u8_enum(r, "录音命令", _RECORD_COMMAND, hex_keys=True)
    r.u16("录音时间", note="单位：秒（s）；0 表示一直录音")
    _u8_enum(r, "保存标志", _SAVE_FLAG)
    _u8_enum(r, "音频采样率", _SAMPLE_RATE, extra="其他取值保留")
    return r.full()


# ------------------------------------------------------------------- 0x8805
def _decode_8805(r: BodyCursor, version: str):
    """单条存储多媒体数据检索上传命令: fixed 5 bytes in both versions."""
    _u32_positive(r, "多媒体ID")
    _u8_enum(r, "删除标志", _DELETE_FLAG)
    return r.full()


# ---------------------------------------------------------------- registration
def _bind(decoder, version: str):
    """Bind a version-aware decoder to one schema version for registration."""
    def run(r: BodyCursor):
        return decoder(r, version)

    run.__name__ = f"{decoder.__name__}_{version}"
    run.__qualname__ = run.__name__
    return run


SCHEMAS: list[Schema] = [
    Schema("2013", 0x0800, "多媒体事件信息上传", _bind(_decode_0800, "2013")),
    Schema("2019", 0x0800, "多媒体事件信息上传", _bind(_decode_0800, "2019")),
    Schema("2013", 0x0801, "多媒体数据上传", _bind(_decode_0801, "2013")),
    Schema("2019", 0x0801, "多媒体数据上传", _bind(_decode_0801, "2019")),
    Schema("2013", 0x0802, "存储多媒体数据检索应答", _bind(_decode_0802, "2013")),
    Schema("2019", 0x0802, "存储多媒体数据检索应答", _bind(_decode_0802, "2019")),
    Schema("2013", 0x0805, "摄像头立即拍摄命令应答", _bind(_decode_0805, "2013")),
    Schema("2019", 0x0805, "摄像头立即拍摄命令应答", _bind(_decode_0805, "2019")),
    Schema("2013", 0x8800, "多媒体数据上传应答", _bind(_decode_8800, "2013")),
    Schema("2019", 0x8800, "多媒体数据上传应答", _bind(_decode_8800, "2019")),
    Schema("2013", 0x8801, "摄像头立即拍摄命令", _bind(_decode_8801, "2013")),
    Schema("2019", 0x8801, "摄像头立即拍摄命令", _bind(_decode_8801, "2019")),
    Schema("2013", 0x8802, "存储多媒体数据检索", _bind(_decode_8802, "2013")),
    Schema("2019", 0x8802, "存储多媒体数据检索", _bind(_decode_8802, "2019")),
    Schema("2013", 0x8803, "存储多媒体数据上传命令", _bind(_decode_8803, "2013")),
    Schema("2019", 0x8803, "存储多媒体数据上传命令", _bind(_decode_8803, "2019")),
    Schema("2013", 0x8804, "录音开始命令", _bind(_decode_8804, "2013")),
    Schema("2019", 0x8804, "录音开始命令", _bind(_decode_8804, "2019")),
    Schema("2013", 0x8805, "单条存储多媒体数据检索上传命令", _bind(_decode_8805, "2013")),
    Schema("2019", 0x8805, "单条存储多媒体数据检索上传命令", _bind(_decode_8805, "2019")),
]

__all__ = ["SCHEMAS"]
