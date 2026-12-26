"""JT/T 808 data-collection, passthrough, compression and RSA bodies.

Family owner: schema-data.  The same message IDs are registered for both
JT/T 808-2013 and JT/T 808-2019 (each version is a separate ``Schema`` in
``SCHEMAS``):

* 0x8700 行驶记录数据采集命令 / 0x0700 行驶记录数据上传 /
  0x8701 行驶记录参数下传命令
* 0x0701 电子运单上报
* 0x0702 驾驶员身份信息采集上报 (2013 and 2019 layouts differ)
* 0x8702 上报驾驶员身份信息请求
* 0x0705 CAN总线数据上传
* 0x8900 数据下行透传 / 0x0900 数据上行透传
* 0x0901 数据压缩上报
* 0x8A00 平台RSA公钥 / 0x0A00 终端RSA公钥

0x0704 定位数据批量上传 belongs to the location family and is deliberately
not registered here.

Source notes (checked against the rendered standard pages)
-----------------------------------------------------------
* 8700 / 0700 / 8701 -- 2013 tables 71-73, 2019 tables 62-64.  Only the
  outer command word (and, for 0700, the WORD answer serial) is decoded.
  The GB/T 19056 data block is opaque: its layout is defined by GB/T 19056,
  not by 808, so it is kept as one raw field plus an informational
  OPAQUE_PAYLOAD remark.  Only 8700 explicitly says the data block 可为空.
  0700 / 8701 do not say so, but GB/T 19056 lets the data-block length be
  0 (empty data/parameter block for some command words); because the inner
  command word is opaque here, an empty block is preserved as an empty raw
  field and is never rejected.  No error and no partial verdict comes from
  an opaque block.
* 0701 -- 2013 table 74, 2019 table 65.  DWORD length + that many opaque
  bytes.  The declared length is authoritative: if it exceeds the available
  bytes the reader raises BODY_TRUNCATED; if it is shorter, the excess is
  left as an unattributed trailing raw field with
  BODY_UNEXPECTED_TRAILING_BYTES (partial).  The inner 电子运单数据包 format
  is not defined by 808 and is never parsed here.
* 0702 -- 2013 table 75, 2019 table 66.  Status + BCD[6] time.  Only status
  0x01 continues to IC-card result; only result 0x00 continues to name
  length n + GBK name + fixed 20-byte 从业资格证编码 + issuer length m +
  GBK issuer + BCD[4] 证件有效期.  2019 appends 驾驶员身份证号, a STRING of
  exactly 20 bytes padded with 0x00; 2013 ends at 证件有效期.  Status 0x02
  stops after the time.  Unknown status/result keep the original value,
  raise UNKNOWN_ENUM and guess no further fields; any following bytes are
  left to r.full() (raw tail + trailing-bytes warning, partial).  Bytes
  after a branch that does not define them are treated the same way.
* 8702 -- empty body in both versions (2013 8.47, 2019 8.46).  Extra bytes
  are handled by r.full() as an unattributed raw tail (partial).
* 0705 -- 2013 tables 78/79, 2019 tables 69/70.  WORD count, BCD[5] receive
  time, then count * 12-byte items.  2013 table 78 prints the item start
  byte as 8, which conflicts with the same table's BCD[5]@2 (bytes 2..6);
  2019 table 69 corrects it to 7.  Items are contiguous 12-byte records
  starting at offset 7.  The 2013 decoder reports SOURCE_ERRATUM for this
  uniquely recoverable erratum; the 2019 table is clean and carries no such
  warning.  CAN ID (DWORD) bits: bit31 channel (0 CAN1, 1 CAN2), bit30
  frame type (0 standard, 1 extended), bit29 acquisition (0 raw, 1 interval
  average), bits 28..0 bus ID.  A count of 0 violates ">0" and is reported
  as an UNKNOWN_ENUM warning with the original value kept; missing items
  raise BODY_TRUNCATED and excess bytes go through r.full().
* 8900 / 0900 -- 2013 tables 91-93, 2019 tables 82-84.  BYTE passthrough
  type + opaque content.  Types: 0x00 GNSS detailed location, 0x0B road
  transport IC-card info (upload message 64 bytes, downlink message 24
  bytes; 30 s timeout, no retransmit), 0x41 serial port 1, 0x42 serial
  port 2, 0xF0-0xFF user-defined.  Both versions print the same type set
  (2019 tables 83/84 restate the 2013 table 93 definitions).  An unknown
  type raises UNKNOWN_ENUM, keeps the raw value and still preserves all
  content bytes; the body stays full.  For 0x0B the direction-specific
  64/24-byte norm is recorded in the note and info text only; because the
  content is opaque, a length mismatch is never an error or warning.
* 0901 -- 2013 table 94, 2019 table 85.  DWORD compressed length + GZIP
  payload.  The tool does not decompress the payload and does not validate
  GZIP bytes; only the declared length is enforced, with the same
  truncation/trailing rules as 0701.  The payload is raw plus an
  OPAQUE_PAYLOAD info diagnostic.
* 8A00 / 0A00 -- 2013 tables 95/96, 2019 tables 86/87.  Fixed 132 bytes:
  e DWORD at 0, n BYTE[128] at 4.  n is displayed as a 0x-prefixed
  hexadecimal big integer of the complete 128 bytes (leading 0x00 kept).
  Short input fails in the reader with BODY_TRUNCATED; extra bytes are the
  shared trailing raw field (partial).

Value policy: structural problems (missing bytes, malformed BCD, extra
trailing bytes) use the shared reader rules.  Unknown enumerations and
values outside a stated ">0" range are UNKNOWN_ENUM warnings with the
original value kept; they never by themselves make a body partial.
"""
from __future__ import annotations

from ...diagnostics import OPAQUE_PAYLOAD, SOURCE_ERRATUM, UNKNOWN_ENUM
from ...readers import BodyCursor
from ...report import BodyResult
from ._base import Schema


# ---------------------------------------------------------------- helpers
def _opaque_info(r: BodyCursor, payload: bytes, start: int, what: str) -> None:
    """Informational remark for an opaque raw payload (never an error)."""
    r.info(
        OPAQUE_PAYLOAD,
        f"{what} {len(payload)} 字节按不透明原始字节保留，"
        "不解析内部格式（非错误）",
        start, start + len(payload),
    )


_GBT19056_OPAQUE_NOTE = (
    "OPAQUE_PAYLOAD：数据块内容格式见 GB/T 19056，本工具仅保留原始字节，"
    "不解析内部字段（非错误）"
)


# ------------------------------------- 0x8700 / 0x0700 / 0x8701 (GB/T 19056)
def _gbt19056_block(r: BodyCursor, *, empty_note: str) -> None:
    """Consume the GB/T 19056 data block as opaque raw bytes.

    An empty block is kept as an explicit zero-length raw field with a note
    explaining whether 808 itself says "可为空"; a non-empty block gets the
    OPAQUE_PAYLOAD info diagnostic.  Neither is an error.
    """
    if r.remaining == 0:
        r.raw(0, "数据块", note=empty_note)
        return
    start = r.offset
    raw = r.rest("数据块", note=_GBT19056_OPAQUE_NOTE)
    _opaque_info(r, raw, start, "GB/T 19056 数据块")


def _decode_8700(r: BodyCursor) -> BodyResult:
    """0x8700 行驶记录数据采集命令：命令字 BYTE + 数据块（可为空）。"""
    r.u8("命令字", note="BYTE；命令字列表见 GB/T 19056 中相关要求（本工具不解析取值）")
    _gbt19056_block(
        r,
        empty_note=(
            "空数据块：原文明确数据块可为空（2013 表71 / 2019 表62）；"
            "GB/T 19056 数据块内容不在本工具解析范围，空块按原文保留、不判错"
        ),
    )
    return r.full()


def _decode_0700(r: BodyCursor) -> BodyResult:
    """0x0700 行驶记录数据上传：应答流水号 WORD + 命令字 BYTE + 数据块。"""
    r.u16("应答流水号", note="WORD；对应的行驶记录数据采集命令（0x8700）消息的流水号")
    r.u8(
        "命令字",
        note="BYTE；对应平台发出的命令字，列表见 GB/T 19056 中相关要求（本工具不解析取值）",
    )
    _gbt19056_block(
        r,
        empty_note=(
            "空数据块：原文（2013 表72 / 2019 表63）仅述数据块内容见 GB/T 19056，"
            "未明写可为空；GB/T 19056 数据块长度可为 0"
            "（表示数据块为空），且内部格式不在本工具解析范围，"
            "空块原样保留、不判错"
        ),
    )
    return r.full()


def _decode_8701(r: BodyCursor) -> BodyResult:
    """0x8701 行驶记录参数下传命令：命令字 BYTE + 参数数据块。"""
    r.u8("命令字", note="BYTE；命令字列表见 GB/T 19056 中相关要求（本工具不解析取值）")
    _gbt19056_block(
        r,
        empty_note=(
            "空参数块：原文（2013 表73 / 2019 表64）仅述数据块内容见 GB/T 19056，"
            "未明写可为空；GB/T 19056 数据块长度可为 0"
            "（表示参数为空），且内部格式不在本工具解析范围，"
            "空块原样保留、不判错"
        ),
    )
    return r.full()


# ------------------------------------------------------- 0x0701 / 0x0901
def _length_prefixed_opaque(
    r: BodyCursor, *, length_name: str, content_name: str,
    length_note: str, content_note: str, info_what: str,
) -> tuple[int, bytes]:
    """DWORD declared length + that many opaque bytes.

    Too long -> r.raw raises BODY_TRUNCATED at the reader.  Too short ->
    the declared bytes are the content and the excess stays for r.full()
    (raw tail + BODY_UNEXPECTED_TRAILING_BYTES, partial).
    """
    declared = r.u32(length_name, note=length_note)
    content = r.raw(declared, content_name, note=content_note)
    start = r.last().offset
    r.info(
        OPAQUE_PAYLOAD,
        f"{info_what}：声明长度 {declared} 字节，按原始字节保留 {len(content)} 字节，"
        "不解析内部格式（非错误）",
        start, start + len(content),
    )
    return declared, content


def _decode_0701(r: BodyCursor) -> BodyResult:
    """0x0701 电子运单上报：DWORD 电子运单长度 + 电子运单内容（不透明）。"""
    _length_prefixed_opaque(
        r,
        length_name="电子运单长度",
        content_name="电子运单内容",
        length_note="DWORD；电子运单内容的字节数（声明值），据此切分并校验声明长度与可用字节是否一致",
        content_note=(
            "OPAQUE_PAYLOAD：电子运单数据包；内层格式不在 JT/T 808 本表定义，"
            "仅按声明长度保留原始字节，不解析内部字段（非错误）"
        ),
        info_what="电子运单内容",
    )
    return r.full()


def _decode_0901(r: BodyCursor) -> BodyResult:
    """0x0901 数据压缩上报：DWORD 压缩消息长度 + GZIP 压缩消息体（不解压）。"""
    _length_prefixed_opaque(
        r,
        length_name="压缩消息长度",
        content_name="压缩消息体",
        length_note="DWORD；压缩消息体的字节数（声明值），据此切分并校验声明长度与可用字节是否一致",
        content_note=(
            "OPAQUE_PAYLOAD：GZIP 压缩后的消息体；本工具不解压、不校验 GZIP 内容，"
            "仅按声明长度保留原始字节（非错误）"
        ),
        info_what="压缩消息体（GZIP，未解压）",
    )
    return r.full()


# ---------------------------------------------------------------- 0x8702
def _decode_8702(r: BodyCursor) -> BodyResult:
    """0x8702 上报驾驶员身份信息请求：空消息体（两版相同）。"""
    return r.full()


# ---------------------------------------------------------------- 0x0702
def _decode_0702(r: BodyCursor, *, with_id_number: bool) -> BodyResult:
    """0x0702 驾驶员身份信息采集上报 (2013 table 75 / 2019 table 66)."""
    status_off = r.offset
    status = r.u8(
        "状态",
        note="BYTE；0x01：从业资格证 IC 卡插入（驾驶员上班）；"
             "0x02：从业资格证 IC 卡拔出（驾驶员下班）",
    )
    if status == 0x02:
        r.note_last("本消息为 IC 卡拔出状态：仅解析状态与时间，其后字段仅在状态为 0x01 时有效")
        r.bcd(6, "时间", note="BCD[6]；插卡/拔卡时间，YY-MM-DD-hh-mm-ss（12 位十进制数字）")
        return r.full()
    if status != 0x01:
        r.note_last(
            f"实际值 0x{status:02X} 不在原文定义（0x01 插入 / 0x02 拔出）中，"
            "保留原值，不猜测后续字段"
        )
        r.warn(
            UNKNOWN_ENUM,
            f"状态=0x{status:02X} 不在原文定义（0x01 插入 / 0x02 拔出）中；"
            "保留原值，后续字节不按已知分支猜测，交由尾部规则处理",
            status_off, status_off + 1,
        )
        return r.full()
    r.note_last("本消息为 IC 卡插入状态：以下字段仅在状态为 0x01 时有效并做填充")
    r.bcd(6, "时间", note="BCD[6]；插卡/拔卡时间，YY-MM-DD-hh-mm-ss（12 位十进制数字）")
    result_off = r.offset
    result = r.u8(
        "IC卡读取结果",
        note="BYTE；0x00：IC 卡读卡成功；0x01：读卡失败（卡片密钥认证未通过）；"
             "0x02：读卡失败（卡片已被锁定）；0x03：读卡失败（卡片被拔出）；"
             "0x04：读卡失败（数据校验错误）；以下字段仅在 IC 卡读取结果等于 0x00 时有效",
    )
    if result != 0x00:
        if result in (0x01, 0x02, 0x03, 0x04):
            r.note_last(
                "读卡失败：以下驾驶员身份信息字段仅在 IC 卡读取结果等于 0x00 时有效，"
                "本分支不解析"
            )
        else:
            r.note_last(
                f"实际值 0x{result:02X} 不在原文定义（0x00–0x04）中，保留原值，不猜测后续字段"
            )
            r.warn(
                UNKNOWN_ENUM,
                f"IC卡读取结果=0x{result:02X} 不在原文定义（0x00 成功；0x01–0x04 失败原因）中；"
                "保留原值，后续字节不按成功分支猜测，交由尾部规则处理",
                result_off, result_off + 1,
            )
        return r.full()
    r.note_last("读卡成功：继续解析以下驾驶员身份信息字段")
    n = r.u8("驾驶员姓名长度", note="BYTE；n，驾驶员姓名占用的字节数")
    r.string(
        n, "驾驶员姓名", encoding="gbk", trim_nul=True,
        note=f"STRING；n={n} 字节，GBK 编码的驾驶员姓名",
    )
    r.string(
        20, "从业资格证编码", encoding="gbk", trim_nul=True,
        note="STRING；定长 20 字节，不足补 0x00，按 GBK 解码并去除尾部 0x00 填充"
             "（原始 20 字节完整保留）",
    )
    m = r.u8("发证机构名称长度", note="BYTE；m，发证机构名称占用的字节数")
    r.string(
        m, "发证机构名称", encoding="gbk", trim_nul=True,
        note=f"STRING；m={m} 字节，GBK 编码的从业资格证发证机构名称",
    )
    r.bcd(4, "证件有效期", note="BCD[4]；YYYYMMDD（8 位十进制数字）")
    if with_id_number:
        r.string(
            20, "驾驶员身份证号", encoding="gbk", trim_nul=True,
            note="STRING；2019 新增字段，定长 20 字节，不足补 0x00，按 GBK 解码并去除"
                 "尾部 0x00 填充（原始 20 字节完整保留）",
        )
    return r.full()


def _decode_0702_2013(r: BodyCursor) -> BodyResult:
    return _decode_0702(r, with_id_number=False)


def _decode_0702_2019(r: BodyCursor) -> BodyResult:
    return _decode_0702(r, with_id_number=True)


# ---------------------------------------------------------------- 0x0705
_CAN_CHANNEL = {0: "CAN1", 1: "CAN2"}
_CAN_FRAME = {0: "标准帧", 1: "扩展帧"}
_CAN_ACQUISITION = {0: "原始数据", 1: "采集区间的平均值"}

_ERRATUM_0705_2013 = (
    "2013 表78 将 CAN 总线数据项起始字节列为 8，与同表 CAN 总线数据接收时间 "
    "BCD[5]@2（占字节 2–6）冲突；2019 表69 已改为 @7。按唯一自洽的连续布局："
    "首项自 @7 起、每项 12 字节（CAN ID DWORD + CAN DATA BYTE[8]）"
)


def _decode_0705(r: BodyCursor, *, erratum_2013: bool) -> BodyResult:
    """0x0705 CAN总线数据上传 (2013 tables 78/79, 2019 tables 69/70)."""
    count_off = r.offset
    count = r.u16(
        "数据项个数",
        note="WORD；包含的 CAN 总线数据项个数，原文要求值大于 0",
    )
    if count == 0:
        r.note_last("原文要求 >0，实际为 0，保留原值")
        r.warn(
            UNKNOWN_ENUM,
            "数据项个数=0 不满足原文“值大于 0”的要求，保留原值；"
            "按 0 项继续，后续字节交由尾部规则处理",
            count_off, count_off + 2,
        )
    r.bcd(
        5, "CAN总线数据接收时间",
        note="BCD[5]；第 1 条 CAN 总线数据的接收时间，hh-mm-ss-msms"
             "（10 位十进制数字：时2+分2+秒2+毫秒4）",
    )
    items_off = r.offset
    if erratum_2013:
        span_end = items_off + min(count * 12, r.remaining)
        r.warn(SOURCE_ERRATUM, _ERRATUM_0705_2013, items_off, span_end)
    for index in range(1, count + 1):
        item_off = r.offset
        item_raw = r.raw(
            12, f"CAN总线数据项[{index}]",
            note=f"第 {index} 条（共 {count} 条）；每项 12 字节："
                 "CAN ID（DWORD，4 字节）+ CAN DATA（BYTE[8]，8 字节）",
        )
        item = r.last()
        can_id_raw = item_raw[:4]
        data_raw = item_raw[4:12]
        can_id = int.from_bytes(can_id_raw, "big")
        channel_bit = (can_id >> 31) & 0x1
        frame_bit = (can_id >> 30) & 0x1
        acquisition_bit = (can_id >> 29) & 0x1
        bus_id = can_id & 0x1FFFFFFF
        id_field = r.add_child(
            "CAN ID", raw=can_id_raw, value=f"0x{can_id:08X}",
            note="DWORD；bit31 通道号、bit30 帧类型、bit29 数据采集方式、"
                 "bit28–bit0 CAN 总线 ID（原始 4 字节见 raw）",
            offset=item_off, parent=item,
        )
        r.add_child(
            "CAN通道号", value=_CAN_CHANNEL[channel_bit],
            note=f"bit31={channel_bit}：0=CAN1，1=CAN2",
            offset=item_off, parent=id_field,
        )
        r.add_child(
            "帧类型", value=_CAN_FRAME[frame_bit],
            note=f"bit30={frame_bit}：0=标准帧，1=扩展帧",
            offset=item_off, parent=id_field,
        )
        r.add_child(
            "数据采集方式", value=_CAN_ACQUISITION[acquisition_bit],
            note=f"bit29={acquisition_bit}：0=原始数据，1=采集区间的平均值",
            offset=item_off, parent=id_field,
        )
        r.add_child(
            "CAN总线ID", value=f"0x{bus_id:08X}",
            note="bit28–bit0：29 位 CAN 总线 ID",
            offset=item_off, parent=id_field,
        )
        r.add_child(
            "CAN DATA", raw=data_raw,
            note="BYTE[8]；CAN 数据（原始 8 字节）",
            offset=item_off + 4, parent=item,
        )
    return r.full()


def _decode_0705_2013(r: BodyCursor) -> BodyResult:
    return _decode_0705(r, erratum_2013=True)


def _decode_0705_2019(r: BodyCursor) -> BodyResult:
    return _decode_0705(r, erratum_2013=False)


# ------------------------------------------------------- 0x8900 / 0x0900
_PASSTHROUGH_NAMES = {
    0x00: "GNSS模块详细定位数据",
    0x0B: "道路运输证IC卡信息",
    0x41: "串口1透传",
    0x42: "串口2透传",
}
_PASSTHROUGH_CUSTOM = "用户自定义透传"
_PASSTHROUGH_KNOWN_TEXT = (
    "0x00 GNSS模块详细定位数据；0x0B 道路运输证IC卡信息；"
    "0x41 串口1透传；0x42 串口2透传；0xF0–0xFF 用户自定义透传"
)


def _passthrough_label(type_value: int) -> str | None:
    if type_value in _PASSTHROUGH_NAMES:
        return _PASSTHROUGH_NAMES[type_value]
    if 0xF0 <= type_value <= 0xFF:
        return _PASSTHROUGH_CUSTOM
    return None


def _decode_passthrough(r: BodyCursor, *, downlink: bool) -> BodyResult:
    """0x8900 数据下行透传 / 0x0900 数据上行透传 (same layout both versions)."""
    direction = "下行" if downlink else "上行"
    type_off = r.offset
    type_value = r.u8(
        "透传消息类型",
        note="BYTE；透传消息类型定义见 2013 表93 / 2019 表83："
             + _PASSTHROUGH_KNOWN_TEXT,
    )
    label = _passthrough_label(type_value)
    if label is None:
        r.note_last(
            f"实际值 0x{type_value:02X} 不在原文定义的类型表中，保留原值，不猜测内部格式"
        )
        r.warn(
            UNKNOWN_ENUM,
            f"透传消息类型 0x{type_value:02X} 不在原文定义（{_PASSTHROUGH_KNOWN_TEXT}）中；"
            "保留原值，透传消息内容仍按原始字节保留，不猜测内部格式（非错误）",
            type_off, type_off + 1,
        )
        label = f"未知类型 0x{type_value:02X}"
    else:
        r.note_last(f"本消息类型 0x{type_value:02X}：{label}")
    ic_card = type_value == 0x0B
    expected_len = (24 if downlink else 64) if ic_card else None
    if ic_card:
        r.note_last(
            "原文描述：道路运输证 IC 卡信息上传消息为 64Byte、下传消息为 24Byte，"
            f"超时 30s 后不重发；本消息为{direction}，对应规范长度 {expected_len} 字节"
        )
    content_off = r.offset
    raw = r.rest(
        "透传消息内容",
        note=f"OPAQUE_PAYLOAD：{label}的透传消息内容；内层格式由对应规范/厂商定义，"
             "本工具仅保留原始字节，不解析内部字段（非错误）",
    )
    if ic_card:
        relation = "一致" if len(raw) == expected_len else "不一致，仅提示、不判错"
        r.note_last(
            f"本方向规范长度 {expected_len} 字节，实际内容 {len(raw)} 字节（{relation}）；"
            "不透明内容仍原样保留"
        )
    r.info(
        OPAQUE_PAYLOAD,
        f"透传消息内容（{label}，{direction}）{len(raw)} 字节按不透明原始字节保留，"
        "不解析内部格式（非错误）",
        content_off, content_off + len(raw),
    )
    return r.full()


def _decode_8900(r: BodyCursor) -> BodyResult:
    return _decode_passthrough(r, downlink=True)


def _decode_0900(r: BodyCursor) -> BodyResult:
    return _decode_passthrough(r, downlink=False)


# ------------------------------------------------------- 0x8A00 / 0x0A00
def _decode_rsa(r: BodyCursor, *, owner: str) -> BodyResult:
    """Fixed 132-byte RSA public key body: e DWORD + n BYTE[128]."""
    r.u32("e", note=f"DWORD；{owner} RSA 公钥 {{e,n}} 中的 e")
    n_raw = r.raw(
        128, "n",
        note=f"BYTE[128]；{owner} RSA 公钥 {{e,n}} 中的 n，按 128 字节无符号大端整数"
             "展示为十六进制（原始 128 字节全部保留，含前导 0x00）",
    )
    r.last().value = "0x" + n_raw.hex().upper()
    return r.full()


def _decode_8a00(r: BodyCursor) -> BodyResult:
    return _decode_rsa(r, owner="平台")


def _decode_0a00(r: BodyCursor) -> BodyResult:
    return _decode_rsa(r, owner="终端")


# --------------------------------------------------------------- exports
SCHEMAS = [
    # ---- JT/T 808-2013 reference bodies ----
    Schema("2013", 0x8700, "行驶记录数据采集命令", _decode_8700),
    Schema("2013", 0x0700, "行驶记录数据上传", _decode_0700),
    Schema("2013", 0x8701, "行驶记录参数下传命令", _decode_8701),
    Schema("2013", 0x0701, "电子运单上报", _decode_0701),
    Schema("2013", 0x0702, "驾驶员身份信息采集上报", _decode_0702_2013),
    Schema("2013", 0x8702, "上报驾驶员身份信息请求", _decode_8702),
    Schema("2013", 0x0705, "CAN总线数据上传", _decode_0705_2013),
    Schema("2013", 0x8900, "数据下行透传", _decode_8900),
    Schema("2013", 0x0900, "数据上行透传", _decode_0900),
    Schema("2013", 0x0901, "数据压缩上报", _decode_0901),
    Schema("2013", 0x8A00, "平台RSA公钥", _decode_8a00),
    Schema("2013", 0x0A00, "终端RSA公钥", _decode_0a00),
    # ---- JT/T 808-2019 bodies ----
    Schema("2019", 0x8700, "行驶记录数据采集命令", _decode_8700),
    Schema("2019", 0x0700, "行驶记录数据上传", _decode_0700),
    Schema("2019", 0x8701, "行驶记录参数下传命令", _decode_8701),
    Schema("2019", 0x0701, "电子运单上报", _decode_0701),
    Schema("2019", 0x0702, "驾驶员身份信息采集上报", _decode_0702_2019),
    Schema("2019", 0x8702, "上报驾驶员身份信息请求", _decode_8702),
    Schema("2019", 0x0705, "CAN总线数据上传", _decode_0705_2019),
    Schema("2019", 0x8900, "数据下行透传", _decode_8900),
    Schema("2019", 0x0900, "数据上行透传", _decode_0900),
    Schema("2019", 0x0901, "数据压缩上报", _decode_0901),
    Schema("2019", 0x8A00, "平台RSA公钥", _decode_8a00),
    Schema("2019", 0x0A00, "终端RSA公钥", _decode_0a00),
]


def schema_map() -> dict[tuple[str, int], Schema]:
    """Convenience lookup for callers/tests; duplicate keys would be a code error."""
    return {(item.version, item.message_id): item for item in SCHEMAS}


__all__ = ["SCHEMAS", "schema_map"]
