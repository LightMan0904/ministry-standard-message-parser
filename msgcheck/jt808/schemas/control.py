"""JT/T 808 control / phone / text bodies and the 2013 event & info family.

Registered here (and nowhere else):

* both 2013 and 2019: 0x8300 文本信息下发, 0x8400 电话回拨,
  0x8401 设置电话本, 0x8500 车辆控制, 0x0500 车辆控制应答;
* 2013 only: 0x8301 事件设置, 0x0301 事件报告, 0x8302 提问下发,
  0x0302 提问应答, 0x8303 信息点播菜单设置, 0x0303 信息点播/取消,
  0x8304 信息服务.

JT/T 808-2019 Appendix B still lists the seven 2013 event/question/info
IDs, but chapter 8 no longer specifies their bodies.  No 2019 schema is
invented for them here; the engine reports them as DIRECTORY_ONLY.

Source tables: JT/T 808-2013 8.23-8.34 (tables 37-55) and JT/T 808-2019
8.27-8.31 (tables 37-44).  The 0x0500 position-report body is nested data
whose inner format belongs to the location family; it is preserved whole
(28-byte basic part + any additional TLV bytes), never split at a fixed
length.
"""
from __future__ import annotations

from ...diagnostics import (
    BODY_FIELD_TOO_LONG, BODY_TRUNCATED, OPAQUE_PAYLOAD, PENDING_CONFIRMATION,
    SOURCE_ERRATUM, UNKNOWN_ENUM,
)
from ...readers import BodyCursor, BodyError
from ...report import BodyResult
from ._base import Schema

LOCATION_MIN_BYTES = 28  # 0x0200 basic body: alarm+status+lat+lon+alt+speed+dir+time


def _require_remaining(cursor: BodyCursor, needed: int, what: str) -> None:
    """Require the presence of a trailing variable-length field."""
    if cursor.remaining < needed:
        raise BodyError(
            BODY_TRUNCATED,
            f"{what} 至少需 {needed} 字节，仅剩 {cursor.remaining} 字节",
            cursor.offset, cursor.remaining,
        )


def _warn_offset(cursor: BodyCursor, code: str, message: str,
                 offset: int, length: int) -> None:
    cursor.warn(code, message, offset, offset + length)


def _tail_text(cursor: BodyCursor, name: str, *, max_bytes: int,
               required: bool, gbk_note: str) -> str:
    """Read a GBK string occupying the rest of the body and check its limit.

    All remaining bytes belong to the field; an over-long field is preserved
    verbatim and reported as an error rather than truncated at ``max_bytes``.
    """
    if required:
        _require_remaining(cursor, 1, name)
    start = cursor.offset
    text = cursor.string(cursor.remaining, name, encoding="gbk",
                         trim_nul=True, note=gbk_note)
    raw_len = len(cursor.last().raw)
    if raw_len > max_bytes:
        cursor.note_last(
            f"实际 {raw_len} 字节，超过标准上限 {max_bytes} 字节；"
            "已按原文完整解码并保留全部字节，未截断"
        )
        cursor.error(
            BODY_FIELD_TOO_LONG,
            f"{name} 长度 {raw_len} 字节，超过标准上限 {max_bytes} 字节；"
            "按原文完整保留，未截断",
            start, start + raw_len,
        )
    return text


# --------------------------------------------------------------------------
# 0x8300 文本信息下发
# --------------------------------------------------------------------------

def _text_flag_note_2013(flags: int) -> tuple[str, list[str]]:
    issues: list[str] = []
    parts = ["bit0=1：紧急" if flags & 0x01 else "bit0=0：非紧急"]
    if flags & 0x02:
        issues.append("bit1")
    parts.append("bit1=保留" + ("（置1）" if flags & 0x02 else ""))
    parts.append("bit2=1：终端显示器显示" if flags & 0x04
                 else "bit2=0：终端显示器不显示")
    parts.append("bit3=1：终端 TTS 播读" if flags & 0x08
                 else "bit3=0：终端 TTS 不播读")
    parts.append("bit4=1：广告屏显示" if flags & 0x10
                 else "bit4=0：广告屏不显示")
    parts.append("bit5=1：CAN 故障码信息" if flags & 0x20
                 else "bit5=0：中心导航信息")
    if flags & 0xC0:
        issues.append("bit6-7")
    parts.append("bit6-7=保留" + ("（置1）" if flags & 0xC0 else ""))
    return "；".join(parts), issues


def _decode_8300_2013(cursor: BodyCursor) -> BodyResult:
    flag_off = cursor.offset
    flags = cursor.u8("标志", note="文本信息标志位，含义见表38")
    note, issues = _text_flag_note_2013(flags)
    cursor.note_last(note)
    if issues:
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"文本信息标志保留位非零（{'、'.join(issues)}）：0x{flags:02X}；"
            "按原始值保留，仅按已定义位解释",
            flag_off, 1,
        )
    # Table 37: offset 1, STRING, at most 1024 bytes, GBK.
    _tail_text(cursor, "文本信息", max_bytes=1024, required=True,
               gbk_note="TABLE37：最长为 1024 字节，经 GBK 编码")
    return cursor.full()


_TEXT_KIND_2019 = {0b01: "服务", 0b10: "紧急", 0b11: "通知"}


def _text_flag_note_2019(flags: int) -> tuple[str, list[str]]:
    issues: list[str] = []
    kind = flags & 0x03
    if kind in _TEXT_KIND_2019:
        parts = [f"bit0-1={kind:02b}：{_TEXT_KIND_2019[kind]}"]
    else:
        parts = ["bit0-1=00：原文未定义"]
        issues.append("bit0-1=00")
    parts.append("bit2=1：终端显示器显示" if flags & 0x04
                 else "bit2=0：终端显示器不显示")
    parts.append("bit3=1：终端 TTS 播读" if flags & 0x08
                 else "bit3=0：终端 TTS 不播读")
    if flags & 0x10:
        parts.append("bit4=1：原文未定义（表38 为 —）")
        issues.append("bit4")
    else:
        parts.append("bit4=0：未使用")
    parts.append("bit5=1：CAN 故障码信息" if flags & 0x20
                 else "bit5=0：中心导航信息")
    if flags & 0xC0:
        issues.append("bit6-7")
    parts.append("bit6-7=保留" + ("（置1）" if flags & 0xC0 else ""))
    return "；".join(parts), issues


def _decode_8300_2019(cursor: BodyCursor) -> BodyResult:
    flag_off = cursor.offset
    flags = cursor.u8("标志", note="文本信息标志位，含义见表38（2019）")
    note, issues = _text_flag_note_2019(flags)
    cursor.note_last(note)
    if issues:
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"文本信息标志含未定义/保留位（{'、'.join(issues)}）：0x{flags:02X}；"
            "按原始值保留，仅按已定义位解释",
            flag_off, 1,
        )
    # Table 37 (2019): offset 1, BYTE 文本类型 (1 通知 / 2 服务).
    type_off = cursor.offset
    text_type = cursor.u8("文本类型", note="表37：1：通知；2：服务")
    if text_type == 1:
        cursor.note_last("1：通知")
    elif text_type == 2:
        cursor.note_last("2：服务")
    else:
        cursor.note_last(f"{text_type}：未知文本类型（标准仅定义 1 通知、2 服务）")
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"文本类型为 {text_type}，不在标准定义 1 通知 / 2 服务内；按原始值保留",
            type_off, 1,
        )
    # Offset 2, STRING, at most 1024 bytes, GBK.
    _tail_text(cursor, "文本信息", max_bytes=1024, required=True,
               gbk_note="TABLE37：最长为 1024 字节，经 GBK 编码")
    return cursor.full()


# --------------------------------------------------------------------------
# 0x8400 电话回拨 (same layout in 2013 table 50 and 2019 table 39)
# --------------------------------------------------------------------------

def _decode_8400(cursor: BodyCursor) -> BodyResult:
    flag_off = cursor.offset
    flags = cursor.u8("标志", note="0：普通通话；1：监听")
    if flags == 0:
        cursor.note_last("0：普通通话")
    elif flags == 1:
        cursor.note_last("1：监听")
    else:
        cursor.note_last(f"{flags}：未知标志（标准仅定义 0 普通通话、1 监听）")
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"电话回拨标志为 {flags}，不在标准定义 0/1 内；按原始值保留",
            flag_off, 1,
        )
    # Offset 1, STRING, at most 20 bytes; STRING is decoded as GBK strictly.
    _tail_text(cursor, "电话号码", max_bytes=20, required=True,
               gbk_note="STRING，最长为 20 字节；按 GBK 严格解码（ASCII 数字兼容）")
    return cursor.full()


# --------------------------------------------------------------------------
# 0x8401 设置电话本 (2013 tables 51/52 and 2019 tables 40/41)
# --------------------------------------------------------------------------

_PHONE_SETTING_TYPES = {
    0: "0：删除终端上所有存储的联系人",
    1: "1：更新电话本（删除终端中已有全部联系人并追加消息中的联系人）",
    2: "2：追加电话本",
    3: "3：修改电话本（以联系人为索引）",
}

_CONTACT_FLAGS = {
    1: "1：呼入",
    2: "2：呼出",
    3: "3：呼入/呼出",
}


def _decode_8401(cursor: BodyCursor) -> BodyResult:
    if cursor.ctx.version == "2019":
        # Table 41 prints the description of 联系人长度/联系人 as
        # "n为电话号码长度".  The field types and offsets (2+n length BYTE,
        # 3+n string) only allow the independent length byte reading; attach
        # a non-fatal erratum note instead of silently deviating.
        cursor.info(
            SOURCE_ERRATUM,
            "2019 表41 将“联系人长度/联系人”的描述写为“n为电话号码长度”；"
            "按字段类型与偏移（2+n 联系人长度 BYTE、3+n 联系人 STRING）读取："
            "电话号码长度取 n，联系人长度取该独立 BYTE，属可唯一还原的原文勘误",
            cursor.offset,
        )
    setting_off = cursor.offset
    setting = cursor.u8(
        "设置类型",
        note="0：删除终端上所有存储的联系人；1：更新电话本；"
             "2：追加电话本；3：修改电话本（以联系人为索引）",
    )
    if setting in _PHONE_SETTING_TYPES:
        cursor.note_last(_PHONE_SETTING_TYPES[setting])
    else:
        cursor.note_last(
            f"{setting}：未知设置类型（标准仅定义 0~3）；仍按表中联系人总数/联系人项读取"
        )
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"设置类型为 {setting}，不在标准定义 0~3 内；按原始值保留，"
            "联系人总数与联系人项仍按表40/51结构读取",
            setting_off, 1,
        )
    total = cursor.u8("联系人总数", note="后续联系人项个数")
    cursor.note_last(f"共 {total} 项")
    for index in range(1, total + 1):
        prefix = f"联系人项[{index}]"
        flag_off = cursor.offset
        flag = cursor.u8(f"{prefix} 标志", note="1：呼入；2：呼出；3：呼入/呼出")
        if flag in _CONTACT_FLAGS:
            cursor.note_last(_CONTACT_FLAGS[flag])
        else:
            cursor.note_last(
                f"{flag}：未知联系人标志（标准仅定义 1 呼入、2 呼出、3 呼入/呼出）"
            )
            _warn_offset(
                cursor, UNKNOWN_ENUM,
                f"联系人项[{index}] 标志为 {flag}，不在标准定义 1~3 内；按原始值保留",
                flag_off, 1,
            )
        phone_len = cursor.u8(f"{prefix} 号码长度", note="电话号码字节长度 n")
        cursor.note_last(f"n={phone_len}")
        cursor.string(
            phone_len, f"{prefix} 电话号码", encoding="gbk", trim_nul=True,
            note=f"长度 {phone_len} 字节；STRING，按 GBK 严格解码（ASCII 数字兼容）",
        )
        name_len = cursor.u8(
            f"{prefix} 联系人长度",
            note="联系人字段字节长度（2019 表41 描述沿用 n 的表述，"
                 "按独立长度字节读取）",
        )
        cursor.note_last(f"{name_len} 字节")
        cursor.string(
            name_len, f"{prefix} 联系人", encoding="gbk", trim_nul=True,
            note=f"长度 {name_len} 字节；经 GBK 编码",
        )
    return cursor.full()


# --------------------------------------------------------------------------
# 0x8500 车辆控制
# --------------------------------------------------------------------------

def _decode_8500_2013(cursor: BodyCursor) -> BodyResult:
    # Table 53/54: single BYTE control flag; bit0 0 unlock / 1 lock,
    # bits 1-7 reserved.
    flag_off = cursor.offset
    flags = cursor.u8("控制标志", note="控制指令标志位，含义见表54")
    note = ("bit0=1：车门加锁" if flags & 0x01 else "bit0=0：车门解锁")
    if flags & 0xFE:
        note += f"；bit1-7 保留位非零（0x{flags >> 1:02X}），按原始值保留"
    else:
        note += "；bit1-7=0（保留）"
    cursor.note_last(note)
    if flags & 0xFE:
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"2013 车辆控制标志保留位（bit1-7）非零：0x{flags:02X}；"
            "仅按 bit0 解读车门解锁/加锁，原始值保留",
            flag_off, 1,
        )
    return cursor.full()


def _decode_8500_2019(cursor: BodyCursor) -> BodyResult:
    # Table 42/43: WORD count, then [WORD control type ID + parameters whose
    # length is defined by that ID].  Only ID 0x0001 has a parameter layout
    # in the table: one BYTE.  Reserved / vendor IDs have no length at all,
    # so the first such item stops item-wise decoding and preserves every
    # remaining byte verbatim as partial rather than guessing boundaries.
    count = cursor.u16("控制类型数量", note="后续控制类型项的个数（WORD，大端）")
    cursor.note_last(f"共 {count} 项")
    for index in range(1, count + 1):
        prefix = f"控制类型[{index}]"
        id_off = cursor.offset
        control_id = cursor.u16(
            f"{prefix} 控制类型 ID",
            note="0x0001：车门；0x0002~0x8000：为标准修订预留；"
                 "0xF001~0xFFFF：为厂家自定义控制类型",
        )
        if control_id == 0x0001:
            cursor.note_last("0x0001：车门")
            param_off = cursor.offset
            param = cursor.u8(
                f"{prefix} 控制参数",
                note="控制类型 0x0001（车门）的参数为 BYTE："
                     "0：车门锁闭；1：车门开启",
            )
            if param == 0:
                cursor.note_last("0：车门锁闭")
            elif param == 1:
                cursor.note_last("1：车门开启")
            else:
                cursor.note_last(
                    f"{param}：未知车门参数（标准仅定义 0 车门锁闭、1 车门开启）"
                )
                _warn_offset(
                    cursor, UNKNOWN_ENUM,
                    f"控制类型 0x0001 的车门参数为 {param}，不在标准定义 0/1 内；"
                    "按原始值保留，仍按 1 字节参数继续",
                    param_off, 1,
                )
            continue

        # The ID itself was readable, but parameter size is not derivable.
        if 0x0002 <= control_id <= 0x8000:
            cursor.note_last(
                f"0x{control_id:04X}：标准修订预留；原文未定义控制参数长度"
            )
            return cursor.partial_rest(
                "预留控制类型的参数及后续项（原始字节）",
                PENDING_CONFIRMATION,
                f"控制类型 0x{control_id:04X} 属于 0x0002~0x8000 标准修订预留，"
                f"原文未定义控制参数长度；其后 {cursor.remaining} 字节按原始字节保留，"
                "不再猜测参数边界或后续分项",
                note="标准修订预留，参数长度未定义；原样保留",
            )
        if 0xF001 <= control_id <= 0xFFFF:
            cursor.note_last(
                f"0x{control_id:04X}：厂家自定义控制类型；参数格式/长度由厂商定义，"
                "原文未给出长度"
            )
            raw_name = (
                "厂家自定义控制参数（原始字节）" if index == count
                else "厂家自定义控制参数及后续项（原始字节）"
            )
            return cursor.partial_rest(
                raw_name,
                OPAQUE_PAYLOAD,
                f"控制类型 0x{control_id:04X} 为厂家自定义（0xF001~0xFFFF），"
                f"参数格式与长度原文未定义；其后 {cursor.remaining} 字节按原始字节保留，"
                "不猜测参数边界或后续分项",
                note="厂家自定义参数，内层格式未知；仅保留原始字节",
            )
        cursor.note_last(
            f"0x{control_id:04X}：标准未定义的控制类型 ID；参数长度未知"
        )
        return cursor.partial_rest(
            "未定义控制类型的参数及后续项（原始字节）",
            UNKNOWN_ENUM,
            f"控制类型 0x{control_id:04X} 不在表43 已定义（0x0001）/标准修订预留"
            f"（0x0002~0x8000）/厂家自定义（0xF001~0xFFFF）范围内，参数长度未知；"
            f"其后 {cursor.remaining} 字节按原始字节保留，不猜测参数边界或后续分项",
            note="控制类型 ID 未在原文定义，参数长度未知；原样保留",
        )
    return cursor.full()


# --------------------------------------------------------------------------
# 0x0500 车辆控制应答 (2013 table 55 and 2019 table 44)
# --------------------------------------------------------------------------

def _decode_0500(cursor: BodyCursor) -> BodyResult:
    cursor.u16("应答流水号", note="对应的车辆控制消息的流水号")
    loc_off = cursor.offset
    if cursor.remaining < LOCATION_MIN_BYTES:
        raise BodyError(
            BODY_TRUNCATED,
            "位置信息汇报消息体至少需 28 字节基本字段，"
            f"仅剩 {cursor.remaining} 字节",
            loc_off, cursor.remaining,
        )
    total = cursor.remaining
    extra = total - LOCATION_MIN_BYTES
    if extra:
        note = (
            f"完整位置体：28 字节基本字段 + {extra} 字节附加信息/TLV；"
            "本解码器不展开内层字段，全部原始字节完整保留，不丢 TLV"
        )
    else:
        note = (
            "完整位置体：28 字节基本字段，无附加信息 TLV；"
            "本解码器不展开内层字段，原始字节完整保留"
        )
    cursor.raw(total, "位置信息汇报消息体", note=note)
    return cursor.full()


# --------------------------------------------------------------------------
# 2013-only event / question / on-demand info family (JT/T 808-2013 8.24-8.30)
# --------------------------------------------------------------------------

def _decode_8301_2013(cursor: BodyCursor) -> BodyResult:
    # Tables 39/40.  Prose exceptions matter:
    #   type 0: delete all events; no bytes follow the command byte at all;
    #   type 4: delete specific events; event items carry only their event ID.
    setting_off = cursor.offset
    setting = cursor.u8(
        "设置类型",
        note="0：删除终端现有所有事件（该命令后不带后继字节）；1：更新事件；"
             "2：追加事件；3：修改事件；4：删除特定几项事件（之后事件项中无需带事件内容）",
    )
    if setting == 0:
        cursor.note_last("0：删除终端现有所有事件；按原文该命令后不带后继字节")
        return cursor.full()
    if setting in (1, 2, 3):
        label = {1: "更新事件", 2: "追加事件", 3: "修改事件"}[setting]
        cursor.note_last(f"{setting}：{label}")
    elif setting == 4:
        cursor.note_last(
            "4：删除特定几项事件；事件项仅含事件ID，无需带事件内容/内容长度"
        )
    else:
        cursor.note_last(
            f"{setting}：未知设置类型（标准仅定义 0~4）；后续事件项格式无法确定"
        )
        return cursor.partial_rest(
            "未知设置类型后的原始字节",
            UNKNOWN_ENUM,
            f"设置类型为 {setting}，不在标准定义 0~4 内；保留原值，"
            f"其后 {cursor.remaining} 字节按原始字节保留，不猜测事件项结构",
            note="设置类型未知，事件项无法定界；原样保留",
        )
    total = cursor.u8("设置总数", note="后续事件项个数")
    cursor.note_last(f"共 {total} 项")
    if setting == 4:
        for index in range(1, total + 1):
            cursor.u8(
                f"事件项[{index}] 事件ID",
                note="设置类型 4：删除特定事件项，仅事件ID，无需携带事件内容",
            )
        return cursor.full()
    for index in range(1, total + 1):
        prefix = f"事件项[{index}]"
        cursor.u8(f"{prefix} 事件ID", note="若终端已有同ID的事件，则被覆盖")
        content_len = cursor.u8(
            f"{prefix} 事件内容长度", note="后继事件内容字段字节长度"
        )
        cursor.note_last(f"{content_len} 字节")
        cursor.string(
            content_len, f"{prefix} 事件内容", encoding="gbk", trim_nul=True,
            note="事件内容，经 GBK 编码",
        )
    return cursor.full()


def _decode_0301_2013(cursor: BodyCursor) -> BodyResult:
    # Table 41: event ID only.
    cursor.u8("事件ID", note="事件报告中的事件ID")
    return cursor.full()


def _question_flag_note_2013(flags: int) -> tuple[str, list[str]]:
    issues: list[str] = []
    parts = ["bit0=1：紧急" if flags & 0x01 else "bit0=0：一般"]
    if flags & 0x02:
        issues.append("bit1")
    parts.append("bit1=保留" + ("（置1）" if flags & 0x02 else ""))
    if flags & 0x04:
        issues.append("bit2")
    parts.append("bit2=保留" + ("（置1）" if flags & 0x04 else ""))
    parts.append("bit3=1：终端 TTS 播读" if flags & 0x08
                 else "bit3=0：终端 TTS 不播读")
    parts.append("bit4=1：广告屏显示" if flags & 0x10
                 else "bit4=0：广告屏不显示")
    if flags & 0xE0:
        issues.append("bit5-7")
    parts.append("bit5-7=保留" + ("（置1）" if flags & 0xE0 else ""))
    return "；".join(parts), issues


def _decode_8302_2013(cursor: BodyCursor) -> BodyResult:
    # Tables 42/43/44: flag, question length BYTE, question GBK, then a
    # candidate-answer list with no count: repeated [ID BYTE, length WORD,
    # content GBK] until the body ends.  Prose 7.4.3 requires candidate
    # answers to be present, so an empty list is treated as truncation.
    flag_off = cursor.offset
    flags = cursor.u8("标志", note="提问下发标志位，含义见表43")
    note, issues = _question_flag_note_2013(flags)
    cursor.note_last(note)
    if issues:
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"提问下发标志保留位非零（{'、'.join(issues)}）：0x{flags:02X}；"
            "按原始值保留，仅按已定义位解释",
            flag_off, 1,
        )
    q_len = cursor.u8("问题内容长度", note="问题字段字节长度 N")
    cursor.note_last(f"N={q_len}")
    cursor.string(q_len, "问题", encoding="gbk", trim_nul=True,
                  note=f"问题文本，经 GBK 编码，长度 {q_len} 字节")
    if cursor.at_end:
        raise BodyError(
            BODY_TRUNCATED,
            "候选答案列表至少需 1 个候选答案（答案ID+答案内容长度+答案内容），仅剩 0 字节",
            cursor.offset, 0,
        )
    index = 1
    while not cursor.at_end:
        prefix = f"候选答案[{index}]"
        cursor.u8(f"{prefix} 答案ID", note="提问下发中附带的答案ID")
        answer_len = cursor.u16(
            f"{prefix} 答案内容长度", note="答案内容字段字节长度（WORD，大端）"
        )
        cursor.note_last(f"{answer_len} 字节")
        cursor.string(
            answer_len, f"{prefix} 答案内容", encoding="gbk", trim_nul=True,
            note="答案内容，经 GBK 编码",
        )
        index += 1
    return cursor.full()


def _decode_0302_2013(cursor: BodyCursor) -> BodyResult:
    # Table 45: WORD serial + BYTE answer ID.
    cursor.u16("应答流水号", note="对应的提问下发消息的流水号")
    cursor.u8("答案ID", note="提问下发中附带的答案ID")
    return cursor.full()


def _decode_8303_2013(cursor: BodyCursor) -> BodyResult:
    # Tables 46/47.  Setting type 0 does not carry a prose "no following
    # bytes" exception, so 设置总数 and 信息项列表 are always read per table.
    setting_off = cursor.offset
    setting = cursor.u8(
        "设置类型",
        note="0：删除终端全部信息项；1：更新菜单；2：追加菜单；3：修改菜单",
    )
    setting_names = {0: "删除全部信息项", 1: "更新菜单", 2: "追加菜单", 3: "修改菜单"}
    if setting in setting_names:
        cursor.note_last(f"{setting}：{setting_names[setting]}")
    else:
        cursor.note_last(
            f"{setting}：未知设置类型（标准仅定义 0~3）；仍按表中信息项总数/列表读取"
        )
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"设置类型为 {setting}，不在标准定义 0~3 内；按原始值保留，"
            "信息项总数与信息项列表仍按表46/47结构读取",
            setting_off, 1,
        )
    total = cursor.u8("信息项总数", note="后续信息项个数")
    cursor.note_last(f"共 {total} 项")
    for index in range(1, total + 1):
        prefix = f"信息项[{index}]"
        cursor.u8(
            f"{prefix} 信息类型",
            note="标准未列举取值；若终端已有同类型的信息项，则被覆盖",
        )
        name_len = cursor.u16(
            f"{prefix} 信息名称长度", note="信息名称字段字节长度（WORD，大端）"
        )
        cursor.note_last(f"{name_len} 字节")
        cursor.string(
            name_len, f"{prefix} 信息名称", encoding="gbk", trim_nul=True,
            note="经 GBK 编码",
        )
    return cursor.full()


def _decode_0303_2013(cursor: BodyCursor) -> BodyResult:
    # Table 48: info type BYTE + on-demand/cancel flag BYTE.
    cursor.u8("信息类型", note="标准未列举取值，按原始字节保留")
    flag_off = cursor.offset
    flag = cursor.u8("点播/取消标志", note="0：取消；1：点播")
    if flag == 0:
        cursor.note_last("0：取消")
    elif flag == 1:
        cursor.note_last("1：点播")
    else:
        cursor.note_last(f"{flag}：未知标志（标准仅定义 0 取消、1 点播）")
        _warn_offset(
            cursor, UNKNOWN_ENUM,
            f"点播/取消标志为 {flag}，不在标准定义 0/1 内；按原始值保留",
            flag_off, 1,
        )
    return cursor.full()


def _decode_8304_2013(cursor: BodyCursor) -> BodyResult:
    # Table 49: info type BYTE, length WORD, content GBK.
    cursor.u8("信息类型", note="标准未列举取值，按原始字节保留")
    info_len = cursor.u16("信息长度", note="信息内容字段字节长度（WORD，大端）")
    cursor.note_last(f"{info_len} 字节")
    cursor.string(
        info_len, "信息内容", encoding="gbk", trim_nul=True,
        note="经 GBK 编码",
    )
    return cursor.full()


# --------------------------------------------------------------------------
# Exported registry definitions (the package registry is wired by the lead;
# tests register only the keys they find missing).
# --------------------------------------------------------------------------

SCHEMAS = [
    # 2013 reference body layouts
    Schema("2013", 0x8300, "文本信息下发", _decode_8300_2013),
    Schema("2013", 0x8400, "电话回拨", _decode_8400),
    Schema("2013", 0x8401, "设置电话本", _decode_8401),
    Schema("2013", 0x8500, "车辆控制", _decode_8500_2013),
    Schema("2013", 0x0500, "车辆控制应答", _decode_0500),
    Schema("2013", 0x8301, "事件设置", _decode_8301_2013),
    Schema("2013", 0x0301, "事件报告", _decode_0301_2013),
    Schema("2013", 0x8302, "提问下发", _decode_8302_2013),
    Schema("2013", 0x0302, "提问应答", _decode_0302_2013),
    Schema("2013", 0x8303, "信息点播菜单设置", _decode_8303_2013),
    Schema("2013", 0x0303, "信息点播/取消", _decode_0303_2013),
    Schema("2013", 0x8304, "信息服务", _decode_8304_2013),
    # JT/T 808-2019 chapter 8 (only the five IDs with a 2019 body format)
    Schema("2019", 0x8300, "文本信息下发", _decode_8300_2019),
    Schema("2019", 0x8400, "电话回拨", _decode_8400),
    Schema("2019", 0x8401, "设置电话本", _decode_8401),
    Schema("2019", 0x8500, "车辆控制", _decode_8500_2019),
    Schema("2019", 0x0500, "车辆控制应答", _decode_0500),
]


def schema_map() -> dict[tuple[str, int], Schema]:
    """Convenience for callers/tests; duplicate keys would be a code error."""
    return {(item.version, item.message_id): item for item in SCHEMAS}


__all__ = ["SCHEMAS", "BODY_FIELD_TOO_LONG", "schema_map"]
