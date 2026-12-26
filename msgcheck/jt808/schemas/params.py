"""JT/T 808 terminal parameter messages: 0x8103 (set) and 0x0104 (query ack).

Wire layouts and parameter types are transcribed from the supplied texts:

* JT/T 808-2013: 8.9 表 10 / 表 11 (message + item layout), 表 12 (parameter
  IDs), 8.12 表 16 (0x0104 query parameter ack).
* JT/T 808-2019: 8.12 表 11 / 表 12, 表 13 (parameter IDs), 8.15 表 17
  (0x0104 query parameter ack).  The 2019 PDF carries glyph-coded text that
  cannot be extracted reliably, so 表 13 was read from rendered pages
  (printed pages 12-16 / PDF pages 16-20) and 表 17 from printed page 18.

Only IDs that the two parameter tables actually declare a data type for are
decoded as that type.  IDs that are unlisted, reserved without a data type,
left blank, or in the vendor-defined range are preserved as raw bytes with a
warning; an unknown parameter ID is never treated as frame damage.  A known
ID whose value length contradicts its declared type is reported as an error
for that parameter only; the TLV boundary is respected and later items are
still decoded.

The 1078 draft extension hook is consulted only for the draft extension IDs
when ``cursor.ctx.profile == "jt1078-signal"``.  The core profile never turns
those IDs into 1078 semantics.
"""
from __future__ import annotations

from dataclasses import dataclass, field as dc_field
from typing import Any

from ...diagnostics import (
    BODY_PARAM_RESERVED, BODY_PARAM_VALUE_LENGTH_MISMATCH, BODY_TRUNCATED,
    OPAQUE_PAYLOAD, UNKNOWN_ENUM, UNKNOWN_TLV,
)
from ...readers import BodyCursor
from ...report import BodyResult, Field, spaced_hex
from ._base import Schema, schema

# Parameter-specific diagnostics: canonical codes live in diagnostics.py; the
# short aliases are exported from this module for callers/tests of the schema.
PARAM_RESERVED = BODY_PARAM_RESERVED
PARAM_VALUE_LENGTH_MISMATCH = BODY_PARAM_VALUE_LENGTH_MISMATCH

# 1078 报批稿扩展参数 ID；仅 jt1078-signal 档位交给 jt1078.signaling 钩子。
EXTENSION_PARAM_IDS_1078 = frozenset({
    0x0075, 0x0076, 0x0077, 0x0079, 0x007A, 0x007B, 0x007C,
})

_KIND_WIDTH = {"DWORD": 4, "WORD": 2, "BYTE": 1, "BYTE[4]": 4, "BYTE[8]": 8}

_UNDEFINED_ROW_TEXT = {
    "2013": "2013 原文表 12 的 0x0075–0x007F 行数据类型与描述均为空白",
    "2019": "2019 原文表 13 的 0x0075~0x007F 行数据类型与描述均标注为“—”",
}


@dataclass(frozen=True)
class ParamSpec:
    """One parameter ID as listed by the standard table of a given version.

    ``kind`` is the wire type from the table (or ``OPAQUE`` when the table
    gives no data type).  ``label``/``detail`` are the semantic gloss and
    unit/reference text; they never widen a type beyond what the table says.
    """

    pid: int
    kind: str
    label: str = ""
    detail: str = ""
    semantic: str = ""            # special value decoder, "" for plain scalar
    reserved: bool = False        # table says 保留 (typed or untyped)
    choices: tuple[tuple[int, str], ...] = ()
    strict_choices: bool = True   # unknown value -> UNKNOWN_ENUM warning
    scale: tuple[int, str] | None = None  # (divisor, unit) for a readable gloss


def _custom_label(version: str) -> str:
    if version == "2013":
        return "用户自定义"
    if version == "2019":
        return "厂商自定义"
    return "用户/厂商自定义"


def _choice_keys_text(spec: ParamSpec) -> str:
    if spec.kind == "BYTE":
        return "、".join(f"0x{k:02X}" for k, _ in spec.choices)
    return "、".join(f"{k}（0x{k:X}）" for k, _ in spec.choices)


# --------------------------------------------------------------------------
# Parameter tables.  Kept as explicit per-ID entries so a coverage report can
# be computed honestly from what is actually typed.  Shared rows live in
# _common_specs(); version differences are overlaid in _build_2013/2019().
# --------------------------------------------------------------------------
def _common_specs() -> dict[int, ParamSpec]:
    table: dict[int, ParamSpec] = {}

    def add(pid: int, kind: str, label: str, detail: str = "", **kw):
        table[pid] = ParamSpec(pid=pid, kind=kind, label=label,
                               detail=detail, **kw)

    def reserved(start: int, end: int, kind: str = "OPAQUE", detail: str = ""):
        for pid in range(start, end + 1):
            if kind == "OPAQUE":
                table[pid] = ParamSpec(pid, "OPAQUE", "保留", "",
                                       semantic="reserved_raw", reserved=True)
            else:
                table[pid] = ParamSpec(pid, kind, "保留", detail, reserved=True)

    def undefined(start: int, end: int):
        for pid in range(start, end + 1):
            table[pid] = ParamSpec(pid, "OPAQUE", "未定义", "",
                                   semantic="undefined_row")

    add(0x0001, "DWORD", "终端心跳发送间隔", "单位：秒(s)")
    add(0x0002, "DWORD", "TCP 消息应答超时时间", "单位：秒(s)")
    add(0x0003, "DWORD", "TCP 消息重传次数")
    add(0x0004, "DWORD", "UDP 消息应答超时时间", "单位：秒(s)")
    add(0x0005, "DWORD", "UDP 消息重传次数")
    add(0x0006, "DWORD", "SMS 消息应答超时时间", "单位：秒(s)")
    add(0x0007, "DWORD", "SMS 消息重传次数")
    reserved(0x0008, 0x000F)

    add(0x0010, "STRING", "主服务器 APN",
        "无线通信拨号访问点；若网络制式为 CDMA，则该处为 PPP 拨号号码")
    add(0x0011, "STRING", "主服务器无线通信拨号用户名")
    add(0x0012, "STRING", "主服务器无线通信拨号密码")
    # 0x0013 / 0x0017 are version-specific (2019 allows :port and ;multi).
    add(0x0014, "STRING", "备份服务器 APN", "无线通信拨号访问点")
    add(0x0015, "STRING", "备份服务器无线通信拨号用户名")
    add(0x0016, "STRING", "备份服务器无线通信拨号密码")
    # 0x0018 / 0x0019 are 2013 DWORD ports, 2019 reserved.
    add(0x001A, "STRING", "道路运输证 IC 卡认证主服务器 IP 地址或域名")
    add(0x001B, "DWORD", "道路运输证 IC 卡认证主服务器 TCP 端口")
    add(0x001C, "DWORD", "道路运输证 IC 卡认证主服务器 UDP 端口")
    add(0x001D, "STRING", "道路运输证 IC 卡认证备份服务器 IP 地址或域名",
        "端口同主服务器")
    reserved(0x001E, 0x001F)

    add(0x0020, "DWORD", "位置汇报策略",
        choices=((0, "定时汇报"), (1, "定距汇报"), (2, "定时和定距汇报")))
    add(0x0021, "DWORD", "位置汇报方案",
        choices=((0, "根据 ACC 状态"),
                 (1, "根据登录状态和 ACC 状态（先判断登录状态，若登录再根据 ACC 状态）")))
    add(0x0022, "DWORD", "驾驶员未登录汇报时间间隔", "单位：秒(s)；>0")
    # 0x0023-0x0026: 2013 DWORD 保留 / 2019 STRING 从服务器配置。
    add(0x0027, "DWORD", "休眠时汇报时间间隔", "单位：秒(s)；>0")
    add(0x0028, "DWORD", "紧急报警时汇报时间间隔", "单位：秒(s)；>0")
    add(0x0029, "DWORD", "缺省时间汇报间隔", "单位：秒(s)；>0")
    reserved(0x002A, 0x002B, kind="DWORD",
             detail="原文标注保留，数据类型列 DWORD")
    add(0x002C, "DWORD", "缺省距离汇报间隔", "单位：米(m)；>0")
    add(0x002D, "DWORD", "驾驶员未登录汇报距离间隔", "单位：米(m)；>0")
    add(0x002E, "DWORD", "休眠时汇报距离间隔", "单位：米(m)；>0")
    add(0x002F, "DWORD", "紧急报警时汇报距离间隔", "单位：米(m)；>0")
    add(0x0030, "DWORD", "拐点补传角度", "值小于 180")
    add(0x0031, "WORD", "电子围栏半径（非法位移阈值）", "单位：米(m)")
    # 0x0032 is 2013 DWORD-reserved range / 2019 BYTE[4] time range.

    add(0x0040, "STRING", "监控平台电话号码")
    add(0x0041, "STRING", "复位电话号码",
        "可采用此电话号码拨打终端电话让终端复位")
    add(0x0042, "STRING", "恢复出厂设置电话号码",
        "可采用此电话号码拨打终端电话让终端恢复出厂设置")
    add(0x0043, "STRING", "监控平台 SMS 电话号码")
    add(0x0044, "STRING", "接收终端 SMS 文本报警号码")
    add(0x0045, "DWORD", "终端电话接听策略",
        choices=((0, "自动接听"), (1, "ACC ON 时自动接听，OFF 时手动接听")))
    add(0x0046, "DWORD", "每次最长通话时间",
        "单位：秒(s)；0 为不允许通话，0xFFFFFFFF 为不限制",
        choices=((0, "不允许通话"), (0xFFFFFFFF, "不限制")), strict_choices=False)
    add(0x0047, "DWORD", "当月最长通话时间",
        "单位：秒(s)；0 为不允许通话，0xFFFFFFFF 为不限制",
        choices=((0, "不允许通话"), (0xFFFFFFFF, "不限制")), strict_choices=False)
    add(0x0048, "STRING", "监听电话号码")
    add(0x0049, "STRING", "监管平台特权短信号码")
    reserved(0x004A, 0x004F)

    add(0x0050, "DWORD", "报警屏蔽字",
        "与位置信息汇报消息中的报警标志相对应，相应位为 1 则相应报警被屏蔽（位掩码）")
    add(0x0051, "DWORD", "报警发送文本 SMS 开关",
        "与位置信息汇报消息中的报警标志相对应，相应位为 1 则相应报警时发送文本 SMS")
    add(0x0052, "DWORD", "报警拍摄开关",
        "与位置信息汇报消息中的报警标志相对应，相应位为 1 则相应报警时摄像头拍摄")
    add(0x0053, "DWORD", "报警拍摄存储标志",
        "与位置信息汇报消息中的报警标志相对应，相应位为 1 则对相应报警时拍的照片进行存储，否则实时上传")
    add(0x0054, "DWORD", "关键标志",
        "与位置信息汇报消息中的报警标志相对应，相应位为 1 则对相应报警为关键报警")
    add(0x0055, "DWORD", "最高速度", "单位：公里每小时（km/h）")
    add(0x0056, "DWORD", "超速持续时间", "单位：秒(s)")
    add(0x0057, "DWORD", "连续驾驶时间门限", "单位：秒(s)")
    add(0x0058, "DWORD", "当天累计驾驶时间门限", "单位：秒(s)")
    add(0x0059, "DWORD", "最小休息时间", "单位：秒(s)")
    add(0x005A, "DWORD", "最长停车时间", "单位：秒(s)")
    add(0x005B, "WORD", "超速报警预警差值", "单位：1/10 km/h",
        scale=(10, "km/h"))
    add(0x005C, "WORD", "疲劳驾驶预警差值", "单位：秒(s)；>0")
    # 0x005D / 0x005E are version-specific in wording/units and overlaid.
    reserved(0x005F, 0x0063)
    # 0x0064 / 0x0065 are version-specific only in table references.
    reserved(0x0066, 0x006F)

    add(0x0070, "DWORD", "图像/视频质量", "设置范围 1–10，1 表示最优质量")
    add(0x0071, "DWORD", "亮度", "设置范围 0–255")
    add(0x0072, "DWORD", "对比度", "设置范围 0–127")
    add(0x0073, "DWORD", "饱和度", "设置范围 0–127")
    add(0x0074, "DWORD", "色度", "设置范围 0–255")
    undefined(0x0075, 0x007F)

    add(0x0080, "DWORD", "车辆里程表读数", "单位：1/10 km",
        scale=(10, "km"))
    add(0x0081, "WORD", "车辆所在的省域 ID")
    add(0x0082, "WORD", "车辆所在的市域 ID")
    add(0x0083, "STRING", "公安交通管理部门颁发的机动车号牌")
    # 0x0084 BYTE: reference differs (JT/T 415-2006 vs JT/T 697.7-2014).

    add(0x0090, "BYTE", "GNSS 定位模式", semantic="gnss_mode")
    add(0x0091, "BYTE", "GNSS 波特率",
        choices=((0, "4800"), (1, "9600"), (2, "19200"), (3, "38400"),
                 (4, "57600"), (5, "115200")))
    add(0x0092, "BYTE", "GNSS 模块详细定位数据输出频率",
        choices=((0, "500ms"), (1, "1000ms（默认）"), (2, "2000ms"),
                 (3, "3000ms"), (4, "4000ms")))
    add(0x0093, "DWORD", "GNSS 模块详细定位数据采集频率",
        "单位：秒(s)；默认 1")
    add(0x0094, "BYTE", "GNSS 模块详细定位数据上传方式",
        choices=((0x00, "本地存储，不上传（默认）"),
                 (0x01, "按时间间隔上传"),
                 (0x02, "按距离间隔上传"),
                 (0x0B, "按累计时间上传（达到传输时间后自动停止）"),
                 (0x0C, "按累计距离上传（达到距离后自动停止）"),
                 (0x0D, "按累计条数上传（达到上传条数后自动停止）")))
    add(0x0095, "DWORD", "GNSS 模块详细定位数据上传设置",
        "单位取决于上传方式：0x01 时为秒；0x02 时为米；0x0B 时为秒；0x0C 时为米；0x0D 时为条")
    add(0x0100, "DWORD", "CAN 总线通道 1 采集时间间隔", "单位：毫秒(ms)；0 表示不采集")
    add(0x0101, "WORD", "CAN 总线通道 1 上传时间间隔", "单位：秒(s)；0 表示不上传")
    add(0x0102, "DWORD", "CAN 总线通道 2 采集时间间隔", "单位：毫秒(ms)；0 表示不采集")
    add(0x0103, "WORD", "CAN 总线通道 2 上传时间间隔", "单位：秒(s)；0 表示不上传")

    add(0x0110, "BYTE[8]", "CAN 总线 ID 单独采集设置",
        "bit63–bit32 采集时间间隔(ms)，0 表示不采集；bit31 CAN 通道号（0：CAN1，1：CAN2）；"
        "bit30 帧类型（0：标准帧，1：扩展帧）；bit29 数据采集方式（0：原始数据，1：采集区间的计算值）；"
        "bit28–bit0 CAN 总线 ID", semantic="can_id")
    for pid in range(0x0111, 0x0200):
        add(pid, "BYTE[8]", "其他 CAN 总线 ID 单独采集设置",
            "用于其他 CAN 总线 ID 单独采集设置；沿用 0x0110 的 BYTE[8] 位定义",
            semantic="can_id")
    return table


def _build_2013() -> dict[int, ParamSpec]:
    table = _common_specs()

    def add(pid: int, kind: str, label: str, detail: str = "", **kw):
        table[pid] = ParamSpec(pid=pid, kind=kind, label=label,
                               detail=detail, **kw)

    add(0x0013, "STRING", "主服务器地址", "IP 或域名")
    add(0x0017, "STRING", "备份服务器地址", "IP 或域名")
    add(0x0018, "DWORD", "服务器 TCP 端口")
    add(0x0019, "DWORD", "服务器 UDP 端口")
    for pid in range(0x0023, 0x0027):
        table[pid] = ParamSpec(
            pid, "DWORD", "保留",
            "2013 原文表 12 标注保留，数据类型列 DWORD", reserved=True)
    for pid in range(0x0032, 0x0040):
        table[pid] = ParamSpec(pid, "OPAQUE", "保留", "",
                               semantic="reserved_raw", reserved=True)
    add(0x005D, "WORD", "碰撞报警参数设置",
        "2013 原文：b7–b0 碰撞时间，单位 4ms；b15–b8 碰撞加速度，单位 0.1g，设置范围在 0–79 之间，默认为 10",
        semantic="collision")
    add(0x005E, "WORD", "侧翻报警参数设置",
        "侧翻角度，单位 1 度，默认为 30 度", semantic="rollover")
    add(0x0064, "DWORD", "定时拍照控制",
        "位定义见 2013 表 13（定时拍照控制位定义）", semantic="photo_timing")
    add(0x0065, "DWORD", "定距拍照控制",
        "位定义见 2013 表 14（定距拍照控制位定义）", semantic="photo_distance")
    add(0x0084, "BYTE", "车牌颜色", "按照 JT/T 415-2006 的 5.4.12")
    return table


def _build_2019() -> dict[int, ParamSpec]:
    table = _common_specs()

    def add(pid: int, kind: str, label: str, detail: str = "", **kw):
        table[pid] = ParamSpec(pid=pid, kind=kind, label=label,
                               detail=detail, **kw)

    def reserved(start: int, end: int):
        for pid in range(start, end + 1):
            table[pid] = ParamSpec(pid, "OPAQUE", "保留", "",
                                   semantic="reserved_raw", reserved=True)

    add(0x0013, "STRING", "主服务器地址",
        "IP 或域名；地址可带端口：以冒号分隔主机和端口，多个服务器使用分号分隔")
    add(0x0017, "STRING", "备份服务器地址",
        "IP 或域名；地址可带端口：以冒号分隔主机和端口，多个服务器使用分号分隔")
    reserved(0x0018, 0x0019)
    add(0x0023, "STRING", "从服务器 APN",
        "该值为空时，终端应使用主服务器相同配置")
    add(0x0024, "STRING", "从服务器无线通信拨号用户名",
        "该值为空时，终端应使用主服务器相同配置")
    add(0x0025, "STRING", "从服务器无线通信拨号密码",
        "该值为空时，终端应使用主服务器相同配置")
    add(0x0026, "STRING", "从服务器备份地址",
        "IP 或域名；主机和端口用冒号分隔，多个服务器使用分号分隔（地址可带端口/多地址）")
    add(0x0032, "BYTE[4]", "违规行驶时段范围",
        "精确到分；BYTE1 开始小时、BYTE2 开始分钟、BYTE3 结束小时、BYTE4 结束分钟；"
        "示例 0x16320A1E 表示当天 22:50 到次日 10:30 属于违规行驶时段",
        semantic="time_range")
    reserved(0x0033, 0x0040 - 1)
    add(0x005D, "WORD", "碰撞报警参数设置",
        "2019 原文：b7–b0 碰撞时间，单位毫秒(ms)；b15–b8 碰撞加速度，单位 0.1g，设置范围 0~79，默认为 10",
        semantic="collision")
    add(0x005E, "WORD", "侧翻报警参数设置",
        "侧翻角度，单位度(°)，默认为 30°", semantic="rollover")
    add(0x0064, "DWORD", "定时拍照控制",
        "位定义见 2019 表 14（定时拍照控制位定义）", semantic="photo_timing")
    add(0x0065, "DWORD", "定距拍照控制",
        "位定义见 2019 表 15（定距拍照控制位定义）", semantic="photo_distance")
    add(0x0084, "BYTE", "车牌颜色",
        "按照 JT/T 697.7—2014 中的规定，未上牌车辆填 0")
    return table


PARAM_SPECS: dict[str, dict[int, ParamSpec]] = {
    "2013": _build_2013(),
    "2019": _build_2019(),
}


def lookup_param_spec(version: str, pid: int) -> ParamSpec | None:
    """Return the table entry for *pid*.

    ``None`` means the ID is not listed by that version's table (outside the
    vendor-defined range); the decoder then preserves the TLV value raw.
    """
    table = PARAM_SPECS.get(version)
    if table is not None:
        spec = table.get(pid)
        if spec is not None:
            return spec
    if 0xF000 <= pid <= 0xFFFF:
        # Range row: 2013 "用户自定义", 2019 "厂商自定义"; no data type is
        # given, so the value stays raw and is not interpreted by guessing.
        return ParamSpec(pid, "OPAQUE", _custom_label(version), "",
                         semantic="custom")
    return None


def coverage_counts(version: str) -> dict[str, int]:
    """Honest numeric coverage of the transcribed table for *version*.

    ``typed_business`` are IDs with a table-declared type and business
    meaning; ``typed_reserved`` are 保留 rows that still declare a type;
    ``reserved_untyped`` and ``undefined_row`` are preserved raw only;
    ``custom_range`` is the unexpanded 0xF000-0xFFFF row; ``other_unlisted``
    is every remaining 16-bit value, kept raw with a warning.
    """
    table = PARAM_SPECS[version]
    typed_business = sum(1 for s in table.values()
                         if s.kind != "OPAQUE" and not s.reserved)
    typed_reserved = sum(1 for s in table.values()
                         if s.kind != "OPAQUE" and s.reserved)
    reserved_untyped = sum(1 for s in table.values()
                           if s.kind == "OPAQUE" and s.semantic == "reserved_raw")
    undefined_row = sum(1 for s in table.values()
                        if s.semantic == "undefined_row")
    custom_range = 0x10000 - 0xF000
    other_unlisted = 0x10000 - len(table) - custom_range
    return {
        "total_ids": 0x10000,
        "table_entries": len(table),
        "typed_business": typed_business,
        "typed_reserved": typed_reserved,
        "reserved_untyped": reserved_untyped,
        "undefined_row": undefined_row,
        "custom_range": custom_range,
        "other_unlisted": other_unlisted,
    }


# --------------------------------------------------------------------------
# Value decoding
# --------------------------------------------------------------------------
@dataclass
class _ValueOutcome:
    value: Any
    note: str                         # note for the 参数值 child
    parent_note: str                  # note for the 参数项 parent
    children: list[Field] = dc_field(default_factory=list)
    field: Field | None = None        # pre-built 参数值 child (STRING path)


def _typed_note(spec: ParamSpec, interp: str) -> str:
    return "；".join(p for p in (spec.kind, spec.label, spec.detail, interp) if p)


def _interpret_gnss_mode(r: BodyCursor, spec: ParamSpec, value: int,
                         raw: bytes, val_off: int) -> str:
    names = ((0, "GPS"), (1, "北斗"), (2, "GLONASS"), (3, "Galileo"))
    enabled = [name for bit, name in names if value & (1 << bit)]
    disabled = [name for bit, name in names if not value & (1 << bit)]
    high = value & 0xF0
    if high:
        r.warn(UNKNOWN_ENUM,
               f"参数 0x{spec.pid:04X} GNSS 定位模式高位 0x{high:02X} 不在原文定义的 bit0–bit3 内；保留原值 0x{value:02X}",
               val_off, val_off + len(raw))
    parts = []
    parts.append("启用 " + "、".join(enabled) if enabled else "未启用任何定位系统")
    if disabled:
        parts.append("禁用 " + "、".join(disabled))
    if high:
        parts.append(f"高位 0x{high:02X} 未定义")
    return "；".join(parts)


def _interpret_scalar(r: BodyCursor, spec: ParamSpec, value: int,
                      raw: bytes, val_off: int) -> str:
    """Readable gloss for a scalar value; warnings are added to *r*."""
    if spec.semantic == "gnss_mode":
        return _interpret_gnss_mode(r, spec, value, raw, val_off)
    if spec.semantic == "rollover":
        return f"侧翻角度 {value}°"
    parts: list[str] = []
    if spec.choices:
        mapping = dict(spec.choices)
        if value in mapping:
            parts.append(str(mapping[value]))
        elif spec.strict_choices:
            r.warn(UNKNOWN_ENUM,
                   f"参数 0x{spec.pid:04X} {spec.label} 取值 {value}（0x{value:X}）不在原文定义集合（{_choice_keys_text(spec)}）中；保留原值 {value}，不推断语义",
                   val_off, val_off + len(raw))
            parts.append(f"取值 {value}（0x{value:X}）不在定义集合，保留原值")
    if spec.scale:
        divisor, unit = spec.scale
        parts.append(f"换算值 {value / divisor:.1f} {unit}")
    return "；".join(parts)


def _parent_note_scalar(spec: ParamSpec, interp: str) -> str:
    if spec.reserved:
        return (f"保留参数（原文数据类型列 {spec.kind}）；"
                f"按 {spec.kind} 读取原始值，不赋予业务语义")
    return "；".join(p for p in (spec.label, spec.detail, interp) if p)


def _scalar_mismatch(r: BodyCursor, spec: ParamSpec, raw: bytes,
                     val_off: int, width: int) -> _ValueOutcome:
    kind = spec.kind
    label = spec.label or "参数"
    n = len(raw)
    r.error(PARAM_VALUE_LENGTH_MISMATCH,
            f"参数 0x{spec.pid:04X} 声明类型 {kind} 需 {width} 字节，实际值长度 {n} 字节；不按 {kind} 解释值，TLV 边界未越过，保留原始值",
            val_off, val_off + n)
    return _ValueOutcome(
        value=spaced_hex(raw),
        note=f"{kind}；{label}；长度不符：应为 {width} 字节，实际 {n} 字节；解释失败，保留原始值",
        parent_note=f"{label}：值长度不符（{kind} 应为 {width} 字节，实际 {n} 字节）；解释失败，保留原始值",
    )


def _decode_string(r: BodyCursor, spec: ParamSpec, raw: bytes,
                   val_off: int) -> _ValueOutcome:
    note = "；".join(p for p in ("STRING", spec.label, spec.detail) if p)
    sub = BodyCursor(raw, base=val_off, ctx=r.ctx)
    sub.string(len(raw), "参数值", "gbk", True, note)
    r.diagnostics.extend(sub.diagnostics)
    field_obj = sub.fields[0]
    failed = any(d.severity == "error" for d in sub.diagnostics)
    if failed:
        parent_note = f"{spec.label}：GBK 文本解码失败，保留原始字节"
    else:
        parent_note = "；".join(p for p in (spec.label, spec.detail) if p)
    return _ValueOutcome(value=field_obj.value, note=field_obj.note,
                         parent_note=parent_note, field=field_obj)


def _decode_time_range(r: BodyCursor, spec: ParamSpec, raw: bytes,
                       val_off: int) -> _ValueOutcome:
    """2019 0x0032 BYTE[4]: start hour/minute, end hour/minute."""
    label = spec.label
    n = len(raw)
    slots = (
        ("开始小时", "BYTE1：违规行驶开始时间的小时部分", 0, 23),
        ("开始分钟", "BYTE2：违规行驶开始时间的分钟部分", 0, 59),
        ("结束小时", "BYTE3：违规行驶结束时间的小时部分", 0, 23),
        ("结束分钟", "BYTE4：违规行驶结束时间的分钟部分", 0, 59),
    )
    base = "；".join(p for p in ("BYTE[4]", label, spec.detail) if p)
    children: list[Field] = []
    for index, (name, desc, low, high) in enumerate(slots):
        if index >= n:
            break
        byte = raw[index]
        children.append(Field(
            name=name, raw=raw[index:index + 1], value=byte,
            offset=val_off + index,
            note=f"{desc}（有效范围 {low}–{high}）"))
        if not low <= byte <= high:
            r.warn(UNKNOWN_ENUM,
                   f"参数 0x{spec.pid:04X} 违规行驶时段 {name} 取值 {byte} 超出 {low}–{high} 范围；保留原值",
                   val_off + index, val_off + index + 1)
    if n != 4:
        if n == 0:
            how = "无可解释的时段分量"
        elif n < 4:
            how = f"仅解释已收到的前 {n} 个时段分量，其余分量缺失"
        else:
            how = f"仅解释前 4 字节，其余 {n - 4} 字节保留不解释"
        r.error(PARAM_VALUE_LENGTH_MISMATCH,
                f"参数 0x{spec.pid:04X} 声明类型 BYTE[4] 需 4 字节，实际值长度 {n} 字节；{how}，不越过 TLV 边界",
                val_off, val_off + n)
        note = f"{base}；长度不符：应为 4 字节，实际 {n} 字节；{how}"
        parent_note = (f"{label}：值长度不符（BYTE[4] 应为 4 字节，实际 {n} 字节）；"
                       "仅按可用字节部分解释")
        return _ValueOutcome(value=list(raw), note=note, children=children,
                             parent_note=parent_note)
    start = f"{raw[0]:02d}:{raw[1]:02d}"
    end = f"{raw[2]:02d}:{raw[3]:02d}"
    return _ValueOutcome(value=list(raw), note=base, children=children,
                         parent_note=f"{label}；开始 {start}，结束 {end}")


def _decode_can_id(r: BodyCursor, spec: ParamSpec, raw: bytes,
                   val_off: int) -> _ValueOutcome:
    """BYTE[8] CAN ID individual capture setting (0x0110-0x01FF)."""
    label = spec.label
    n = len(raw)
    base = "；".join(p for p in ("BYTE[8]", label, spec.detail) if p)
    children: list[Field] = []
    if n >= 4:
        interval = int.from_bytes(raw[0:4], "big")
        children.append(Field(
            name="采集时间间隔(ms)", raw=raw[0:4], value=interval,
            offset=val_off, note="bit63–bit32；0 表示不采集"))
    if n >= 5:
        byte = raw[4]
        channel = "CAN1" if ((byte >> 7) & 1) == 0 else "CAN2"
        frame_type = "标准帧" if ((byte >> 6) & 1) == 0 else "扩展帧"
        collect_mode = "原始数据" if ((byte >> 5) & 1) == 0 else "采集区间的计算值"
        children.append(Field(
            name="CAN通道号", raw=raw[4:5], value=channel,
            offset=val_off + 4, note="bit31；0：CAN1，1：CAN2"))
        children.append(Field(
            name="帧类型", raw=raw[4:5], value=frame_type,
            offset=val_off + 4, note="bit30；0：标准帧，1：扩展帧"))
        children.append(Field(
            name="数据采集方式", raw=raw[4:5], value=collect_mode,
            offset=val_off + 4, note="bit29；0：原始数据，1：采集区间的计算值"))
    if n >= 8:
        can_id = int.from_bytes(raw[4:8], "big") & 0x1FFFFFFF
        children.append(Field(
            name="CAN总线ID", raw=raw[4:8], value=can_id,
            offset=val_off + 4, note="bit28–bit0；29 位 CAN 总线 ID"))
    if n != 8:
        if n == 0:
            how = "无可用字节，不解释位域"
        elif n < 8:
            how = f"仅解释已收到的 {n} 字节中足以判定的位域，其余位域缺失"
        else:
            how = f"仅解释前 8 字节，其余 {n - 8} 字节保留不解释"
        r.error(PARAM_VALUE_LENGTH_MISMATCH,
                f"参数 0x{spec.pid:04X} 声明类型 BYTE[8] 需 8 字节，实际值长度 {n} 字节；{how}，不越过 TLV 边界",
                val_off, val_off + n)
        note = f"{base}；长度不符：应为 8 字节，实际 {n} 字节；{how}"
        parent_note = (f"{label}：值长度不符（BYTE[8] 应为 8 字节，实际 {n} 字节）；"
                       "仅按可用字节部分解释")
        return _ValueOutcome(value=list(raw), note=note, children=children,
                             parent_note=parent_note)
    return _ValueOutcome(value=list(raw), note=base, children=children,
                         parent_note=f"{label}；按 bit63–bit0 位域解码（见子字段）")


def _decode_collision(r: BodyCursor, spec: ParamSpec, raw: bytes,
                      val_off: int, version: str) -> _ValueOutcome:
    """0x005D WORD: low byte b7-b0 collision time, high byte b15-b8 acceleration.

    WORD is transmitted big-endian like every multi-byte 808 numeric field,
    so on the wire raw[0] is b15-b8 (acceleration) and raw[1] is b7-b0
    (collision time).  2013 defines the low byte in units of 4 ms; 2019
    changed the unit to milliseconds.  The raw word is kept as the primary
    value in both cases; the 碰撞时间(ms) child exposes the version-specific
    millisecond reading.
    """
    n = len(raw)
    label = spec.label
    children: list[Field] = []
    if n >= 2:
        raw_time = raw[1]
        if version == "2013":
            time_ms = raw_time * 4
            time_note = "b7–b0（线上第 2 字节）；2013 原文单位 4ms，换算为毫秒 = 原始值 × 4"
        else:
            time_ms = raw_time
            time_note = "b7–b0（线上第 2 字节）；2019 原文单位毫秒(ms)"
        children.append(Field(
            name="碰撞时间(ms)", raw=raw[1:2], value=time_ms,
            offset=val_off + 1, note=time_note))
    if n >= 1:
        raw_accel = raw[0]
        accel_g = round(raw_accel * 0.1, 1)
        children.append(Field(
            name="碰撞加速度(g)", raw=raw[0:1], value=accel_g,
            offset=val_off,
            note=f"b15–b8（线上第 1 字节）；单位 0.1g，设置范围 0–79，默认 10（即 1.0g）；原始值 {raw_accel} × 0.1 = {accel_g} g"))
        if raw_accel > 79:
            r.warn(UNKNOWN_ENUM,
                   f"参数 0x{spec.pid:04X} 碰撞加速度原始值 {raw_accel} 超出原文设置范围 0–79；保留原值并继续解码",
                   val_off, val_off + 1)
    if n != 2:
        if n == 0:
            how = "无可用字节，不解释分项"
        elif n == 1:
            how = "仅按已收到的线上第 1 字节 b15–b8 解释碰撞加速度，b7–b0 碰撞时间缺失"
        else:
            how = f"仅解释前 2 字节，其余 {n - 2} 字节保留不解释"
        r.error(PARAM_VALUE_LENGTH_MISMATCH,
                f"参数 0x{spec.pid:04X} 声明类型 WORD 需 2 字节，实际值长度 {n} 字节；{how}，不越过 TLV 边界",
                val_off, val_off + n)
        note = f"WORD；{label}；{spec.detail}；长度不符：应为 2 字节，实际 {n} 字节；{how}"
        parent_note = (f"{label}：值长度不符（WORD 应为 2 字节，实际 {n} 字节）；"
                       "仅按可用字节部分解释")
        return _ValueOutcome(value=spaced_hex(raw), note=note,
                             children=children, parent_note=parent_note)
    raw_word = int.from_bytes(raw, "big")
    time_ms = raw[1] * 4 if version == "2013" else raw[1]
    accel_g = round(raw[0] * 0.1, 1)
    scope = "2013 原文口径：碰撞时间单位 4ms" if version == "2013" else "2019 原文口径：碰撞时间单位毫秒(ms)"
    interp = f"碰撞时间 {time_ms} ms，碰撞加速度 {accel_g} g（{scope}）"
    return _ValueOutcome(
        value=raw_word,
        note=f"WORD；{label}；{spec.detail}；按 b7–b0 / b15–b8 拆分见子字段",
        children=children,
        parent_note=f"{label}；{interp}")


def _decode_photo_control(r: BodyCursor, spec: ParamSpec, raw: bytes,
                          val_off: int) -> _ValueOutcome:
    """0x0064 / 0x0065 DWORD bit fields (2013 表 13/14, 2019 表 14/15)."""
    label = spec.label
    n = len(raw)
    if n != 4:
        r.error(PARAM_VALUE_LENGTH_MISMATCH,
                f"参数 0x{spec.pid:04X} 声明类型 DWORD 需 4 字节，实际值长度 {n} 字节；不按位域解释，保留原始值，不越过 TLV 边界",
                val_off, val_off + n)
        return _ValueOutcome(
            value=spaced_hex(raw),
            note=f"DWORD；{label}；长度不符：应为 4 字节，实际 {n} 字节；解释失败，保留原始值",
            parent_note=f"{label}：值长度不符（DWORD 应为 4 字节，实际 {n} 字节）；解释失败，保留原始值",
        )
    value = int.from_bytes(raw, "big")
    timed = spec.semantic == "photo_timing"
    kind_cn = "定时" if timed else "定距"
    children: list[Field] = []
    for channel in range(1, 6):
        switch = (value >> (channel - 1)) & 1
        storage = (value >> (8 + channel - 1)) & 1
        children.append(Field(
            name=f"摄像通道{channel}{kind_cn}拍照开关", raw=b"",
            value="允许" if switch else "不允许", offset=val_off,
            note=f"bit{channel - 1}；0：不允许，1：允许"))
        children.append(Field(
            name=f"摄像通道{channel}{kind_cn}拍照存储", raw=b"",
            value="上传" if storage else "存储", offset=val_off,
            note=f"bit{8 + channel - 1}；0：存储，1：上传"))
    unit_bit = (value >> 16) & 1
    interval = (value >> 17) & 0x7FFF
    if timed:
        unit_field = Field(
            name="定时时间单位", raw=b"", value="分" if unit_bit else "秒",
            offset=val_off,
            note="bit16；0：秒（数值小于 5 秒时终端按 5 秒处理），1：分")
        interval_field = Field(
            name="定时时间间隔", raw=b"", value=interval, offset=val_off,
            note="bit17–bit31；收到参数设置或重新启动后执行")
        interp = f"定时时间间隔 {interval} {'分' if unit_bit else '秒'}"
    else:
        unit_field = Field(
            name="定距距离单位", raw=b"", value="公里" if unit_bit else "米",
            offset=val_off,
            note="bit16；0：米（数值小于 100 米时终端按 100 米处理），1：公里")
        interval_field = Field(
            name="定距距离间隔", raw=b"", value=interval, offset=val_off,
            note="bit17–bit31；收到参数设置或重新启动后执行")
        interp = f"定距距离间隔 {interval} {'公里' if unit_bit else '米'}"
    children.extend([unit_field, interval_field])
    reserved_notes = []
    rb_low = (value >> 5) & 0x7
    rb_high = (value >> 13) & 0x7
    if rb_low:
        reserved_notes.append(f"bit5–7=0x{rb_low:X}")
    if rb_high:
        reserved_notes.append(f"bit13–15=0x{rb_high:X}")
    reserved_text = ""
    if reserved_notes:
        reserved_text = "；保留位非零（" + "、".join(reserved_notes) + "）未解释"
    note = f"DWORD；{label}；{spec.detail}；按位解码见子字段{reserved_text}"
    return _ValueOutcome(value=value, note=note, children=children,
                         parent_note=f"{label}；{interp}{reserved_text}")


def _decode_typed(r: BodyCursor, spec: ParamSpec, raw: bytes,
                  val_off: int, version: str) -> _ValueOutcome:
    if spec.reserved:
        r.warn(PARAM_RESERVED,
               f"参数 0x{spec.pid:04X} 在 {version} 参数表中标注为保留（数据类型列 {spec.kind}）；按 {spec.kind} 读取原始值，不赋予业务语义",
               val_off, val_off + len(raw))
    kind = spec.kind
    if spec.semantic == "collision":
        return _decode_collision(r, spec, raw, val_off, version)
    if spec.semantic in ("photo_timing", "photo_distance"):
        return _decode_photo_control(r, spec, raw, val_off)
    if kind == "BYTE[4]":
        return _decode_time_range(r, spec, raw, val_off)
    if kind == "BYTE[8]":
        return _decode_can_id(r, spec, raw, val_off)
    if kind == "STRING":
        return _decode_string(r, spec, raw, val_off)
    width = _KIND_WIDTH[kind]
    n = len(raw)
    if n != width:
        return _scalar_mismatch(r, spec, raw, val_off, width)
    if kind in ("DWORD", "WORD"):
        value = int.from_bytes(raw, "big")
    else:  # BYTE
        value = raw[0]
    interp = _interpret_scalar(r, spec, value, raw, val_off)
    children: list[Field] = []
    if spec.semantic == "rollover":
        children.append(Field(
            name="侧翻角度(°)", raw=raw, value=value, offset=val_off,
            note=spec.detail))
    return _ValueOutcome(value=value, note=_typed_note(spec, interp),
                         children=children,
                         parent_note=_parent_note_scalar(spec, interp))


def _decode_opaque(r: BodyCursor, spec: ParamSpec | None, pid: int,
                   raw: bytes, val_off: int, version: str) -> _ValueOutcome:
    """Preserve a value that the tables do not give a decodable type for."""
    n = len(raw)
    if spec is not None and spec.semantic == "custom":
        label = _custom_label(version)
        r.warn(OPAQUE_PAYLOAD,
               f"参数 0x{pid:04X} 位于 {version} 原文 {label} 范围（0xF000–0xFFFF），无统一数据类型；按原始字节保留 {n} 字节，不计为帧损坏",
               val_off, val_off + n)
        return _ValueOutcome(
            value=spaced_hex(raw),
            note=f"自定义参数（{label}），无统一数据类型；按原始值保留",
            parent_note=f"{label}参数；无统一数据类型，按原始字节保留")
    if spec is not None and spec.semantic == "reserved_raw":
        r.warn(UNKNOWN_TLV,
               f"参数 0x{pid:04X} 类型未收录：{version} 参数表标注为保留且未列数据类型；按 TLV 长度读取 {n} 字节值并保留原始字节，不计为帧损坏",
               val_off, val_off + n)
        return _ValueOutcome(
            value=spaced_hex(raw),
            note="保留参数，原文未列数据类型（类型未收录）；按原始值保留",
            parent_note="保留参数；原文未列数据类型（类型未收录），按原始字节保留")
    if spec is not None and spec.semantic == "undefined_row":
        row_text = _UNDEFINED_ROW_TEXT.get(version, "原文该行未给出数据类型与描述")
        r.warn(UNKNOWN_TLV,
               f"参数 0x{pid:04X} 类型未收录：{row_text}；按 TLV 长度跳过 {n} 字节值并保留原始字节，不计为帧损坏",
               val_off, val_off + n)
        return _ValueOutcome(
            value=spaced_hex(raw),
            note="原文未定义该参数的数据类型（类型未收录）；按原始值保留",
            parent_note="类型未收录（原文该行未定义）；按原始字节保留，不计为帧损坏")
    # Not listed by the parameter table (e.g. 0x0000, 0x0085-0x008F,
    # 0x0096-0x00FF, 0x0104-0x010F, 0x0200-0xEFFF).
    r.warn(UNKNOWN_TLV,
           f"参数 0x{pid:04X} 类型未收录：{version} 参数表未列该 ID；按 TLV 长度跳过 {n} 字节值并保留原始字节，不计为帧损坏",
           val_off, val_off + n)
    return _ValueOutcome(
        value=spaced_hex(raw),
        note="类型未收录，未收录于参数表；按原始值保留",
        parent_note="类型未收录；按原始字节保留，不计为帧损坏")


# --------------------------------------------------------------------------
# Item / message parsing
# --------------------------------------------------------------------------
def _truncated_header_children(raw: bytes, item_off: int) -> list[Field]:
    """Children for an item whose ID+length header cannot be read in full."""
    n = len(raw)
    if n >= 4:
        pid = int.from_bytes(raw[0:4], "big")
        remainder = raw[4:]
        return [
            Field(name="参数ID", raw=raw[0:4], value=pid, offset=item_off,
                  note=f"0x{pid:04X}（参数长度字节缺失）"),
            Field(name="参数长度（不完整）", raw=remainder,
                  value=spaced_hex(remainder) if remainder else None,
                  offset=item_off + 4,
                  note="缺少参数长度字节，值长度未知，不继续解释"),
        ]
    return [Field(name="参数ID（不完整）", raw=raw, value=spaced_hex(raw),
                  offset=item_off,
                  note="不足 4 字节，无法还原完整参数ID，不继续解释")]


def _call_1078_hook(pid: int, raw: bytes, r: BodyCursor,
                    offset: int) -> Field | None:
    """Call the 1078 draft extension hook; never let it crash the decoder."""
    try:
        from ...jt1078.signaling import decode_extra_parameter
    except Exception as exc:  # pragma: no cover - defensive path
        r.warn(OPAQUE_PAYLOAD,
               f"1078 扩展参数钩子导入失败（{type(exc).__name__}：{exc}）；参数 0x{pid:04X} 回退为通用原始值",
               offset, offset + len(raw))
        return None
    try:
        result = decode_extra_parameter(pid, raw, r, offset)
    except Exception as exc:
        r.warn(OPAQUE_PAYLOAD,
               f"1078 扩展参数 0x{pid:04X} 解码异常（{type(exc).__name__}：{exc}），回退为通用原始值，不计为帧损坏",
               offset, offset + len(raw))
        return None
    if result is None:
        return None
    if not isinstance(result, Field):
        r.warn(OPAQUE_PAYLOAD,
               f"1078 扩展参数钩子对 0x{pid:04X} 返回非 Field 对象（{type(result).__name__}），回退为通用原始值",
               offset, offset + len(raw))
        return None
    return result


def _attach_hook_item(parent: Field, item_raw: bytes, pid: int, vlen: int,
                      item_off: int, val_raw: bytes, hook: Field) -> None:
    """Adopt the hook's Field as the item's value child without touching the
    parent's original raw bytes / length (or the hook Field's own raw/length)."""
    if hook.offset is None:
        hook.offset = item_off + 5
    id_field = Field(name="参数ID", raw=item_raw[0:4], value=pid,
                     offset=item_off,
                     note=f"0x{pid:04X} 1078 报批稿扩展参数（参考）")
    len_field = Field(name="参数长度", raw=item_raw[4:5], value=vlen,
                      offset=item_off + 4,
                      note=f"声明参数值长度 {vlen} 字节")
    parent.children = [id_field, len_field, hook]
    parent.value = hook.value if hook.value is not None else spaced_hex(val_raw)
    note = (f"1078 报批稿扩展参数：{hook.name or '扩展项'}"
            "（参考语义，非 808 正式参数表定义；原始 TLV 字节与长度不变）")
    if hook.note:
        note += "；" + hook.note
    parent.note = note


def _id_note(spec: ParamSpec | None, pid: int, version: str) -> str:
    if spec is None:
        return f"0x{pid:04X} 未收录于 {version} 参数表（类型未收录）"
    if spec.semantic == "custom":
        return f"0x{pid:04X} {_custom_label(version)}参数"
    if spec.semantic == "undefined_row":
        return f"0x{pid:04X} 原文未定义（数据类型与说明空白或“—”）"
    if spec.semantic == "reserved_raw":
        return f"0x{pid:04X} 保留（原文未列数据类型）"
    if spec.reserved:
        return f"0x{pid:04X} 保留（原文数据类型列 {spec.kind}）"
    return f"0x{pid:04X} {spec.label}" if spec.label else f"0x{pid:04X}"


def _emit_item(r: BodyCursor, parent: Field, pid: int, vlen: int,
               item_raw: bytes, item_off: int, version: str) -> None:
    val_raw = item_raw[5:]
    val_off = item_off + 5
    # 1078 hook: only the draft profile and only the seven draft extension IDs.
    if r.ctx.profile == "jt1078-signal" and pid in EXTENSION_PARAM_IDS_1078:
        hook = _call_1078_hook(pid, val_raw, r, val_off)
        if hook is not None:
            _attach_hook_item(parent, item_raw, pid, vlen, item_off, val_raw,
                              hook)
            return
    spec = lookup_param_spec(version, pid)
    if spec is None or spec.kind == "OPAQUE":
        outcome = _decode_opaque(r, spec, pid, val_raw, val_off, version)
    else:
        outcome = _decode_typed(r, spec, val_raw, val_off, version)
    id_field = Field(name="参数ID", raw=item_raw[0:4], value=pid,
                     offset=item_off, note=_id_note(spec, pid, version))
    len_field = Field(name="参数长度", raw=item_raw[4:5], value=vlen,
                      offset=item_off + 4,
                      note=f"声明参数值长度 {vlen} 字节")
    if outcome.field is not None:
        val_field = outcome.field
    else:
        val_field = Field(name="参数值", raw=val_raw, value=outcome.value,
                          offset=val_off, note=outcome.note,
                          children=outcome.children)
    parent.children = [id_field, len_field, val_field]
    parent.value = outcome.value
    parent.note = outcome.parent_note


def _decode_items(r: BodyCursor, declared: int, declared_name: str) -> None:
    """Decode up to *declared* parameter items; stop exactly at the body end.

    Never reads past the body: a truncated item header, a truncated value or
    a count larger than the available items yields one BODY_TRUNCATED error
    plus raw preservation of everything not decoded.  Extra bytes beyond the
    declared count are left to ``r.full()``, which appends them as a raw tail
    with BODY_UNEXPECTED_TRAILING_BYTES and marks the body partial.
    """
    for index in range(1, declared + 1):
        item_start = r.pos
        item_off = r.base + item_start
        remaining = r.remaining
        if remaining == 0:
            r.error(BODY_TRUNCATED,
                    f"声明{declared_name}为 {declared}，实际仅解析 {index - 1} 项参数即到达消息体末尾；缺少第 {index} 项",
                    r.offset, None)
            return
        if remaining < 5:
            raw = r.raw(remaining, f"参数项[{index}]（截断：参数头不完整）",
                        note=f"声明{declared_name}为 {declared}；此处仅剩 {remaining} 字节，不足参数ID(4字节)+参数长度(1字节)，按原始字节保留，不继续解释",
                        value=spaced_hex(r.data[item_start:item_start + remaining]))
            parent = r.last()
            parent.children = _truncated_header_children(raw, item_off)
            r.error(BODY_TRUNCATED,
                    f"声明{declared_name}为 {declared}，第 {index} 项参数需至少 5 字节（参数ID 4 字节 + 参数长度 1 字节），仅剩 {remaining} 字节；不越过消息体边界",
                    item_off, item_off + remaining)
            return
        pid = int.from_bytes(r.data[item_start:item_start + 4], "big")
        vlen = r.data[item_start + 4]
        avail = remaining - 5
        if vlen > avail:
            raw = r.raw(remaining, f"参数项[{index}]（截断：值不完整）",
                        note=f"参数ID 0x{pid:04X} 声明值长度 {vlen} 字节，消息体仅剩 {avail} 字节；按原始字节保留，不越过消息体边界",
                        value=spaced_hex(r.data[item_start:item_start + remaining]))
            parent = r.last()
            val_part = raw[5:]
            parent.children = [
                Field(name="参数ID", raw=raw[0:4], value=pid,
                      offset=item_off, note=f"0x{pid:04X}"),
                Field(name="参数长度", raw=raw[4:5], value=vlen,
                      offset=item_off + 4,
                      note=f"声明参数值长度 {vlen} 字节"),
                Field(name="参数值（不完整）", raw=val_part,
                      value=spaced_hex(val_part), offset=item_off + 5,
                      note=f"声明 {vlen} 字节，实际仅收到 {avail} 字节，不解释"),
            ]
            r.error(BODY_TRUNCATED,
                    f"第 {index} 项参数（参数ID 0x{pid:04X}）声明值长度 {vlen} 字节，消息体仅剩 {avail} 字节，值不完整；未越过消息体边界",
                    item_off + 5, item_off + 5 + avail)
            return
        item_raw = r.data[item_start:item_start + 5 + vlen]
        r.raw(5 + vlen, f"参数项[{index}]")
        parent = r.last()
        _emit_item(r, parent, pid, vlen, item_raw, item_off, r.ctx.version)


# --------------------------------------------------------------------------
# Message decoders / schemas
# --------------------------------------------------------------------------
def _decode_set_terminal_params(r: BodyCursor) -> BodyResult:
    count = r.u8("参数总数",
                 note="参数项的个数；同一 ID 的多值参数按多个相同 ID 的参数项重复")
    _decode_items(r, count, "参数总数")
    return r.full()


def _decode_query_terminal_params_ack(r: BodyCursor) -> BodyResult:
    r.u16("应答流水号", note="对应的终端参数查询消息的流水号")
    count = r.u8("应答参数个数",
                 note="参数项的个数；同一 ID 的多值参数按多个相同 ID 的参数项重复")
    _decode_items(r, count, "应答参数个数")
    return r.full()


SET_PARAMS_2013 = schema("2013", 0x8103, "设置终端参数")(_decode_set_terminal_params)
SET_PARAMS_2019 = schema("2019", 0x8103, "设置终端参数")(_decode_set_terminal_params)
QUERY_PARAMS_ACK_2013 = schema("2013", 0x0104, "查询终端参数应答")(_decode_query_terminal_params_ack)
QUERY_PARAMS_ACK_2019 = schema("2019", 0x0104, "查询终端参数应答")(_decode_query_terminal_params_ack)

SCHEMAS: list[Schema] = [
    SET_PARAMS_2013,
    SET_PARAMS_2019,
    QUERY_PARAMS_ACK_2013,
    QUERY_PARAMS_ACK_2019,
]
