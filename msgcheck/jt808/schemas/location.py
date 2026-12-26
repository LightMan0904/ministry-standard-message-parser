"""JT/T 808 位置信息类消息体解码（2013 参考版与 2019 版分别登记）。

本模块负责：

* 0x0200 位置信息汇报（两版）：位置基本信息固定 28 字节 + 位置附加信息 TLV；
* 0x0201 位置信息查询应答（两版）：WORD 应答流水号 + 完整 0x0200 位置体（含 TLV）；
* 0x8201 位置信息查询（两版）：空消息体；
* 0x8202 临时位置跟踪控制（两版）：时间间隔 WORD；为 0 仅 2 字节，否则再跟 DWORD 有效期；
* 0x8203 人工确认报警消息（两版）：报警流水号 WORD + 人工确认报警类型 DWORD，固定 6 字节；
* 0x0704 定位数据批量上传（两版）：WORD 数据项个数 + BYTE 位置数据类型 +
  循环 [WORD 长度 n + n 字节位置汇报数据体]，每项嵌套完整的 0x0200（含 TLV）。

约定与判定口径：

* 位置基本信息（两版相同，共 28 字节）：报警标志 DWORD@0、状态 DWORD@4、
  纬度 DWORD@8、经度 DWORD@12、高程 WORD@16、速度 WORD@18、方向 WORD@20、
  时间 BCD[6]@22。
* 2013 表23 把“时间”的起始字节印为 21，但前序 7 个字段（报警标志@0、状态@4、
  纬度@8、经度@12、高程@16、速度@18、方向@20，长度 4/4/4/4/2/2/2）连续占满
  @0～@21 共 22 字节，@21 已经是方向 WORD 的第二个字节；按连续布局唯一可还原为
  BCD[6]@22～27，全字段共 28 字节。2013 的 0x0200/0x0201/0x0704 每条顶层消息只发
  一次非致命 SOURCE_ERRATUM 警告说明该勘误（批量上传中嵌套的位置体不再逐项重复）。
* 2019 的时间字段正常位于 @22，不发勘误警告。
* 报警标志/状态的 DWORD 保留原始无符号整数值；位含义放在 children 里：
  已定义位仅列置位（value=1）；保留位若被置位也列出并明确标为“保留（置位）”，
  绝不把 2013 的保留位解释成 2019 新增含义。状态 bit8–9 的载重状态合并为一个
  子字段；2019 的 bit22（0 停止/1 行驶）无论 0/1 都列出，便于直接看出停止状态。
* 纬度/经度保留 DWORD 原始无符号百万分之一度值，note 按状态 bit2 南纬、bit3 西经
  给出半球与十进制度；状态 bit5 表示经纬度已加密时只提示原始值，不尝试解密、不换算。
* 附加信息 TLV：按 [附加信息 ID BYTE][附加信息长度 BYTE][值 N 字节] 顺序遍历，完全按
  声明的长度前进，不越过消息体边界；声明长度超过剩余字节由 reader/BODY_TRUNCATED 报告。
* 已知 TLV 且声明长度符合版本表：父字段 raw 为整项（ID+长度+值），children 为按值
  解码出的子字段（绝对偏移）。保留 ID、0xE0 后续信息长度、0xE1–0xFF 厂商自定义项
  只保留原始值并注明，不判坏。未知 ID 同样原样保留，另发 UNKNOWN_TLV 警告。
* 已知 TLV 但声明长度与版本表不符：无法按定义解释，整项原样保留，后续 TLV 继续按边界
  解析；发一条 error 级 UNKNOWN_TLV 诊断（“未按已知定义解释、原样保留”），消息体因此
  为 partial。未知 ID 的 UNKNOWN_TLV 只是 warning，消息体仍可为 full。
* 1078 hook：只有 ``ctx.profile == "jt1078-signal"`` 时，对每一个 TLV 先调用
  ``msgcheck.jt1078.signaling.decode_extra_tlv(tag, value, cursor, value_abs_offset)``。
  返回 Field 列表（或单个 Field）时把子字段挂到该 TLV 父字段并改写为 1078 参考语义；
  返回 None、抛异常或返回类型不符时回退到上面的核心版本表/原始保留路径。
  core 档绝不把与 1078 重叠的 ID（如 0x14–0x18）按 1078 解释，只按 2013/2019 表处理。

本模块只读取消息体字节，不修改帧、不写文件、不访问网络。
"""
from __future__ import annotations

from dataclasses import replace

from ...diagnostics import (
    BODY_TRUNCATED, OPAQUE_PAYLOAD, SOURCE_ERRATUM, UNKNOWN_ENUM, UNKNOWN_TLV,
)
from ...readers import BodyCursor, BodyError
from ...report import BodyResult, Field, spaced_hex
from ._base import decode_with, schema

# ---------------------------------------------------------------------------
# 常量与位标志表
# ---------------------------------------------------------------------------
LOCATION_BASIC_LEN = 28

_ERRATUM_TIME_2013 = (
    "2013 表23 将“时间”的起始字节印为 21，但前序字段报警标志@0(4B)、状态@4(4B)、"
    "纬度@8(4B)、经度@12(4B)、高程@16(2B)、速度@18(2B)、方向@20(2B) 共 22 字节，"
    "连续占满 @0～@21（@21 已是方向 WORD 的第二个字节），时间 BCD[6] 只能自 @22 起至 @27，"
    "全字段共 28 字节；按连续布局 @22 解码，表印 21 为笔误。非致命勘误，不影响后续 TLV 起点。"
)

# 表25（2019）/表24（2013）：报警标志位定义。键为 bit 序号，值为中文名称。
_ALARM_2013 = {
    0: "紧急报警", 1: "超速报警", 2: "疲劳驾驶", 3: "危险预警",
    4: "GNSS模块发生故障", 5: "GNSS天线未接或被剪断", 6: "GNSS天线短路",
    7: "终端主电源欠压", 8: "终端主电源掉电", 9: "终端LCD或显示器故障",
    10: "TTS模块故障", 11: "摄像头故障", 12: "道路运输证IC卡模块故障",
    13: "超速预警", 14: "疲劳驾驶预警",
    18: "当天累计驾驶超时", 19: "超时停车", 20: "进出区域", 21: "进出路线",
    22: "路段行驶时间不足/过长", 23: "路线偏离报警", 24: "车辆VSS故障",
    25: "车辆油量异常", 26: "车辆被盗", 27: "车辆非法点火", 28: "车辆非法位移",
    29: "碰撞预警", 30: "侧翻预警", 31: "非法开门报警",
}

_ALARM_2019 = {
    0: "紧急报警", 1: "超速报警", 2: "疲劳驾驶报警", 3: "危险驾驶行为报警",
    4: "GNSS模块发生故障报警", 5: "GNSS天线未接或被剪断报警", 6: "GNSS天线短路报警",
    7: "终端主电源欠压报警", 8: "终端主电源掉电报警", 9: "终端LCD或显示器故障报警",
    10: "TTS模块故障报警", 11: "摄像头故障报警", 12: "道路运输证IC卡模块故障报警",
    13: "超速预警", 14: "疲劳驾驶预警", 15: "违规行驶报警", 16: "胎压预警",
    17: "右转盲区异常报警", 18: "当天累计驾驶超时报警", 19: "超时停车报警",
    20: "进出区域报警", 21: "进出路线报警", 22: "路段行驶时间不足/过长报警",
    23: "路线偏离报警", 24: "车辆VSS故障报警", 25: "车辆油量异常报警",
    26: "车辆被盗报警", 27: "车辆非法点火报警", 28: "车辆非法位移报警",
    29: "碰撞侧翻报警", 30: "侧翻预警",
}

_ALARM_NOTE_2013 = (
    "DWORD；报警标志位定义见 2013 表24；仅列已置位 bit（见 children），未列出的定义位为 0；"
    "本版 bit15–17 为保留位（2019 才定义违规行驶/胎压预警/右转盲区异常），"
    "bit3 为危险预警，bit29 为碰撞预警，bit30 为侧翻预警，bit31 为非法开门报警"
)
_ALARM_NOTE_2019 = (
    "DWORD；报警预警标志位定义见 2019 表25；仅列已置位 bit（见 children），未列出的定义位为 0；"
    "2019 将 bit3 改为危险驾驶行为报警、bit29 改为碰撞侧翻报警，新增 bit15 违规行驶报警、"
    "bit16 胎压预警、bit17 右转盲区异常报警；bit30 为侧翻预警，bit31 保留"
)

# 状态位公共部分：bit -> (短名, 0/1 含义说明)。bit6/7/22 按版本单独处理，bit8–9 合并。
_STATUS_COMMON = {
    0: ("ACC", "0：ACC 关；1：ACC 开"),
    1: ("定位", "0：未定位；1：定位"),
    2: ("南纬", "0：北纬；1：南纬"),
    3: ("西经", "0：东经；1：西经"),
    4: ("停运状态", "0：运营状态；1：停运状态"),
    5: ("经纬度加密", "0：经纬度未经保密插件加密；1：经纬度已经保密插件加密；仅提示原始值，不解密"),
    10: ("油路", "0：车辆油路正常；1：车辆油路断开"),
    11: ("电路", "0：车辆电路正常；1：车辆电路断开"),
    12: ("车门", "0：车门解锁；1：车门加锁"),
    13: ("前门", "0：门1关；1：门1开（前门）"),
    14: ("中门", "0：门2关；1：门2开（中门）"),
    15: ("后门", "0：门3关；1：门3开（后门）"),
    16: ("驾驶席门", "0：门4关；1：门4开（驾驶席门）"),
    17: ("自定义门", "0：门5关；1：门5开（自定义）"),
    18: ("GPS定位", "0：未使用GPS卫星定位；1：使用GPS卫星定位"),
    19: ("北斗定位", "0：未使用北斗卫星定位；1：使用北斗卫星定位"),
    20: ("GLONASS定位", "0：未使用GLONASS卫星定位；1：使用GLONASS卫星定位"),
    21: ("Galileo定位", "0：未使用Galileo卫星定位；1：使用Galileo卫星定位"),
}

_STATUS_NEW_2019 = {
    6: ("前撞预警", "0：无前撞预警；1：紧急刹车系统采集的前撞预警（2019 新增）"),
    7: ("车道偏移预警", "0：无车道偏移预警；1：车道偏移预警（2019 新增）"),
}

_STATUS_NOTE_2013 = (
    "DWORD；状态位定义见 2013 表25；仅列已置位 bit（见 children），未列出的定义位为 0；"
    "bit8–9 载重状态合并列出；bit6–7、bit22–31 为保留位（被置位时按保留列出）"
)
_STATUS_NOTE_2019 = (
    "DWORD；状态位定义见 2019 表24；仅列已置位 bit（见 children），未列出的定义位为 0；"
    "2019 新增 bit6 前撞预警、bit7 车道偏移预警、bit22 车辆行驶状态（0 停止/1 行驶）；"
    "bit8–9 载重状态合并列出；bit23–31 保留"
)

_LOAD_STATE = {0: "空车", 1: "半载", 2: "保留", 3: "满载"}
_LOAD_STATE_NOTE = (
    "2 位字段（bit8–9）：00 空车；01 半载；10 保留；11 满载；可用于客车空/重车及货车"
    "空载/满载状态表示，人工输入或传感器获取"
)

# 人工确认报警类型（0x8203，表36）位定义，两版一致；其余位保留。
_CONFIRM_LABELS = {
    0: "确认紧急报警",
    3: "确认危险预警",
    20: "确认进出区域报警",
    21: "确认进出路线报警",
    22: "确认路段行驶时间不足/过长报警",
    27: "确认车辆非法点火报警",
    28: "确认车辆非法位移报警",
}
_CONFIRM_NOTE = (
    "DWORD；人工确认报警类型位定义见 2013/2019 表36；仅列已置位 bit（见 children），"
    "未列出的定义位为 0；其余位保留"
)

# ---------------------------------------------------------------------------
# 位标志 children
# ---------------------------------------------------------------------------
def _bit_offset(parent_offset: int, bit: int) -> int:
    """大端 DWORD 中 bit 所在字节的绝对偏移（高位字节在前）。"""
    return parent_offset + (3 - bit // 8)


def _alarm_children(dword: int, version: str, parent_offset: int) -> list[Field]:
    labels = _ALARM_2019 if version == "2019" else _ALARM_2013
    kids: list[Field] = []
    for bit in range(32):
        if not dword & (1 << bit):
            continue
        offset = _bit_offset(parent_offset, bit)
        if bit in labels:
            kids.append(Field(
                name=f"bit{bit} {labels[bit]}", raw=b"", value=1, offset=offset,
                note=f"置位（1）；{version} 报警标志位",
            ))
        else:
            kids.append(Field(
                name=f"bit{bit} 保留（置位）", raw=b"", value=1, offset=offset,
                note=f"{version} 该位为保留位，不赋予其他版本语义；收到置位按原始 DWORD 保留",
            ))
    return kids


def _status_children(dword: int, version: str, parent_offset: int) -> list[Field]:
    labels = dict(_STATUS_COMMON)
    if version == "2019":
        labels.update(_STATUS_NEW_2019)
    kids: list[Field] = []
    for bit in range(32):
        if bit == 8:
            state = (dword >> 8) & 0x03
            state_name = _LOAD_STATE[state]
            kids.append(Field(
                name=f"bit8-9 载重状态（{state_name}）", raw=b"", value=state_name,
                offset=parent_offset + 2,
                note=f"{_LOAD_STATE_NOTE}；当前 bit8–9={state:02b}（{state_name}）",
            ))
            continue
        if bit == 9:
            continue  # 已并入 bit8–9 载重状态
        is_set = bool(dword & (1 << bit))
        if version == "2019" and bit == 22:
            state_name = "行驶" if is_set else "停止"
            kids.append(Field(
                name=f"bit22 车辆行驶状态（{state_name}）", raw=b"",
                value=1 if is_set else 0, offset=_bit_offset(parent_offset, bit),
                note="0：车辆处于停止状态；1：车辆处于行驶状态（2019 新增，无论 0/1 均列出）",
            ))
            continue
        offset = _bit_offset(parent_offset, bit)
        if bit in labels:
            if not is_set:
                continue
            label, desc = labels[bit]
            kids.append(Field(
                name=f"bit{bit} {label}", raw=b"", value=1, offset=offset,
                note=f"置位（1）；{desc}",
            ))
        elif is_set:
            kids.append(Field(
                name=f"bit{bit} 保留（置位）", raw=b"", value=1, offset=offset,
                note=f"{version} 该位为保留位，不赋予其他版本语义；收到置位按原始 DWORD 保留",
            ))
    return kids


def _confirm_children(dword: int, version: str, parent_offset: int) -> list[Field]:
    kids: list[Field] = []
    for bit in range(32):
        if not dword & (1 << bit):
            continue
        offset = _bit_offset(parent_offset, bit)
        if bit in _CONFIRM_LABELS:
            kids.append(Field(
                name=f"bit{bit} {_CONFIRM_LABELS[bit]}", raw=b"", value=1,
                offset=offset, note=f"置位（1）；{version} 表36 人工确认报警类型",
            ))
        else:
            kids.append(Field(
                name=f"bit{bit} 保留（置位）", raw=b"", value=1, offset=offset,
                note=f"{version} 表36 中该位为保留位，按原始 DWORD 保留，不赋予语义",
            ))
    return kids


# ---------------------------------------------------------------------------
# 位置基本信息
# ---------------------------------------------------------------------------
def _coord_note(value: int, *, latitude: bool, status: int, encrypted: bool) -> str:
    if encrypted:
        kind = "纬度" if latitude else "经度"
        return (
            f"DWORD；{kind}原始编码值 {value}（单位为百万分之一度）；状态 bit5=1 表示经纬度"
            "已经保密插件加密：仅提示原始值，不尝试解密，也不换算为实际坐标"
        )
    degrees = value / 1_000_000
    if latitude:
        flag_set = bool(status & (1 << 2))
        hemi, abbr, flag = ("南纬", "S", "bit2=1") if flag_set else ("北纬", "N", "bit2=0")
        signed = -degrees if flag_set else degrees
        return (
            f"DWORD；以度为单位的纬度值×10^6（百万分之一度）；{hemi} {degrees:.6f}°（{abbr}，"
            f"有符号十进制度 {signed:.6f}°）；状态 {flag}；原始无符号值 {value}"
        )
    flag_set = bool(status & (1 << 3))
    hemi, abbr, flag = ("西经", "W", "bit3=1") if flag_set else ("东经", "E", "bit3=0")
    signed = -degrees if flag_set else degrees
    return (
        f"DWORD；以度为单位的经度值×10^6（百万分之一度）；{hemi} {degrees:.6f}°（{abbr}，"
        f"有符号十进制度 {signed:.6f}°）；状态 {flag}；原始无符号值 {value}"
    )


def _decode_location_body(r: BodyCursor, version: str, *,
                          emit_time_erratum: bool = True) -> BodyResult:
    """解码完整的位置汇报体（28 字节基本信息 + 位置附加信息 TLV 列表）。

    供 0x0200、0x0201（读完流水号后同一 cursor 继续）与 0x0704 的嵌套项复用；
    字段偏移始终由 cursor 的 base + pos 计算，因此三种调用路径都能得到绝对偏移。
    """
    if version == "2013" and emit_time_erratum:
        r.warn(SOURCE_ERRATUM, _ERRATUM_TIME_2013, r.offset, None)

    alarm = r.u32("报警标志", note=(
        _ALARM_NOTE_2019 if version == "2019" else _ALARM_NOTE_2013))
    alarm_field = r.last()
    alarm_field.children = _alarm_children(alarm, version, alarm_field.offset)

    status = r.u32("状态", note=(
        _STATUS_NOTE_2019 if version == "2019" else _STATUS_NOTE_2013))
    status_field = r.last()
    status_field.children = _status_children(status, version, status_field.offset)

    encrypted = bool(status & (1 << 5))

    lat = r.u32("纬度", note="DWORD；以度为单位的纬度值×10^6（百万分之一度）")
    r.last().note = _coord_note(lat, latitude=True, status=status, encrypted=encrypted)

    lon = r.u32("经度", note="DWORD；以度为单位的经度值×10^6（百万分之一度）")
    r.last().note = _coord_note(lon, latitude=False, status=status, encrypted=encrypted)

    r.u16("高程", note="WORD；海拔高度，单位米（m）；按原文 WORD 保留原始无符号值")
    speed = r.u16(
        "速度",
        note="WORD；单位 1/10 km/h（原始值÷10 即 km/h），按原始值保留",
    )
    r.note_last(f"原始值 {speed}，即 {speed / 10:.1f} km/h", append=True)
    r.u16("方向", note="WORD；0～359，正北为 0，顺时针；按原始值保留，不做范围硬校验")

    if version == "2013":
        time_note = (
            "BCD[6]；YY-MM-DD-hh-mm-ss（GMT+8 时间），位于 @22～@27；"
            "2013 表23 起始字节“21”为笔误，按连续布局 @22 解码（见 SOURCE_ERRATUM 说明）；"
            "仅校验 BCD 十进制半字节，不校验日历合法性"
        )
    else:
        time_note = (
            "BCD[6]；YY-MM-DD-hh-mm-ss（GMT+8 时间），位于 @22～@27；"
            "仅校验 BCD 十进制半字节，不校验日历合法性"
        )
    r.bcd(6, "时间", note=time_note)

    _decode_tlvs(r, version)
    return r.full()


@schema("2013", 0x0200, "位置信息汇报")
def location_report_2013(r: BodyCursor) -> BodyResult:
    return _decode_location_body(r, "2013")


@schema("2019", 0x0200, "位置信息汇报")
def location_report_2019(r: BodyCursor) -> BodyResult:
    return _decode_location_body(r, "2019")


# ---------------------------------------------------------------------------
# 位置附加信息 TLV
# ---------------------------------------------------------------------------
# 已知 ID -> (中文名, 允许的声明长度)。仅列 2013/2019 表27 有确定长度的项。
_TLV_COMMON = {
    0x01: ("里程", (4,)),
    0x02: ("油量", (2,)),
    0x03: ("行驶记录速度", (2,)),
    0x04: ("人工确认报警ID", (2,)),
    0x11: ("超速报警附加信息", (1, 5)),
    0x12: ("进出区域/路线报警附加信息", (6,)),
    0x13: ("路段行驶时间不足/过长报警附加信息", (7,)),
    0x25: ("扩展车辆信号状态位", (4,)),
    0x2A: ("IO状态位", (2,)),
    0x2B: ("模拟量", (4,)),
    0x30: ("无线通信网络信号强度", (1,)),
    0x31: ("GNSS定位卫星数", (1,)),
}

_TLV_SPECS = {
    "2013": dict(_TLV_COMMON),
    # 2019 新增 0x05 胎压 BYTE[30]、0x06 车厢温度 WORD；0x07–0x10 起仍为保留。
    "2019": {**_TLV_COMMON, 0x05: ("胎压", (30,)), 0x06: ("车厢温度", (2,))},
}

# 两版明确标为“保留”的 ID 范围（内容与长度均未定义，只原样保留）。
_RESERVED_RANGES = {
    "2013": ((0x05, 0x10), (0x14, 0x24)),
    "2019": ((0x07, 0x10), (0x14, 0x24)),
}


def _is_reserved(tag: int, version: str) -> bool:
    return any(lo <= tag <= hi for lo, hi in _RESERVED_RANGES[version])


def _tlv_label(tag: int, version: str) -> str:
    spec = _TLV_SPECS[version].get(tag)
    if spec is not None:
        return spec[0]
    if tag == 0xE0:
        return "后续信息长度"
    if tag >= 0xE1:
        return "厂商自定义"
    if _is_reserved(tag, version):
        return "保留"
    return "未知"


def _decode_tlvs(r: BodyCursor, version: str) -> None:
    """按声明长度顺序遍历余下全部字节；任何截断都抛 BodyError(BODY_TRUNCATED)。"""
    while r.remaining:
        item_off = r.offset
        if r.remaining < 2:
            raise BodyError(
                BODY_TRUNCATED,
                "位置附加信息项头部需 2 字节（附加信息ID 1 字节 + 附加信息长度 1 字节），"
                f"仅剩 {r.remaining} 字节；不越过消息体边界",
                item_off, r.remaining,
            )
        tag = r.data[r.pos]
        declared = r.data[r.pos + 1]
        total = 2 + declared
        if r.remaining < total:
            raise BodyError(
                BODY_TRUNCATED,
                f"位置附加信息项 0x{tag:02X}（{_tlv_label(tag, version)}）声明附加信息长度 "
                f"{declared} 字节，加 ID/长度共需 {total} 字节，仅剩 {r.remaining} 字节；"
                "不越过消息体边界，停止继续解析 TLV",
                item_off, r.remaining,
            )
        label = _tlv_label(tag, version)
        r.raw(total, f"附加信息[0x{tag:02X} {label}]")
        parent = r.last()
        value = parent.raw[2:]
        _fill_tlv(r, parent, tag, value, item_off + 2, version)


def _fill_tlv(r: BodyCursor, parent: Field, tag: int, value: bytes,
              val_off: int, version: str) -> None:
    if r.ctx.profile == "jt1078-signal":
        if _try_1078_tlv(r, parent, tag, value, val_off):
            return

    spec = _TLV_SPECS[version].get(tag)
    if spec is not None:
        label, lengths = spec
        if len(value) not in lengths:
            expected = "/".join(str(n) for n in lengths)
            parent.value = spaced_hex(value)
            parent.note = (
                f"已知附加信息 0x{tag:02X}（{label}）声明值长度 {len(value)} 字节，"
                f"与 {version} 表27 定义长度 {expected} 字节不符；无法按定义解释，"
                "整项按原始字节保留，不越过 TLV 边界，后续 TLV 继续按声明长度解析"
            )
            r.error(
                UNKNOWN_TLV,
                f"已知附加信息 0x{tag:02X}（{label}）声明值长度 {len(value)} 字节，"
                f"与 {version} 表27 定义长度 {expected} 字节不符；无法按定义解释，"
                "整项原样保留；按 error 标记使消息体不判为 full，不越过 TLV 边界",
                val_off - 2, val_off + len(value),
            )
            return
        _decode_known_tlv(r, parent, tag, value, val_off)
        return

    payload_hex = spaced_hex(value)
    parent.value = payload_hex
    if tag == 0xE0:
        parent.note = (
            "后续信息长度（0xE0）：原文表27 仅写“后续信息长度/后续自定义信息长度”，未给出固定"
            "数据类型与长度；按原文保留整项原始字节，不据此切分、限制或推算后续 TLV，不判坏"
        )
        return
    if tag >= 0xE1:
        parent.note = (
            f"厂商自定义附加信息（0xE1–0xFF），长度 {len(value)} 字节；内容由厂商定义，"
            "按原始字节保留，不算损坏"
        )
        return
    if _is_reserved(tag, version):
        parent.note = (
            f"{version} 表27 保留 ID 0x{tag:02X}（"
            + ("0x05–0x10" if version == "2013" else "0x07–0x10")
            + "、0x14–0x24 为保留范围），原文未定义内容与长度；按原始字节保留，不判坏"
        )
        return
    parent.note = (
        f"未知附加信息 ID 0x{tag:02X}（{version} 表27 未收录此 ID），声明长度 {len(value)} 字节；"
        "整项原样保留，不判为损坏"
    )
    r.warn(
        UNKNOWN_TLV,
        f"未知附加信息 ID 0x{tag:02X}，声明长度 {len(value)} 字节；已原样保留，不判为损坏",
        parent.offset, parent.offset + parent.length,
    )


def _try_1078_tlv(r: BodyCursor, parent: Field, tag: int, value: bytes,
                  val_off: int) -> bool:
    """只有 jt1078-signal 档调用；返回 True 表示该 TLV 已按 1078 参考语义处理。"""
    span = (val_off, val_off + len(value))
    try:
        from ...jt1078.signaling import decode_extra_tlv
    except Exception as exc:  # pragma: no cover - 防御性回退
        r.warn(
            OPAQUE_PAYLOAD,
            f"1078 扩展 TLV 钩子导入失败（{type(exc).__name__}：{exc}）；"
            f"附加信息 0x{tag:02X} 回退核心版本表/原始保留解释",
            *span,
        )
        return False
    try:
        result = decode_extra_tlv(tag, value, r, val_off)
    except Exception as exc:
        r.warn(
            OPAQUE_PAYLOAD,
            f"1078 扩展 TLV 0x{tag:02X} 解码钩子异常（{type(exc).__name__}：{exc}）；"
            "回退核心版本表/原始保留解释，不判为帧损坏",
            *span,
        )
        return False
    if result is None:
        return False
    if isinstance(result, Field):
        kids = [result]
    elif isinstance(result, (list, tuple)):
        kids = list(result)
    else:
        r.warn(
            OPAQUE_PAYLOAD,
            f"1078 扩展 TLV 0x{tag:02X} 钩子返回 {type(result).__name__}，不是 Field 列表；"
            "回退核心版本表/原始保留解释",
            *span,
        )
        return False
    if not all(isinstance(kid, Field) for kid in kids):
        r.warn(
            OPAQUE_PAYLOAD,
            f"1078 扩展 TLV 0x{tag:02X} 钩子返回的列表含非 Field 元素；"
            "回退核心版本表/原始保留解释",
            *span,
        )
        return False

    for kid in kids:
        if kid.offset is None:
            kid.offset = val_off
    parent.name = f"附加信息[0x{tag:02X} 1078扩展]"
    parent.children = kids
    root = kids[0] if len(kids) == 1 else None
    if root is not None and root.value is not None:
        # 采用钩子根 Field 的 value；note 追加到父字段 note 中（见下），
        # 根 Field 及其 children 原样挂在 parent.children 下。
        parent.value = root.value
    else:
        parent.value = spaced_hex(value)
    hook_notes = [kid.note for kid in kids if kid.note]
    if kids:
        names = "、".join(kid.name for kid in kids if kid.name)
        note = (
            "1078 报批稿扩展 TLV（参考语义，非 808 正式附加信息表定义）；"
            "原始 TLV 字节与长度保持不变；子字段：" + (names or "见 children")
        )
        if hook_notes:
            note += "；1078 解码说明：" + "；".join(hook_notes)
        parent.note = note
    else:
        parent.note = (
            "1078 报批稿钩子已将本项识别为扩展 TLV（参考语义，无子字段返回）；"
            "原始 TLV 字节与长度保持不变"
        )
    return True


def _decode_known_tlv(r: BodyCursor, parent: Field, tag: int, value: bytes,
                      val_off: int) -> None:
    """已知 ID 且长度符合版本表：填充父字段的 value/note 与 children。"""
    if tag == 0x01:  # 里程 DWORD，1/10 km
        v = int.from_bytes(value, "big")
        parent.children = [Field(
            name="里程", raw=value, value=v, offset=val_off,
            note=f"DWORD；里程，单位 1/10 km（原始值÷10 为 km），对应车上里程表读数；"
                 f"原始值 {v}，即 {v / 10:.1f} km",
        )]
        parent.value = v
        parent.note = f"DWORD；里程，单位 1/10 km；原始值 {v}，即 {v / 10:.1f} km；子字段见 children"
    elif tag == 0x02:  # 油量 WORD，1/10 L
        v = int.from_bytes(value, "big")
        parent.children = [Field(
            name="油量", raw=value, value=v, offset=val_off,
            note=f"WORD；油量，单位 1/10 L（原始值÷10 为 L），对应车上油量表读数；"
                 f"原始值 {v}，即 {v / 10:.1f} L",
        )]
        parent.value = v
        parent.note = f"WORD；油量，单位 1/10 L；原始值 {v}，即 {v / 10:.1f} L；子字段见 children"
    elif tag == 0x03:  # 行驶记录速度 WORD，1/10 km/h
        v = int.from_bytes(value, "big")
        parent.children = [Field(
            name="行驶记录速度", raw=value, value=v, offset=val_off,
            note=f"WORD；行驶记录功能获取的速度，单位 1/10 km/h（原始值÷10 为 km/h）；"
                 f"原始值 {v}，即 {v / 10:.1f} km/h",
        )]
        parent.value = v
        parent.note = (
            f"WORD；行驶记录功能获取的速度，单位 1/10 km/h；原始值 {v}，即 {v / 10:.1f} km/h；"
            "子字段见 children"
        )
    elif tag == 0x04:  # 人工确认报警事件 ID WORD
        v = int.from_bytes(value, "big")
        parent.children = [Field(
            name="报警事件ID", raw=value, value=v, offset=val_off,
            note="WORD；需要人工确认报警事件的 ID，从 1 开始计数",
        )]
        parent.value = v
        parent.note = f"WORD；需要人工确认报警事件的 ID，从 1 开始计数；原始值 {v}；子字段见 children"
    elif tag == 0x05:  # 2019 胎压 BYTE[30]
        values = list(value)
        parent.children = [Field(
            name="胎压", raw=value, value=values, offset=val_off,
            note="BYTE[30]；胎压，单位 kPa；按原文标定轮子顺序（从车头起从左到右）："
                 "前左1、前左2、前右1、前右2、中左1、中左2、中左3、中右1、中右2、中右3、"
                 "后左1…以此类推；多余/无效字节为 0xFF，表示无效数据",
        )]
        parent.value = values
        parent.note = (
            "BYTE[30]；2019 新增胎压，单位 kPa，按标定轮位从车头起从左到右排列；"
            "0xFF 表示无效；值列表见 children（按原始字节顺序）"
        )
    elif tag == 0x06:  # 2019 车厢温度 WORD
        raw_int = int.from_bytes(value, "big")
        parent.children = [Field(
            name="车厢温度", raw=value, value=raw_int, offset=val_off,
            note="WORD；车厢温度，单位摄氏度（℃）；原文取值范围 -32767～+32767，"
                 "最高位为 1 表示负数；本工具保留原始 WORD 数值，不擅自按补码或符号位换算",
        )]
        parent.value = raw_int
        parent.note = (
            f"WORD；2019 新增车厢温度，原始 WORD 值 0x{raw_int:04X}（{raw_int}），单位摄氏度（℃）；"
            "原文写最高位为 1 表示负数；为避免过度语义推断，按原始 WORD 保留，不擅自换算；"
            "子字段见 children"
        )
    elif tag == 0x11:  # 超速报警附加信息：1 或 5 字节
        pos_type = value[0]
        type_labels = {0: "无特定位置", 1: "圆形区域", 2: "矩形区域", 3: "多边形区域", 4: "路段"}
        known = pos_type in type_labels
        type_note = (
            "BYTE；位置类型 0：无特定位置；1：圆形区域；2：矩形区域；3：多边形区域；4：路段"
        )
        if not known:
            type_note = (
                f"BYTE；位置类型未知取值 {pos_type}（原文定义：0 无特定位置、1 圆形区域、"
                "2 矩形区域、3 多边形区域、4 路段）；保留原值"
            )
            r.warn(
                UNKNOWN_ENUM,
                f"附加信息 0x11 超速报警附加信息 位置类型={pos_type} 不在原文定义集合 "
                f"{sorted(type_labels)} 中，保留原值并继续",
                val_off, val_off + 1,
            )
        kids = [Field(name="位置类型", raw=value[0:1], value=pos_type,
                      offset=val_off, note=type_note)]
        desc = type_labels.get(pos_type, "未知位置类型")
        if len(value) == 5:
            region_id = int.from_bytes(value[1:5], "big")
            id_note = "DWORD；区域或路段 ID"
            if pos_type == 0:
                id_note += "；原文规定位置类型为 0 时无该字段，但本项声明长度 5 字节，按原始 4 字节保留并展示"
            kids.append(Field(name="区域或路段ID", raw=value[1:5], value=region_id,
                              offset=val_off + 1, note=id_note))
            parent.children = kids
            parent.value = f"位置类型={pos_type}（{desc}），区域或路段ID={region_id}"
            parent.note = (
                f"超速报警附加信息（声明 5 字节）：位置类型 BYTE + 区域或路段 ID DWORD；"
                f"位置类型 {pos_type}（{desc}），区域/路段 ID {region_id}；子字段见 children"
            )
        else:
            if pos_type != 0:
                kids[0].note += (
                    "；本项声明长度仅 1 字节，未携带区域或路段 ID（原文仅位置类型为 0 时无该字段），"
                    "按声明长度解析，不臆造 ID"
                )
            parent.children = kids
            parent.value = f"位置类型={pos_type}（{desc}）"
            parent.note = (
                f"超速报警附加信息（声明 1 字节）：仅位置类型 BYTE，值 {pos_type}（{desc}）；"
                "无区域或路段 ID 字段；子字段见 children"
            )
    elif tag == 0x12:  # 进出区域/路线报警附加信息 BYTE[6]
        pos_type = value[0]
        area_id = int.from_bytes(value[1:5], "big")
        direction = value[5]
        area_labels = {1: "圆形区域", 2: "矩形区域", 3: "多边形区域", 4: "路线"}
        dir_labels = {0: "进", 1: "出"}
        area_desc = area_labels.get(pos_type, "未知位置类型")
        dir_desc = dir_labels.get(direction, "未知方向")
        type_note = "BYTE；位置类型 1：圆形区域；2：矩形区域；3：多边形区域；4：路线"
        if pos_type not in area_labels:
            type_note = (
                f"BYTE；位置类型未知取值 {pos_type}（原文定义：1 圆形区域、2 矩形区域、"
                "3 多边形区域、4 路线）；保留原值"
            )
            r.warn(
                UNKNOWN_ENUM,
                f"附加信息 0x12 进出区域/路线报警附加信息 位置类型={pos_type} 不在原文定义集合 "
                f"{sorted(area_labels)} 中，保留原值并继续",
                val_off, val_off + 1,
            )
        dir_note = "BYTE；方向 0：进；1：出"
        if direction not in dir_labels:
            dir_note = f"BYTE；方向未知取值 {direction}（原文定义：0 进、1 出）；保留原值"
            r.warn(
                UNKNOWN_ENUM,
                f"附加信息 0x12 进出区域/路线报警附加信息 方向={direction} 不在原文定义集合 "
                f"{sorted(dir_labels)} 中，保留原值并继续",
                val_off + 5, val_off + 6,
            )
        parent.children = [
            Field(name="位置类型", raw=value[0:1], value=pos_type, offset=val_off,
                  note=type_note),
            Field(name="区域或线路ID", raw=value[1:5], value=area_id,
                  offset=val_off + 1, note="DWORD；区域或线路 ID"),
            Field(name="方向", raw=value[5:6], value=direction, offset=val_off + 5,
                  note=dir_note),
        ]
        parent.value = f"位置类型={pos_type}（{area_desc}），区域或线路ID={area_id}，方向={direction}（{dir_desc}）"
        parent.note = (
            "进出区域/路线报警附加信息：位置类型 BYTE + 区域或线路 ID DWORD + 方向 BYTE；"
            f"位置类型 {pos_type}（{area_desc}），区域/线路 ID {area_id}，方向 {direction}（{dir_desc}）；"
            "子字段见 children"
        )
    elif tag == 0x13:  # 路段行驶时间不足/过长报警附加信息 BYTE[7]
        segment_id = int.from_bytes(value[0:4], "big")
        duration = int.from_bytes(value[4:6], "big")
        result = value[6]
        result_labels = {0: "不足", 1: "过长"}
        result_desc = result_labels.get(result, "未知结果")
        result_note = "BYTE；结果 0：不足；1：过长"
        if result not in result_labels:
            result_note = f"BYTE；结果未知取值 {result}（原文定义：0 不足、1 过长）；保留原值"
            r.warn(
                UNKNOWN_ENUM,
                f"附加信息 0x13 路段行驶时间不足/过长报警附加信息 结果={result} 不在原文定义集合 "
                f"{sorted(result_labels)} 中，保留原值并继续",
                val_off + 6, val_off + 7,
            )
        parent.children = [
            Field(name="路段ID", raw=value[0:4], value=segment_id, offset=val_off,
                  note="DWORD；路段 ID"),
            Field(name="路段行驶时间", raw=value[4:6], value=duration,
                  offset=val_off + 4, note="WORD；路段行驶时间，单位秒（s）"),
            Field(name="结果", raw=value[6:7], value=result, offset=val_off + 6,
                  note=result_note),
        ]
        parent.value = f"路段ID={segment_id}，行驶时间={duration}s，结果={result}（{result_desc}）"
        parent.note = (
            "路段行驶时间不足/过长报警附加信息：路段 ID DWORD + 路段行驶时间 WORD（秒）+ 结果 BYTE；"
            f"路段 ID {segment_id}，行驶时间 {duration} 秒，结果 {result}（{result_desc}）；子字段见 children"
        )
    elif tag == 0x25:  # 扩展车辆信号状态位 DWORD
        v = int.from_bytes(value, "big")
        bit_note = (
            "DWORD；扩展车辆信号状态位：bit0 近光灯、bit1 远光灯、bit2 右转向灯、bit3 左转向灯、"
            "bit4 制动、bit5 倒档、bit6 雾灯、bit7 示廓灯、bit8 喇叭、bit9 空调、bit10 空挡、"
            "bit11 缓速器、bit12 ABS、bit13 加热器、bit14 离合器；bit15–31 保留"
        )
        parent.children = [Field(name="扩展车辆信号状态位", raw=value, value=v,
                                 offset=val_off, note=bit_note)]
        parent.value = v
        parent.note = (
            f"DWORD；扩展车辆信号状态位，原始值 0x{v:08X}（{v}）；各位含义见子字段 note；"
            "子字段见 children"
        )
    elif tag == 0x2A:  # IO 状态位 WORD
        v = int.from_bytes(value, "big")
        parent.children = [Field(
            name="IO状态位", raw=value, value=v, offset=val_off,
            note="WORD；IO 状态位：bit0 深度休眠状态、bit1 休眠状态；bit2–15 保留",
        )]
        parent.value = v
        parent.note = f"WORD；IO 状态位，原始值 0x{v:04X}（{v}）；bit0 深度休眠、bit1 休眠；子字段见 children"
    elif tag == 0x2B:  # 模拟量 DWORD
        v = int.from_bytes(value, "big")
        parent.children = [Field(
            name="模拟量", raw=value, value=v, offset=val_off,
            note="DWORD；模拟量：bit0–15 为 AD0，bit16–31 为 AD1",
        )]
        parent.value = v
        parent.note = f"DWORD；模拟量，原始值 0x{v:08X}（{v}）；bit0–15=AD0，bit16–31=AD1；子字段见 children"
    elif tag == 0x30:  # 无线通信网络信号强度 BYTE
        v = value[0]
        parent.children = [Field(
            name="无线通信网络信号强度", raw=value, value=v, offset=val_off,
            note="BYTE；无线通信网络信号强度，保留原始字节值（原文未给出换算公式）",
        )]
        parent.value = v
        parent.note = f"BYTE；无线通信网络信号强度，原始值 {v}；子字段见 children"
    elif tag == 0x31:  # GNSS 定位卫星数 BYTE
        v = value[0]
        parent.children = [Field(
            name="GNSS定位卫星数", raw=value, value=v, offset=val_off,
            note="BYTE；GNSS 定位卫星数，保留原始字节值",
        )]
        parent.value = v
        parent.note = f"BYTE；GNSS 定位卫星数，原始值 {v}；子字段见 children"
    else:  # pragma: no cover - _fill_tlv 已限定分派范围
        raise AssertionError(f"unhandled known TLV 0x{tag:02X}")


# ---------------------------------------------------------------------------
# 0x0201 位置信息查询应答
# ---------------------------------------------------------------------------
@schema("2013", 0x0201, "位置信息查询应答")
def location_query_ack_2013(r: BodyCursor) -> BodyResult:
    r.u16("应答流水号", note="WORD；对应的位置信息查询消息（0x8201）的流水号")
    return _decode_location_body(r, "2013")


@schema("2019", 0x0201, "位置信息查询应答")
def location_query_ack_2019(r: BodyCursor) -> BodyResult:
    r.u16("应答流水号", note="WORD；对应的位置信息查询消息（0x8201）的流水号")
    return _decode_location_body(r, "2019")


# ---------------------------------------------------------------------------
# 0x8201 位置信息查询（空消息体）
# ---------------------------------------------------------------------------
@schema("2013", 0x8201, "位置信息查询")
def location_query_2013(r: BodyCursor) -> BodyResult:
    return r.full()


@schema("2019", 0x8201, "位置信息查询")
def location_query_2019(r: BodyCursor) -> BodyResult:
    return r.full()


# ---------------------------------------------------------------------------
# 0x8202 临时位置跟踪控制
# ---------------------------------------------------------------------------
def _decode_temp_tracking(r: BodyCursor) -> BodyResult:
    interval = r.u16(
        "时间间隔",
        note="WORD；单位秒（s）；0 表示停止跟踪，停止跟踪无需带后继的“位置跟踪有效期”字段",
    )
    if interval == 0:
        r.note_last("值为 0：停止跟踪；原文“停止跟踪无需带后继字段”，故本消息体到 @1 结束", append=True)
        return r.full()
    r.note_last(f"值 {interval} 秒：按该间隔发送位置汇报，非 0 时其后必须带 DWORD 位置跟踪有效期", append=True)
    r.u32(
        "位置跟踪有效期",
        note="DWORD；单位秒（s）；终端在有效期截止时间之前，依据时间间隔发送位置汇报",
    )
    return r.full()


@schema("2013", 0x8202, "临时位置跟踪控制")
def temp_tracking_2013(r: BodyCursor) -> BodyResult:
    return _decode_temp_tracking(r)


@schema("2019", 0x8202, "临时位置跟踪控制")
def temp_tracking_2019(r: BodyCursor) -> BodyResult:
    return _decode_temp_tracking(r)


# ---------------------------------------------------------------------------
# 0x8203 人工确认报警消息
# ---------------------------------------------------------------------------
def _decode_alarm_confirm(r: BodyCursor, version: str) -> BodyResult:
    r.u16(
        "报警消息流水号",
        note="WORD；需人工确认的报警消息流水号，0 表示该报警类型的所有消息",
    )
    confirm_off = r.offset
    confirm = r.u32(
        "人工确认报警类型",
        note=f"DWORD；{_CONFIRM_NOTE}",
    )
    r.last().children = _confirm_children(confirm, version, confirm_off)
    return r.full()


@schema("2013", 0x8203, "人工确认报警消息")
def manual_alarm_confirm_2013(r: BodyCursor) -> BodyResult:
    return _decode_alarm_confirm(r, "2013")


@schema("2019", 0x8203, "人工确认报警消息")
def manual_alarm_confirm_2019(r: BodyCursor) -> BodyResult:
    return _decode_alarm_confirm(r, "2019")


# ---------------------------------------------------------------------------
# 0x0704 定位数据批量上传
# ---------------------------------------------------------------------------
_BATCH_ERRATUM_2013 = (
    "2013 表76 将“位置数据类型”的起始字节印为 1、“位置汇报数据项”印为 2，与 @0 起占 2 字节的 "
    "WORD“数据项个数”重叠；按连续布局唯一可还原为：数据项个数 WORD@0–1、位置数据类型 BYTE@2、"
    "位置汇报数据项自 @3 起（每项 WORD 长度 n + n 字节位置汇报数据体）。按连续布局解码；"
    "嵌套位置体为 0x0200 位置信息汇报完整解码（含 TLV；其时间字段同表23 勘误，按 @22 解码，"
    "不再逐项重复警告）。非致命勘误。"
)
_BATCH_ERRATUM_2019 = (
    "2019 表67 将“位置数据类型”的起始字节印为 1、“位置汇报数据项”印为 2，与 @0 起占 2 字节的 "
    "WORD“数据项个数”重叠；按连续布局唯一可还原为：数据项个数 WORD@0–1、位置数据类型 BYTE@2、"
    "位置汇报数据项自 @3 起（每项 WORD 长度 n + n 字节位置汇报数据体）。按连续布局解码；"
    "嵌套位置体为 0x0200 位置信息汇报完整解码（含 TLV）。非致命勘误。"
)


def _decode_batch_upload(r: BodyCursor, version: str) -> BodyResult:
    r.warn(SOURCE_ERRATUM,
           _BATCH_ERRATUM_2013 if version == "2013" else _BATCH_ERRATUM_2019,
           r.offset, None)

    count_off = r.offset
    count = r.u16(
        "数据项个数",
        note="WORD；包含的位置汇报数据项个数，原文要求 >0；每项为 WORD 位置汇报数据体长度 n + n 字节位置汇报数据体",
    )
    if count == 0:
        r.note_last("原文要求 >0，实际为 0；不构造任何数据项，保留原值继续", append=True)
        r.warn(
            UNKNOWN_ENUM,
            "数据项个数=0 不满足原文“>0”的要求，保留原值；其后按 0 个数据项处理，不臆造数据项",
            count_off, count_off + 2,
        )

    type_off = r.offset
    loc_type = r.u8("位置数据类型", note="BYTE；0：正常位置批量汇报；1：盲区补报")
    if loc_type not in (0, 1):
        r.note_last(
            f"未知取值 {loc_type}（原文定义：0 正常位置批量汇报、1 盲区补报）；保留原值",
            append=True,
        )
        r.warn(
            UNKNOWN_ENUM,
            f"位置数据类型={loc_type} 不在原文定义集合（0：正常位置批量汇报，1：盲区补报），保留原值并继续",
            type_off, type_off + 1,
        )
    else:
        r.note_last("0：正常位置批量汇报；1：盲区补报", append=True)

    for index in range(1, count + 1):
        item_off = r.offset
        if r.remaining < 2:
            raise BodyError(
                BODY_TRUNCATED,
                f"声明数据项个数为 {count}，已解析 {index - 1} 项；第 {index} 项的位置汇报数据体长度 "
                f"WORD 需 2 字节，仅剩 {r.remaining} 字节，条数不足；不越过消息体边界",
                item_off, r.remaining,
            )
        declared = int.from_bytes(r.data[r.pos:r.pos + 2], "big")
        avail = r.remaining - 2
        if declared > avail:
            raise BodyError(
                BODY_TRUNCATED,
                f"第 {index} 项位置汇报数据项声明位置汇报数据体长度 n={declared} 字节，"
                f"超出剩余可用 {avail} 字节（该项共需 {2 + declared} 字节）；长度超界，"
                "不越过消息体边界，停止继续解析",
                item_off, r.remaining,
            )

        item_raw = r.raw(2 + declared, f"位置汇报数据项[{index}]")
        parent = r.last()
        body = item_raw[2:]
        body_off = item_off + 2
        length_child = Field(
            name="位置汇报数据体长度", raw=item_raw[0:2], value=declared,
            offset=item_off,
            note=f"WORD；n={declared}，后随 n 字节位置汇报数据体（定义见 0x0200 位置信息汇报）",
        )
        # 嵌套解码：独立子 cursor，base 指向数据体绝对起点，诊断与字段回填到主 cursor。
        nested_ctx = replace(r.ctx, base_offset=body_off)
        nested = decode_with(
            lambda sub, v=version: _decode_location_body(sub, v, emit_time_erratum=False),
            body, nested_ctx, "位置信息汇报",
        )
        r.diagnostics.extend(nested.diagnostics)
        parent.children = [length_child] + list(nested.fields)
        parent.note = (
            f"位置汇报数据项：WORD 位置汇报数据体长度 n={declared} + {declared} 字节位置汇报数据体；"
            "数据体按 0x0200 位置信息汇报完整解码（28 字节基本信息 + 位置附加信息 TLV），"
            "子字段依次为长度与嵌套位置体全部字段"
        )
    return r.full()


@schema("2013", 0x0704, "定位数据批量上传")
def batch_location_upload_2013(r: BodyCursor) -> BodyResult:
    return _decode_batch_upload(r, "2013")


@schema("2019", 0x0704, "定位数据批量上传")
def batch_location_upload_2019(r: BodyCursor) -> BodyResult:
    return _decode_batch_upload(r, "2019")


# ---------------------------------------------------------------------------
# 导出清单
# ---------------------------------------------------------------------------
SCHEMAS = [
    location_report_2013,
    location_report_2019,
    location_query_ack_2013,
    location_query_ack_2019,
    location_query_2013,
    location_query_2019,
    temp_tracking_2013,
    temp_tracking_2019,
    manual_alarm_confirm_2013,
    manual_alarm_confirm_2019,
    batch_location_upload_2013,
    batch_location_upload_2019,
]
