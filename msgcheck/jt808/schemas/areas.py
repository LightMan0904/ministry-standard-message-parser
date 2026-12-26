"""JT/T 808 区域与路线消息体（0x8600–0x8607，2013 参考版与 2019 版）。

布局逐表取自所给原文，不跨版本套用未核对的字段宽度或顺序：

- 2013 参考版：8.35–8.42，表 56–70
  （圆形表 57/58；矩形表 60/61；多边形表 63/64；路线表 66/67/68/69；删除表 59/62/65/70）
- 2019 版：8.32–8.39，表 45–59
  （圆形表 45/46/47；矩形表 49/50；多边形表 52/53；路线表 55/56/57/58；
  删除表 48/51/54/59）

原文核对结果（与常见误记不同之处均以原表为准）：

- 两版圆形/矩形/多边形：半径 DWORD、最高速度 WORD、超速持续时间 BYTE；
  删除类均为 数量 BYTE + n 个 DWORD ID，2019 未改。
- 2019 圆形/矩形：在最高速度、超速持续时间之后新增夜间最高速度 WORD，
  由区域属性 bit1 控制（与限速字段同进同出，没有独立属性位）；
  随后是名称长度 WORD（不是 BYTE）+ 区域名称 STRING（GBK）。
- 2019 多边形：同样有夜间最高速度 WORD（受区域属性 bit1 控制）与
  名称长度 WORD + 区域名称，但三者都位于全部顶点项之后；
  顶点项之后还有尾部字段，2019 不是到顶点项就结束。
- 2019 路线：路线属性只控制起止时间，无路线级夜间最高速度；拐点项末尾新增
  路段夜间最高速度 WORD（受路段属性 bit1 控制）；全部拐点项之后新增
  名称长度 WORD + 路线名称 STRING（GBK）。
- 2013 版无夜间最高速度、无名称字段。
- 原文多边形表只写“区域总顶点数 WORD”，未规定最小顶点数；本模块不擅自
  施加 >2 校验，按声明数量逐项读取，不足由截断错误报告。
- 起止时间沿用 readers.BodyCursor.bcd 的 12 位数字串值（YYMMDDhhmmss），
  Field.raw 保留原始 BCD[6] 字节；名称 STRING 按 GBK 严格解码，失败时保留
  原始字节并报 INVALID_ENCODING。

属性位只决定对应条件字段是否出现；保留位非零仅告警并保留原始数值/字节，
不改变字段边界。未知“设置属性”枚举值同样告警后按原结构继续。必需字段
不足由 BodyCursor 抛 BODY_TRUNCATED，经 decode_with 转 partial；已确认字段
之后的多余字节由 full() 原样保留为未归属尾部并转 partial。
"""
from __future__ import annotations

from typing import Callable

from ...diagnostics import RESERVED_BIT, UNKNOWN_ENUM
from ...readers import BodyCursor, BodyError, PartialStop
from ...report import BodyResult, Field
from ._base import schema


# ---------------------------------------------------------------- 属性位定义
# 区域属性 WORD（2013 表 58 / 2019 表 47，位定义一致）
_REGION_ATTR_TIME = 0x0001       # bit0：根据时间，决定起始/结束时间是否出现
_REGION_ATTR_SPEED = 0x0002      # bit1：限速，决定最高速度等限速字段是否出现
_REGION_ATTR_RESERVED = 0x3E00   # bit9~13 保留

# 路线属性 WORD（2013 表 67 / 2019 表 56，位定义一致）
_ROUTE_ATTR_TIME = 0x0001        # bit0：根据时间
_ROUTE_ATTR_RESERVED = 0xFFC2    # bit1 保留 + bit6~15 保留

# 路段属性 BYTE（2013 表 69 / 2019 表 58，位定义一致）
_SEGMENT_ATTR_TIME = 0x01        # bit0：行驶时间
_SEGMENT_ATTR_SPEED = 0x02       # bit1：限速
_SEGMENT_ATTR_RESERVED = 0xF0    # bit4~7 保留

_SET_ATTR_LABELS = {0: "更新区域", 1: "追加区域", 2: "修改区域"}


# ---------------------------------------------------------------- 列表项分组
def _close_item(r: BodyCursor, name: str, start_pos: int, start_off: int,
                start_index: int, value, note: str = "") -> Field | None:
    """把本次条目已读出的字段收拢为一个带 children 的父字段。"""
    if r.pos == start_pos and len(r.fields) == start_index:
        return None
    children = r.fields[start_index:]
    del r.fields[start_index:]
    raw = r.data[start_pos:r.pos]
    return r.add_field(Field(name=name, raw=raw, value=value, note=note,
                             offset=start_off, children=children))


def _group_item(r: BodyCursor, name: str, parse: Callable[[], str],
                note: str = "") -> Field | None:
    """解析一个可变长列表项；即便中途截断也把已读字段归入该条目。"""
    start_pos = r.pos
    start_off = r.offset
    start_index = len(r.fields)
    try:
        value = parse()
    except (BodyError, PartialStop):
        _close_item(r, name, start_pos, start_off, start_index, None, note)
        raise
    return _close_item(r, name, start_pos, start_off, start_index, value, note)


# ---------------------------------------------------------------- 公共字段
def _read_set_attr(r: BodyCursor) -> int:
    """设置属性 BYTE：0 更新、1 追加、2 修改；未知值告警但保留原值。"""
    off = r.offset
    value = r.u8("设置属性")
    label = _SET_ATTR_LABELS.get(value)
    if label is not None:
        r.note_last(
            f"BYTE；0=更新区域，1=追加区域，2=修改区域（当前 {value}={label}）"
        )
    else:
        r.note_last(
            f"BYTE；原文仅定义 0=更新区域，1=追加区域，2=修改区域；"
            f"当前 {value} 未定义，保留原值并继续"
        )
        r.warn(
            UNKNOWN_ENUM,
            f"设置属性值 {value}（0x{value:02X}）不在原文定义 0/1/2 内，"
            f"已保留原始值并继续解析",
            off, off + 1,
        )
    return value


def _read_region_attr(r: BodyCursor, version: str) -> int:
    """区域属性 WORD；只告警保留位，位值本身决定后续条件字段。"""
    off = r.offset
    attr = r.u16("区域属性")
    has_time = bool(attr & _REGION_ATTR_TIME)
    has_speed = bool(attr & _REGION_ATTR_SPEED)
    reserved = attr & _REGION_ATTR_RESERVED
    flags = [
        "bit0=1 含起始/结束时间" if has_time else "bit0=0 无起始/结束时间",
    ]
    if version == "2019":
        flags.append(
            "bit1=1 含最高速度/超速持续时间/夜间最高速度"
            if has_speed else
            "bit1=0 无最高速度/超速持续时间/夜间最高速度"
        )
    else:
        flags.append(
            "bit1=1 含最高速度/超速持续时间"
            if has_speed else
            "bit1=0 无最高速度/超速持续时间"
        )
    flags.append("bit2~8、14、15 为报警及开关位")
    if reserved:
        flags.append(f"bit9~13 保留位非零(0x{reserved:04X})")
    r.note_last("WORD；" + "；".join(flags))
    if reserved:
        r.warn(
            RESERVED_BIT,
            f"区域属性保留位 bit9~13 非零（区域属性 0x{attr:04X}，"
            f"保留位值 0x{reserved:04X}），已保留原始值并继续解析",
            off, off + 2,
        )
    return attr


def _read_region_time(r: BodyCursor) -> None:
    """条件字段：起始/结束时间 BCD[6]，YY-MM-DD-hh-mm-ss。"""
    r.bcd(
        6, "起始时间",
        note="BCD[6]；YY-MM-DD-hh-mm-ss；支持周期时间范围，"
             "如 000000083000 表示每天 08:30:00",
    )
    r.bcd(
        6, "结束时间",
        note="BCD[6]；YY-MM-DD-hh-mm-ss；周期时间范围结束",
    )


def _read_region_speed(r: BodyCursor, version: str) -> None:
    """条件字段：最高速度 WORD、超速持续时间 BYTE；2019 追加夜间最高速度 WORD。"""
    r.u16("最高速度", note="WORD；单位 km/h")
    r.u8("超速持续时间", note="BYTE；单位秒（s）")
    if version == "2019":
        r.u16("夜间最高速度", note="WORD；单位 km/h；2019 新增，位于超速持续时间之后")


def _read_name(r: BodyCursor, name: str) -> int:
    """2019 名称：名称长度 WORD（字节数）+ 名称 STRING（GBK）。"""
    n = r.u16("名称长度", note="WORD；名称的字节数 n（非字符数）")
    r.string(n, name, encoding="gbk")
    last = r.last()
    if last is not None and last.name == name:
        last.note = "GBK；空名称（n=0）" if n == 0 else f"GBK；按名称长度读取 {n} 字节"
    return n


# ------------------------------------------------------------ 0x8600 圆形
def _circle_item(r: BodyCursor, version: str) -> str:
    area_id = r.u32("区域ID", note="DWORD；区域标识（无符号大端）")
    attr = _read_region_attr(r, version)
    r.u32("中心点纬度", note="DWORD；度×10^6，精确到百万分之一度；南北纬见区域属性 bit6")
    r.u32("中心点经度", note="DWORD；度×10^6，精确到百万分之一度；东西经见区域属性 bit7")
    r.u32("半径", note="DWORD；单位米（m）")
    if attr & _REGION_ATTR_TIME:
        _read_region_time(r)
    if attr & _REGION_ATTR_SPEED:
        _read_region_speed(r, version)
    if version == "2019":
        _read_name(r, "区域名称")
    return f"区域ID={area_id}"


def _decode_circle(r: BodyCursor, version: str) -> BodyResult:
    _read_set_attr(r)
    total = r.u8("区域总数", note="BYTE；后随该数量的圆形区域项")
    item_note = ("2019 表46 圆形区域项：属性、中心点、半径、条件字段与名称"
                 if version == "2019" else
                 "2013 表57 圆形区域项：属性、中心点、半径与条件字段")
    for i in range(total):
        _group_item(r, f"区域项[{i + 1}]", lambda: _circle_item(r, version),
                    item_note)
    return r.full()


# ------------------------------------------------------------ 0x8602 矩形
def _rect_item(r: BodyCursor, version: str) -> str:
    area_id = r.u32("区域ID", note="DWORD；区域标识（无符号大端）")
    attr = _read_region_attr(r, version)
    r.u32("左上点纬度", note="DWORD；度×10^6，精确到百万分之一度")
    r.u32("左上点经度", note="DWORD；度×10^6，精确到百万分之一度")
    r.u32("右下点纬度", note="DWORD；度×10^6，精确到百万分之一度")
    r.u32("右下点经度", note="DWORD；度×10^6，精确到百万分之一度")
    if attr & _REGION_ATTR_TIME:
        _read_region_time(r)
    if attr & _REGION_ATTR_SPEED:
        _read_region_speed(r, version)
    if version == "2019":
        _read_name(r, "区域名称")
    return f"区域ID={area_id}"


def _decode_rect(r: BodyCursor, version: str) -> BodyResult:
    _read_set_attr(r)
    total = r.u8("区域总数", note="BYTE；后随该数量的矩形区域项")
    item_note = ("2019 表50 矩形区域项：属性、四角经纬度、条件字段与名称"
                 if version == "2019" else
                 "2013 表61 矩形区域项：属性、四角经纬度与条件字段")
    for i in range(total):
        _group_item(r, f"区域项[{i + 1}]", lambda: _rect_item(r, version),
                    item_note)
    return r.full()


# ------------------------------------------------------------ 0x8604 多边形
def _vertex_item(r: BodyCursor) -> str:
    lat = r.u32("顶点纬度", note="DWORD；度×10^6，精确到百万分之一度")
    lon = r.u32("顶点经度", note="DWORD；度×10^6，精确到百万分之一度")
    return f"纬度={lat}, 经度={lon}"


def _decode_polygon(r: BodyCursor, version: str) -> BodyResult:
    # 多边形消息没有设置属性/区域总数外壳，消息体本身就是一个区域项。
    r.u32("区域ID", note="DWORD；区域标识（无符号大端）")
    attr = _read_region_attr(r, version)
    if attr & _REGION_ATTR_TIME:
        _read_region_time(r)
    if attr & _REGION_ATTR_SPEED:
        r.u16("最高速度", note="WORD；单位 km/h")
        r.u8("超速持续时间", note="BYTE；单位秒（s）")
    count = r.u16(
        "区域总顶点数",
        note="WORD；原文未规定最小顶点数，按该数量逐项读取顶点项（每项 8 字节）",
    )
    for i in range(count):
        _group_item(r, f"顶点项[{i + 1}]", lambda: _vertex_item(r),
                    "顶点项：顶点纬度 DWORD + 顶点经度 DWORD，共 8 字节")
    if version == "2019":
        # 2019 表 52（续）：夜间最高速度与名称都在全部顶点项之后，顺序为
        # 夜间最高速度（区域属性 bit1）→ 名称长度 → 区域名称。
        if attr & _REGION_ATTR_SPEED:
            r.u16(
                "夜间最高速度",
                note="WORD；单位 km/h；2019 新增，位于全部顶点项之后，受区域属性 bit1 控制",
            )
        _read_name(r, "区域名称")
    return r.full()


# ------------------------------------------------------------ 0x8606 路线
def _read_route_attr(r: BodyCursor) -> int:
    off = r.offset
    attr = r.u16("路线属性")
    has_time = bool(attr & _ROUTE_ATTR_TIME)
    reserved = attr & _ROUTE_ATTR_RESERVED
    flags = [
        "bit0=1 含起始/结束时间" if has_time else "bit0=0 无起始/结束时间",
        "bit2~5 为进出路线报警位",
    ]
    if reserved:
        flags.append(f"bit1、bit6~15 保留位非零(0x{reserved:04X})")
    r.note_last("WORD；" + "；".join(flags))
    if reserved:
        r.warn(
            RESERVED_BIT,
            f"路线属性保留位 bit1、bit6~15 非零（路线属性 0x{attr:04X}，"
            f"保留位值 0x{reserved:04X}），已保留原始值并继续解析",
            off, off + 2,
        )
    return attr


def _read_segment_attr(r: BodyCursor, version: str) -> int:
    off = r.offset
    attr = r.u8("路段属性")
    has_time = bool(attr & _SEGMENT_ATTR_TIME)
    has_speed = bool(attr & _SEGMENT_ATTR_SPEED)
    reserved = attr & _SEGMENT_ATTR_RESERVED
    flags = [
        "bit0=1 含路段行驶过长/不足阈值" if has_time
        else "bit0=0 无路段行驶过长/不足阈值",
    ]
    if version == "2019":
        flags.append(
            "bit1=1 含路段最高速度/超速持续时间/夜间最高速度" if has_speed
            else "bit1=0 无路段最高速度/超速持续时间/夜间最高速度"
        )
    else:
        flags.append(
            "bit1=1 含路段最高速度/超速持续时间" if has_speed
            else "bit1=0 无路段最高速度/超速持续时间"
        )
    flags.append("bit2/bit3 为南北纬、东西经标志")
    if reserved:
        flags.append(f"bit4~7 保留位非零(0x{reserved:02X})")
    r.note_last("BYTE；" + "；".join(flags))
    if reserved:
        r.warn(
            RESERVED_BIT,
            f"路段属性保留位 bit4~7 非零（路段属性 0x{attr:02X}，"
            f"保留位值 0x{reserved:02X}），已保留原始值并继续解析",
            off, off + 1,
        )
    return attr


def _waypoint_item(r: BodyCursor, version: str) -> str:
    wid = r.u32("拐点ID", note="DWORD；拐点标识（无符号大端）")
    sid = r.u32("路段ID", note="DWORD；路段标识（无符号大端）")
    r.u32("拐点纬度", note="DWORD；度×10^6；南北纬见路段属性 bit2")
    r.u32("拐点经度", note="DWORD；度×10^6；东西经见路段属性 bit3")
    r.u8("路段宽度", note="BYTE；单位米（m），路段为该拐点到下一拐点")
    attr = _read_segment_attr(r, version)
    if attr & _SEGMENT_ATTR_TIME:
        r.u16("路段行驶过长阈值", note="WORD；单位秒（s）")
        r.u16("路段行驶不足阈值", note="WORD；单位秒（s）")
    if attr & _SEGMENT_ATTR_SPEED:
        r.u16("路段最高速度", note="WORD；单位 km/h")
        r.u8("路段超速持续时间", note="BYTE；单位秒（s）")
        if version == "2019":
            r.u16(
                "路段夜间最高速度",
                note="WORD；单位 km/h；2019 新增，位于路段超速持续时间之后",
            )
    return f"拐点ID={wid}, 路段ID={sid}"


def _decode_route(r: BodyCursor, version: str) -> BodyResult:
    r.u32("路线ID", note="DWORD；路线标识（无符号大端）")
    attr = _read_route_attr(r)
    if attr & _ROUTE_ATTR_TIME:
        _read_region_time(r)
    count = r.u16(
        "路线总拐点数",
        note="WORD；后随该数量的拐点项（每项长度随路段属性变化）",
    )
    item_note = ("2019 表57 路线拐点项：位置、路段属性及条件字段"
                 "（bit1 含路段夜间最高速度）" if version == "2019" else
                 "2013 表68 路线拐点项：位置、路段属性及条件字段")
    for i in range(count):
        _group_item(r, f"拐点项[{i + 1}]", lambda: _waypoint_item(r, version),
                    item_note)
    if version == "2019":
        _read_name(r, "路线名称")
    return r.full()


# ------------------------------------------------------------ 删除类 8601/8603/8605/8607
def _decode_delete(r: BodyCursor, count_name: str, id_name: str) -> BodyResult:
    # 原文：数量 BYTE，0 为删除全部；不超过 125 个，多于 125 个建议用多条消息。
    # 该上限为原文建议性表述，不改变线格式；这里按声明数量逐项读取 DWORD ID。
    n = r.u8(
        count_name,
        note="BYTE；本条消息包含的数量；0 表示删除全部；"
             "原文不超过 125 个，多于 125 个建议用多条消息",
    )
    for i in range(n):
        r.u32(f"{id_name}[{i + 1}]",
              note=f"DWORD；待删除的{id_name}（无符号大端，按顺序排列）")
    return r.full()


# ---------------------------------------------------------------- 2013 注册
@schema("2013", 0x8600, "设置圆形区域")
def circle_set_2013(r: BodyCursor) -> BodyResult:
    return _decode_circle(r, "2013")


@schema("2013", 0x8601, "删除圆形区域")
def circle_delete_2013(r: BodyCursor) -> BodyResult:
    return _decode_delete(r, "区域数", "区域ID")


@schema("2013", 0x8602, "设置矩形区域")
def rect_set_2013(r: BodyCursor) -> BodyResult:
    return _decode_rect(r, "2013")


@schema("2013", 0x8603, "删除矩形区域")
def rect_delete_2013(r: BodyCursor) -> BodyResult:
    return _decode_delete(r, "区域数", "区域ID")


@schema("2013", 0x8604, "设置多边形区域")
def polygon_set_2013(r: BodyCursor) -> BodyResult:
    return _decode_polygon(r, "2013")


@schema("2013", 0x8605, "删除多边形区域")
def polygon_delete_2013(r: BodyCursor) -> BodyResult:
    return _decode_delete(r, "区域数", "区域ID")


@schema("2013", 0x8606, "设置路线")
def route_set_2013(r: BodyCursor) -> BodyResult:
    return _decode_route(r, "2013")


@schema("2013", 0x8607, "删除路线")
def route_delete_2013(r: BodyCursor) -> BodyResult:
    return _decode_delete(r, "路线数", "路线ID")


# ---------------------------------------------------------------- 2019 注册
@schema("2019", 0x8600, "设置圆形区域")
def circle_set_2019(r: BodyCursor) -> BodyResult:
    return _decode_circle(r, "2019")


@schema("2019", 0x8601, "删除圆形区域")
def circle_delete_2019(r: BodyCursor) -> BodyResult:
    return _decode_delete(r, "区域数", "区域ID")


@schema("2019", 0x8602, "设置矩形区域")
def rect_set_2019(r: BodyCursor) -> BodyResult:
    return _decode_rect(r, "2019")


@schema("2019", 0x8603, "删除矩形区域")
def rect_delete_2019(r: BodyCursor) -> BodyResult:
    return _decode_delete(r, "区域数", "区域ID")


@schema("2019", 0x8604, "设置多边形区域")
def polygon_set_2019(r: BodyCursor) -> BodyResult:
    return _decode_polygon(r, "2019")


@schema("2019", 0x8605, "删除多边形区域")
def polygon_delete_2019(r: BodyCursor) -> BodyResult:
    return _decode_delete(r, "区域数", "区域ID")


@schema("2019", 0x8606, "设置路线")
def route_set_2019(r: BodyCursor) -> BodyResult:
    return _decode_route(r, "2019")


@schema("2019", 0x8607, "删除路线")
def route_delete_2019(r: BodyCursor) -> BodyResult:
    return _decode_delete(r, "路线数", "路线ID")


# 每个版本按原文表登记；顺序为 2013 的 0x8600..0x8607，再接 2019 的 0x8600..0x8607。
SCHEMAS = [
    circle_set_2013, circle_delete_2013, rect_set_2013, rect_delete_2013,
    polygon_set_2013, polygon_delete_2013, route_set_2013, route_delete_2013,
    circle_set_2019, circle_delete_2019, rect_set_2019, rect_delete_2019,
    polygon_set_2019, polygon_delete_2019, route_set_2019, route_delete_2019,
]

__all__ = ["SCHEMAS"]
