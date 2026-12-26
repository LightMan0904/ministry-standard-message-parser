"""JT/T 808-2019 新增：查询区域或线路数据（0x8608）及应答（0x0608）。

原文：JT/T 808—2019 第 8.40、8.41 节，表 60、表 61（PDF 第 38～39 页 /
印刷页 34～35）。两条消息只属 2019 版：2013 参考版附录 B.1（表 B.1）的
消息对照表止于 0x8607 / 0x0607，并无 0x8608 / 0x0608，故只登记 2019。

0x8608 查询区域或线路数据（平台→终端），表 60：
  0  查询类型 BYTE
       1=查询圆形区域数据，2=查询矩形区域数据，
       3=查询多边形区域数据，4=查询线路数据
  1  要查询的区域或线路的 ID 数量 DWORD
       0=查询所有区域或线路数据；大于 0 表示后面跟随该数量的 ID
  5  ID1 DWORD；9 ID2 DWORD；…… 依次为连续的 DWORD（无符号大端）
  原文表 60 末行把“……”的起始字节印为 1+(n-1)×4，沿用了删除类表
  （计数 BYTE@0、ID1@1）的公式；本表计数 DWORD 占 @1～4、ID1@5、ID2@9，
  第 n 个 ID 实际位于 5+(n-1)×4 = 1+4n。显式行 @5/@9 与连续布局互证，
  按连续 DWORD 读取。查询类型取 1～4 以外的值时，按项目惯例告警
  UNKNOWN_ENUM、保留原值并继续；计数与 ID 结构不依赖查询类型，仍可读完。

0x0608 查询区域或线路数据应答（终端→平台），表 61：
  0  查询类型 BYTE
       原文写“同表 45-1 的查询类型”；全文没有表 45-1，表 45 本身是
       “设置圆形区域消息体数据格式”（不含查询类型）。表 60 是全文唯一
       的查询类型定义（1～4），故应答按同一组 1～4 解释，并在字段注释中
       保留原文引用说明。表 61 没有“应答流水号”字段，查询类型就在 @0。
  1  查询返回的数据数量 DWORD
       表示后面跟随查询返回的区域或线路数据（DATA 项）数量
  5  DATA1；其后 DATA2 ……（表 61 印作 DATA1、DATA2、……、DATAi）
       按查询类型取下列“设置…消息体数据格式”的完整消息体：
         1 → 表 45 设置圆形区域消息体（设置属性+区域总数+圆形区域项）
         2 → 表 49 设置矩形区域消息体（设置属性+区域总数+矩形区域项）
         3 → 表 52 设置多边形区域消息体（单个多边形区域体）
         4 → 表 55 设置路线消息体（单条路线体）

表 61 的 DATA 行冲突与处置：原表把 DATA1/DATA2/…… 的“数据类型”印为
DWORD、“起始字节”印为 5/9/n，与同一行描述（整项为表 45/49/52/55 的设置
消息体格式）直接矛盾——设置消息体是含条件字段与名称的变长结构，不可能
每项固定 4 字节。按可唯一还原的描述读取：DATA1 起于 @5，DATAi 紧接
DATAi-1 的实际末尾；数据类型列的 DWORD 与固定起始偏移按表模板笔误处理，
在存在 DATA 项时附非致命 SOURCE_ERRATUM 说明（判 full，不静默）。

查询类型取 1～4 以外的值：
  - 数据数量为 0：无 DATA 项，固定头完整；告警 UNKNOWN_ENUM、保留原值，full。
  - 数据数量大于 0：无法确定 DATA 项格式与边界；固定头（类型+数量）之后
    原样保留并告警 UNKNOWN_ENUM，返回 partial，不猜测。

DATA 项结构（仅 2019 版；本模块不导入 areas.py 的私有 helper，按表独立实现）：
  - 表 45/49 设置圆形/矩形区域体：设置属性 BYTE（0 更新/1 追加/2 修改，
    未知值告警保留）、区域总数 BYTE、该数量的区域项（表 46/50）。
  - 表 52 设置多边形区域体：本就是一个区域项，无设置属性/总数外壳：
    区域ID DWORD、区域属性 WORD、条件字段（bit0 起止时间 BCD[6]×2；
    bit1 最高速度 WORD、超速持续时间 BYTE）、区域总顶点数 WORD、顶点项
    （表 53：纬度 DWORD+经度 DWORD，按声明数量读取，不擅设最小顶点数）、
    （bit1）夜间最高速度 WORD、名称长度 WORD、区域名称 STRING。
  - 表 55 设置路线体：无设置属性外壳：路线ID DWORD、路线属性 WORD、
    （bit0）起止时间 BCD[6]×2、路线总拐点数 WORD、拐点项（表 57：
    拐点ID/路段ID/经纬度/路段宽度/路段属性，路段属性 bit0 控制行驶过长
    与不足阈值 WORD×2，bit1 控制路段最高速度 WORD、超速持续时间 BYTE、
    2019 新增的路段夜间最高速度 WORD）、名称长度 WORD、路线名称 STRING。
  - 区域属性表 47：bit0 时间、bit1 限速（同进同出控制最高速度、超速持续
    时间、夜间最高速度）、保留位 bit9～13；路线属性表 56：bit0 时间、
    保留位 bit1、bit6～15；路段属性表 58：bit0 时间、bit1 限速、保留位
    bit4～7。保留位非零仅告警 RESERVED_BIT 并保留原值/原始字节，不改变
    字段边界。未知设置属性告警 UNKNOWN_ENUM 后按原结构继续。
  - 名称 STRING 按 GBK 严格解码；失败时 readers 保留原始字节并记录
    INVALID_ENCODING（非致命 error，整体转 partial）。

DATA 项收拢为带 children 的 DATA[i] 父字段；其子字段偏移均为帧内绝对偏移。
截断/非法 BCD 由 readers 抛 BodyError，经 decode_with 转 partial，已读出的
部分条目仍收拢在对应父字段内；已确认字段之后的剩余字节由 full() 原样保留为
“未归属的尾部字节”并告警 BODY_TRAILING_BYTES，转 partial。

导出：SCHEMAS 仅含 2019 的 0x8608 与 0x0608 两个 Schema。
"""
from __future__ import annotations

from typing import Callable

from ...diagnostics import RESERVED_BIT, SOURCE_ERRATUM, UNKNOWN_ENUM
from ...readers import BodyCursor, BodyError, PartialStop
from ...report import BodyResult, Field
from ._base import Schema, schema


# ---------------------------------------------------------------- 枚举/属性位
_QUERY_TYPE_LABELS = {
    1: "查询圆形区域数据",
    2: "查询矩形区域数据",
    3: "查询多边形区域数据",
    4: "查询线路数据",
}

_SET_ATTR_LABELS = {0: "更新区域", 1: "追加区域", 2: "修改区域"}

# 区域属性 WORD（表 47）
_REGION_ATTR_TIME = 0x0001       # bit0：起止时间
_REGION_ATTR_SPEED = 0x0002      # bit1：限速（最高速度/超速持续时间/夜间最高速度）
_REGION_ATTR_RESERVED = 0x3E00   # bit9～13 保留

# 路线属性 WORD（表 56）
_ROUTE_ATTR_TIME = 0x0001        # bit0：起止时间
_ROUTE_ATTR_RESERVED = 0xFFC2    # bit1 保留 + bit6～15 保留

# 路段属性 BYTE（表 58）
_SEGMENT_ATTR_TIME = 0x01        # bit0：行驶时间（过长/不足阈值）
_SEGMENT_ATTR_SPEED = 0x02       # bit1：限速（含 2019 路段夜间最高速度）
_SEGMENT_ATTR_RESERVED = 0xF0    # bit4～7 保留

_DATA_ERRATUM = (
    "2019 表61 将 DATA1/DATA2/…… 的“数据类型”印为 DWORD、“起始字节”印为"
    " 5/9/n，与同行描述“该数据格式为表45/49/52/55 设置…消息体数据格式”"
    "冲突：设置消息体为变长结构，DATA 项不可能固定为 4 字节。按描述连续读取："
    "DATA1 起于 @5，后续项紧接前一项实际末尾；数据类型列与固定起始偏移"
    "按表模板笔误处理。"
)

_DATA_NOTES = {
    1: "表61 DATA 项；内层按表45 设置圆形区域消息体数据格式"
       "（设置属性+区域总数+圆形区域项）",
    2: "表61 DATA 项；内层按表49 设置矩形区域消息体数据格式"
       "（设置属性+区域总数+矩形区域项）",
    3: "表61 DATA 项；内层按表52 设置多边形区域消息体数据格式"
       "（单个多边形区域体）",
    4: "表61 DATA 项；内层按表55 设置路线消息体数据格式（单条路线体）",
}


# ---------------------------------------------------------------- 列表项分组
def _close_group(r: BodyCursor, name: str, start_pos: int, start_off: int,
                 start_index: int, value, note: str = "") -> Field | None:
    """把本次条目已读出的字段收拢为一个带 children 的父字段。"""
    if r.pos == start_pos and len(r.fields) == start_index:
        return None
    children = r.fields[start_index:]
    del r.fields[start_index:]
    raw = r.data[start_pos:r.pos]
    return r.add_field(Field(name=name, raw=raw, value=value, note=note,
                             offset=start_off, children=children))


def _group(r: BodyCursor, name: str, parse: Callable[[], str],
           note: str = "") -> Field | None:
    """解析一个可变长条目；中途截断时也把已读字段归入该条目再抛出。"""
    start_pos = r.pos
    start_off = r.offset
    start_index = len(r.fields)
    try:
        value = parse()
    except (BodyError, PartialStop):
        _close_group(r, name, start_pos, start_off, start_index, None, note)
        raise
    return _close_group(r, name, start_pos, start_off, start_index, value, note)


# ------------------------------------------------------------ 公共字段读取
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


def _read_region_attr(r: BodyCursor) -> int:
    """区域属性 WORD（2019 表 47）；保留位只告警，位值决定条件字段。"""
    off = r.offset
    attr = r.u16("区域属性")
    has_time = bool(attr & _REGION_ATTR_TIME)
    has_speed = bool(attr & _REGION_ATTR_SPEED)
    reserved = attr & _REGION_ATTR_RESERVED
    flags = [
        "bit0=1 含起始/结束时间" if has_time else "bit0=0 无起始/结束时间",
        "bit1=1 含最高速度/超速持续时间/夜间最高速度" if has_speed
        else "bit1=0 无最高速度/超速持续时间/夜间最高速度",
        "bit2~8、14、15 为报警及开关位",
    ]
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


def _read_route_attr(r: BodyCursor) -> int:
    """路线属性 WORD（2019 表 56）。"""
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


def _read_segment_attr(r: BodyCursor) -> int:
    """路段属性 BYTE（2019 表 58）。"""
    off = r.offset
    attr = r.u8("路段属性")
    has_time = bool(attr & _SEGMENT_ATTR_TIME)
    has_speed = bool(attr & _SEGMENT_ATTR_SPEED)
    reserved = attr & _SEGMENT_ATTR_RESERVED
    flags = [
        "bit0=1 含路段行驶过长/不足阈值" if has_time
        else "bit0=0 无路段行驶过长/不足阈值",
        "bit1=1 含路段最高速度/超速持续时间/夜间最高速度" if has_speed
        else "bit1=0 无路段最高速度/超速持续时间/夜间最高速度",
        "bit2/bit3 为南北纬、东西经标志",
    ]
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


def _read_name(r: BodyCursor, name: str) -> int:
    """2019 名称：名称长度 WORD（字节数）+ 名称 STRING（GBK）。"""
    n = r.u16("名称长度", note="WORD；名称的字节数 n（非字符数）")
    r.string(n, name, encoding="gbk")
    last = r.last()
    if last is not None and last.name == name:
        last.note = "GBK；空名称（n=0）" if n == 0 else f"GBK；按名称长度读取 {n} 字节"
    return n


# ------------------------------------------------------------ 圆形（表 46）
def _read_circle_item(r: BodyCursor) -> str:
    area_id = r.u32("区域ID", note="DWORD；区域标识（无符号大端）")
    attr = _read_region_attr(r)
    r.u32("中心点纬度", note="DWORD；度×10^6，精确到百万分之一度；南北纬见区域属性 bit6")
    r.u32("中心点经度", note="DWORD；度×10^6，精确到百万分之一度；东西经见区域属性 bit7")
    r.u32("半径", note="DWORD；单位米（m）")
    if attr & _REGION_ATTR_TIME:
        _read_region_time(r)
    if attr & _REGION_ATTR_SPEED:
        r.u16("最高速度", note="WORD；单位 km/h")
        r.u8("超速持续时间", note="BYTE；单位秒（s）")
        r.u16("夜间最高速度", note="WORD；单位 km/h；2019 新增，位于超速持续时间之后")
    _read_name(r, "区域名称")
    return f"区域ID={area_id}"


# ------------------------------------------------------------ 矩形（表 50）
def _read_rect_item(r: BodyCursor) -> str:
    area_id = r.u32("区域ID", note="DWORD；区域标识（无符号大端）")
    attr = _read_region_attr(r)
    r.u32("左上点纬度", note="DWORD；度×10^6，精确到百万分之一度")
    r.u32("左上点经度", note="DWORD；度×10^6，精确到百万分之一度")
    r.u32("右下点纬度", note="DWORD；度×10^6，精确到百万分之一度")
    r.u32("右下点经度", note="DWORD；度×10^6，精确到百万分之一度")
    if attr & _REGION_ATTR_TIME:
        _read_region_time(r)
    if attr & _REGION_ATTR_SPEED:
        r.u16("最高速度", note="WORD；单位 km/h")
        r.u8("超速持续时间", note="BYTE；单位秒（s）")
        r.u16("夜间最高速度", note="WORD；单位 km/h；2019 新增，位于超速持续时间之后")
    _read_name(r, "区域名称")
    return f"区域ID={area_id}"


# ------------------------------------------------------- 圆形/矩形设置体外壳
def _read_set_region_data(r: BodyCursor, kind: str,
                          item_reader: Callable[[BodyCursor], str],
                          item_note: str) -> str:
    """表 45/49 设置体：设置属性 + 区域总数 + 区域项。"""
    set_attr = _read_set_attr(r)
    total = r.u8("区域总数", note=f"BYTE；后随该数量的{kind}区域项")
    for i in range(1, total + 1):
        _group(r, f"区域项[{i}]", lambda: item_reader(r), item_note)
    return f"设置{kind}区域消息体（设置属性={set_attr}，区域总数={total}）"


def _read_circle_data(r: BodyCursor) -> str:
    return _read_set_region_data(
        r, "圆形", _read_circle_item,
        "表46 圆形区域项：区域ID、区域属性、中心点/半径、条件字段与名称",
    )


def _read_rect_data(r: BodyCursor) -> str:
    return _read_set_region_data(
        r, "矩形", _read_rect_item,
        "表50 矩形区域项：区域ID、区域属性、四角经纬度、条件字段与名称",
    )


# ------------------------------------------------------------ 多边形（表 52）
def _read_vertex_item(r: BodyCursor) -> str:
    lat = r.u32("顶点纬度", note="DWORD；度×10^6，精确到百万分之一度")
    lon = r.u32("顶点经度", note="DWORD；度×10^6，精确到百万分之一度")
    return f"纬度={lat}, 经度={lon}"


def _read_polygon_data(r: BodyCursor) -> str:
    area_id = r.u32("区域ID", note="DWORD；区域标识（无符号大端）")
    attr = _read_region_attr(r)
    if attr & _REGION_ATTR_TIME:
        _read_region_time(r)
    if attr & _REGION_ATTR_SPEED:
        r.u16("最高速度", note="WORD；单位 km/h")
        r.u8("超速持续时间", note="BYTE；单位秒（s）")
    count = r.u16(
        "区域总顶点数",
        note="WORD；原文未规定最小顶点数，按该数量逐项读取顶点项（每项 8 字节）",
    )
    for i in range(1, count + 1):
        _group(r, f"顶点项[{i}]", lambda: _read_vertex_item(r),
               "表53 顶点项：顶点纬度 DWORD + 顶点经度 DWORD，共 8 字节")
    if attr & _REGION_ATTR_SPEED:
        r.u16(
            "夜间最高速度",
            note="WORD；单位 km/h；2019 新增，位于全部顶点项之后，受区域属性 bit1 控制",
        )
    _read_name(r, "区域名称")
    return f"设置多边形区域消息体；区域ID={area_id}"


# ------------------------------------------------------------ 路线（表 55/57）
def _read_waypoint_item(r: BodyCursor) -> str:
    wid = r.u32("拐点ID", note="DWORD；拐点标识（无符号大端）")
    sid = r.u32("路段ID", note="DWORD；路段标识（无符号大端）")
    r.u32("拐点纬度", note="DWORD；度×10^6；南北纬见路段属性 bit2")
    r.u32("拐点经度", note="DWORD；度×10^6；东西经见路段属性 bit3")
    r.u8("路段宽度", note="BYTE；单位米（m），路段为该拐点到下一拐点")
    attr = _read_segment_attr(r)
    if attr & _SEGMENT_ATTR_TIME:
        r.u16("路段行驶过长阈值", note="WORD；单位秒（s）")
        r.u16("路段行驶不足阈值", note="WORD；单位秒（s）")
    if attr & _SEGMENT_ATTR_SPEED:
        r.u16("路段最高速度", note="WORD；单位 km/h")
        r.u8("路段超速持续时间", note="BYTE；单位秒（s）")
        r.u16(
            "路段夜间最高速度",
            note="WORD；单位 km/h；2019 新增，位于路段超速持续时间之后",
        )
    return f"拐点ID={wid}, 路段ID={sid}"


def _read_route_data(r: BodyCursor) -> str:
    route_id = r.u32("路线ID", note="DWORD；路线标识（无符号大端）")
    attr = _read_route_attr(r)
    if attr & _ROUTE_ATTR_TIME:
        _read_region_time(r)
    count = r.u16(
        "路线总拐点数",
        note="WORD；后随该数量的拐点项（每项长度随路段属性变化）",
    )
    for i in range(1, count + 1):
        _group(r, f"拐点项[{i}]", lambda: _read_waypoint_item(r),
               "表57 路线拐点项：位置、路段属性及条件字段"
               "（bit1 含路段夜间最高速度）")
    _read_name(r, "路线名称")
    return f"设置路线消息体；路线ID={route_id}"


_DATA_READERS: dict[int, Callable[[BodyCursor], str]] = {
    1: _read_circle_data,
    2: _read_rect_data,
    3: _read_polygon_data,
    4: _read_route_data,
}


# ------------------------------------------------------------ 0x8608 查询
def _decode_8608(r: BodyCursor) -> BodyResult:
    type_off = r.offset
    qtype = r.u8("查询类型")
    label = _QUERY_TYPE_LABELS.get(qtype)
    if label is None:
        r.note_last(
            "BYTE；原文仅定义 1=查询圆形区域数据、2=查询矩形区域数据、"
            f"3=查询多边形区域数据、4=查询线路数据；当前 {qtype} 未定义，"
            f"保留原值并继续读取后续固定结构"
        )
        r.warn(
            UNKNOWN_ENUM,
            f"查询类型值 {qtype}（0x{qtype:02X}）不在表60 定义的 1~4 内；"
            f"已保留原始值并继续按固定结构读取数量与 ID",
            type_off, type_off + 1,
        )
    else:
        r.note_last(f"BYTE；表60 查询类型：{qtype}={label}")
    count = r.u32(
        "要查询的区域或线路的ID数量",
        note="DWORD；0 表示查询所有区域或线路数据，大于 0 表示后面跟随"
             "该数量的区域或线路 ID",
    )
    if count:
        r.note_last(f"共 {count} 个 ID")
    else:
        r.note_last("0 表示查询所有区域或线路数据，后面不跟随 ID")
    for index in range(1, count + 1):
        r.u32(
            f"ID[{index}]",
            note="DWORD；要查询的区域或线路 ID（无符号大端，按原文顺序排列）",
        )
    return r.full()


# ------------------------------------------------------------ 0x0608 应答
def _decode_0608(r: BodyCursor) -> BodyResult:
    type_off = r.offset
    qtype = r.u8("查询类型")
    label = _QUERY_TYPE_LABELS.get(qtype)
    if label is None:
        r.note_last(
            "BYTE；原文表61 写“同表45-1 的查询类型”（全文无表45-1，表60 才"
            f"定义查询类型 1~4）；当前 {qtype} 未定义，保留原值"
        )
    else:
        r.note_last(
            "BYTE；原文表61 写“同表45-1 的查询类型”（全文无表45-1，按表60 "
            f"的 1~4 解释）；{qtype}={label}"
        )
    count = r.u32(
        "查询返回的数据数量",
        note="DWORD；表示后面跟随查询返回的区域或线路数据（DATA 项）数量",
    )
    if count == 0:
        if label is None:
            r.warn(
                UNKNOWN_ENUM,
                f"查询类型值 {qtype}（0x{qtype:02X}）不在表60 定义的 1~4 内；"
                f"查询返回的数据数量为 0，无 DATA 项，保留原值并判完整",
                type_off, type_off + 1,
            )
        return r.full()
    if label is None:
        return r.partial_rest(
            "未知查询类型对应的 DATA 数据（原始字节）",
            UNKNOWN_ENUM,
            f"查询类型值 {qtype}（0x{qtype:02X}）不在表60 定义的 1~4 内，"
            f"无法确定后续 {count} 个 DATA 项的数据格式与边界；"
            f"固定头之后的 {r.remaining} 字节按原始字节保留，不猜测",
            note="查询类型未定义，DATA 项格式及长度未知；仅保留原始字节",
        )
    reader = _DATA_READERS[qtype]
    note = _DATA_NOTES[qtype]
    r.info(SOURCE_ERRATUM, _DATA_ERRATUM, r.offset, None)
    for index in range(1, count + 1):
        _group(r, f"DATA[{index}]", lambda: reader(r), note)
    return r.full()


# ---------------------------------------------------------------- 注册（仅 2019）
@schema("2019", 0x8608, "查询区域或线路数据")
def query_region_route_data_2019(r: BodyCursor) -> BodyResult:
    return _decode_8608(r)


@schema("2019", 0x0608, "查询区域或线路数据应答")
def query_region_route_data_response_2019(r: BodyCursor) -> BodyResult:
    return _decode_0608(r)


SCHEMAS: list[Schema] = [
    query_region_route_data_2019,
    query_region_route_data_response_2019,
]

__all__ = ["SCHEMAS"]
