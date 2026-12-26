"""0x8608 查询区域或线路数据 / 0x0608 应答（JT/T 808-2019 表 60、61）测试。

期望字节按原文表独立构造，不复用生产解码辅助：
- 表 60：查询类型 BYTE@0（1 圆形/2 矩形/3 多边形/4 线路）；ID 数量 DWORD@1
  （0=查询所有不跟 ID；>0 后跟该数量 DWORD ID@5、@9……）。
- 表 61：查询类型 BYTE@0；返回数据数量 DWORD@1；之后 DATA 项按类型整段复用
  表 45 设置圆形区域 / 表 49 设置矩形区域 / 表 52 设置多边形区域 / 表 55
  设置路线消息体格式。表 61 无应答流水号，DATA1 的 DWORD 类型/固定偏移是
  原文笔误，按描述读变长整段并附 SOURCE_ERRATUM。
- 2013 参考版表 B.1 无这两条 ID，本模块仅登记 2019。
"""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from msgcheck.diagnostics import (  # noqa: E402
    BODY_TRAILING_BYTES, BODY_TRUNCATED, ERROR, INFO, INVALID_BCD,
    INVALID_ENCODING, RESERVED_BIT, SOURCE_ERRATUM, UNKNOWN_ENUM, WARNING,
)
from msgcheck.jt808.schemas import get_schema, region_query  # noqa: E402
from msgcheck.jt808.schemas._base import Schema, decode_schema  # noqa: E402
from msgcheck.readers import DecodeContext, decode_with  # noqa: E402
from msgcheck.report import BODY_FULL, BODY_PARTIAL  # noqa: E402


SCHEMA_MAP = {
    (item.version, item.message_id): item for item in region_query.SCHEMAS
}
REQ_NAME = "查询区域或线路数据"
ACK_NAME = "查询区域或线路数据应答"

# --------------------------------------------------------------- 独立报文构造
TIME_START = bytes.fromhex("260102083000")
TIME_END = bytes.fromhex("260102180000")
START_DIGITS = "260102083000"
END_DIGITS = "260102180000"


def u16(value: int) -> bytes:
    return struct.pack(">H", value)


def u32(value: int) -> bytes:
    return struct.pack(">I", value)


def _name_bytes(name) -> bytes:
    return name if isinstance(name, bytes) else name.encode("gbk")


def request_body(qtype: int, ids=()) -> bytes:
    return bytes([qtype]) + u32(len(ids)) + b"".join(u32(i) for i in ids)


def response_body(qtype: int, datas=()) -> bytes:
    return bytes([qtype]) + u32(len(datas)) + b"".join(datas)


def set_region_body(set_attr: int, items) -> bytes:
    """表 45/49：设置属性 BYTE + 区域总数 BYTE + 区域项。"""
    return bytes([set_attr, len(items)]) + b"".join(items)


def circle_item(area_id=1, attr=0, lat=39904500, lon=116407200, radius=500,
                speed=80, duration=10, night=60, name="") -> bytes:
    """表 46 圆形区域项。attr bit0 起止时间；bit1 速度三项。"""
    out = u32(area_id) + u16(attr) + u32(lat) + u32(lon) + u32(radius)
    if attr & 0x01:
        out += TIME_START + TIME_END
    if attr & 0x02:
        out += u16(speed) + bytes([duration]) + u16(night)
    nb = _name_bytes(name)
    return out + u16(len(nb)) + nb


def rect_item(area_id=2, attr=0, top_left=(39904500, 116407200),
              bottom_right=(39903500, 116407000), speed=90, duration=15,
              night=70, name="") -> bytes:
    """表 50 矩形区域项。attr bit0 起止时间；bit1 速度三项。"""
    out = (u32(area_id) + u16(attr) + u32(top_left[0]) + u32(top_left[1])
           + u32(bottom_right[0]) + u32(bottom_right[1]))
    if attr & 0x01:
        out += TIME_START + TIME_END
    if attr & 0x02:
        out += u16(speed) + bytes([duration]) + u16(night)
    nb = _name_bytes(name)
    return out + u16(len(nb)) + nb


def polygon_body(area_id=0x11223344, attr=0, vertices=((39904500, 116407200),),
                 speed=60, duration=20, night=45, name="") -> bytes:
    """表 52 设置多边形区域消息体：ID、属性、条件字段、顶点、夜间速度、名称。"""
    out = u32(area_id) + u16(attr)
    if attr & 0x01:
        out += TIME_START + TIME_END
    if attr & 0x02:
        out += u16(speed) + bytes([duration])
    out += u16(len(vertices))
    for lat, lon in vertices:
        out += u32(lat) + u32(lon)
    if attr & 0x02:
        out += u16(night)
    nb = _name_bytes(name)
    return out + u16(len(nb)) + nb


def waypoint_item(wid=1, sid=10, lat=39904500, lon=116407200, width=8,
                  attr=0, long_thr=300, short_thr=60, speed=80,
                  duration=10, night=55) -> bytes:
    """表 57 路线拐点项（2019）。attr bit0 阈值两项；bit1 速度三项。"""
    out = u32(wid) + u32(sid) + u32(lat) + u32(lon) + bytes([width, attr])
    if attr & 0x01:
        out += u16(long_thr) + u16(short_thr)
    if attr & 0x02:
        out += u16(speed) + bytes([duration]) + u16(night)
    return out


def route_body(route_id=0x55667788, attr=0, waypoints=(), name="") -> bytes:
    """表 55 设置路线消息体：ID、属性、条件时间、拐点项、名称。"""
    out = u32(route_id) + u16(attr)
    if attr & 0x01:
        out += TIME_START + TIME_END
    out += u16(len(waypoints)) + b"".join(waypoints)
    nb = _name_bytes(name)
    return out + u16(len(nb)) + nb


# --------------------------------------------------------------- 断言辅助
def decode(version: str, message_id: int, body: bytes, *, base_offset=0):
    item = SCHEMA_MAP[(version, message_id)]
    return decode_schema(item, body, version=version, message_id=message_id,
                         base_offset=base_offset)


def codes(result):
    return [diag.code for diag in result.diagnostics]


def field_names(fields):
    return [item.name for item in fields]


def values(fields):
    return [item.value for item in fields]


def has_cjk(text: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in text)


def _check_field(case: unittest.TestCase, item, body: bytes, base: int):
    case.assertEqual(item.length, len(item.raw), item.name)
    start = item.offset - base
    case.assertEqual(item.raw, body[start:start + item.length], item.name)
    case.assertTrue(item.note and has_cjk(item.note), item.name)
    if item.children:
        case.assertEqual(b"".join(c.raw for c in item.children), item.raw,
                         f"{item.name} 子字段未恰好覆盖父原始字节")
        cursor = item.offset
        for child in item.children:
            case.assertEqual(child.offset, cursor, child.name)
            _check_field(case, child, body, base)
            cursor += child.length
        case.assertEqual(cursor, item.offset + item.length, item.name)


def check_partition(case: unittest.TestCase, result, body: bytes, base=0):
    """顶层/嵌套字段按顺序无重叠无空隙覆盖消息体与各父字段；注释非空。"""
    cursor = base
    for item in result.fields:
        case.assertEqual(item.offset, cursor, item.name)
        _check_field(case, item, body, base)
        cursor += item.length
    case.assertEqual(cursor, base + len(body))


# 各结构的期望字段名（按原文表顺序）
CIRCLE_FULL = ["区域ID", "区域属性", "中心点纬度", "中心点经度", "半径",
               "起始时间", "结束时间", "最高速度", "超速持续时间",
               "夜间最高速度", "名称长度", "区域名称"]
CIRCLE_PLAIN = ["区域ID", "区域属性", "中心点纬度", "中心点经度", "半径",
                "名称长度", "区域名称"]
RECT_FULL = ["区域ID", "区域属性", "左上点纬度", "左上点经度", "右下点纬度",
             "右下点经度", "起始时间", "结束时间", "最高速度", "超速持续时间",
             "夜间最高速度", "名称长度", "区域名称"]
RECT_PLAIN = ["区域ID", "区域属性", "左上点纬度", "左上点经度", "右下点纬度",
              "右下点经度", "名称长度", "区域名称"]
VERTEX_NAMES = ["顶点纬度", "顶点经度"]
POLY_FULL = ["区域ID", "区域属性", "起始时间", "结束时间", "最高速度",
             "超速持续时间", "区域总顶点数", "顶点项[1]", "顶点项[2]",
             "顶点项[3]", "夜间最高速度", "名称长度", "区域名称"]
POLY_PLAIN = ["区域ID", "区域属性", "区域总顶点数", "顶点项[1]",
              "名称长度", "区域名称"]
ROUTE_FULL = ["路线ID", "路线属性", "起始时间", "结束时间", "路线总拐点数",
              "拐点项[1]", "拐点项[2]", "名称长度", "路线名称"]
ROUTE_PLAIN = ["路线ID", "路线属性", "路线总拐点数", "拐点项[1]", "拐点项[2]",
               "名称长度", "路线名称"]
WP_PREFIX = ["拐点ID", "路段ID", "拐点纬度", "拐点经度", "路段宽度", "路段属性"]
WP_FULL = WP_PREFIX + ["路段行驶过长阈值", "路段行驶不足阈值", "路段最高速度",
                       "路段超速持续时间", "路段夜间最高速度"]
WP_TIME = WP_PREFIX + ["路段行驶过长阈值", "路段行驶不足阈值"]
WP_SPEED = WP_PREFIX + ["路段最高速度", "路段超速持续时间", "路段夜间最高速度"]
WP_PLAIN = WP_PREFIX


# ================================================================ 注册/版本
class RegistryAndVersionTests(unittest.TestCase):
    def test_exported_schemas_are_exactly_two_2019_entries(self):
        self.assertEqual(len(region_query.SCHEMAS), 2)
        keys = [(s.version, s.message_id) for s in region_query.SCHEMAS]
        self.assertEqual(keys, [("2019", 0x8608), ("2019", 0x0608)])
        for item in region_query.SCHEMAS:
            self.assertIsInstance(item, Schema)
            self.assertEqual(item.version, "2019")
        self.assertEqual(SCHEMA_MAP[("2019", 0x8608)].name, REQ_NAME)
        self.assertEqual(SCHEMA_MAP[("2019", 0x0608)].name, ACK_NAME)
        self.assertIsNone(get_schema("2013", 0x8608))
        self.assertIsNone(get_schema("2013", 0x0608))
        self.assertNotIn(("2013", 0x8608), SCHEMA_MAP)
        self.assertNotIn(("2013", 0x0608), SCHEMA_MAP)
        self.assertEqual({v for v, _ in SCHEMA_MAP}, {"2019"})
        self.assertIsNot(SCHEMA_MAP[("2019", 0x8608)].decoder,
                         SCHEMA_MAP[("2019", 0x0608)].decoder)

    def test_decode_with_directly_for_both_messages(self):
        req_item = SCHEMA_MAP[("2019", 0x8608)]
        req = request_body(1, [7, 8])
        ctx = DecodeContext(version="2019", profile="core", message_id=0x8608,
                            base_offset=17, envelope="jt808-2019")
        res = decode_with(req_item.decoder, req, ctx, req_item.name)
        self.assertEqual((res.name, res.status), (REQ_NAME, BODY_FULL))
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "要查询的区域或线路的ID数量",
                          "ID[1]", "ID[2]"])
        self.assertEqual([f.offset for f in res.fields], [17, 18, 22, 26])
        self.assertEqual(res.diagnostics, [])
        check_partition(self, res, req, base=17)

        ack_item = SCHEMA_MAP[("2019", 0x0608)]
        data = set_region_body(1, [circle_item(area_id=5, attr=0, lat=1,
                                               lon=2, radius=3, name="A")])
        ack = response_body(1, [data])
        dctx = DecodeContext(version="2019", profile="core",
                             message_id=0x0608, base_offset=17,
                             envelope="jt808-2019")
        ares = decode_with(ack_item.decoder, ack, dctx, ack_item.name)
        self.assertEqual((ares.name, ares.status), (ACK_NAME, BODY_FULL))
        self.assertEqual(codes(ares), [SOURCE_ERRATUM])
        self.assertEqual(ares.fields[2].name, "DATA[1]")
        self.assertEqual(ares.fields[2].offset, 22)
        check_partition(self, ares, ack, base=17)


# ================================================================ 0x8608 查询
class Request8608Tests(unittest.TestCase):
    def test_single_id_for_all_four_types(self):
        labels = {
            1: "查询圆形区域数据", 2: "查询矩形区域数据",
            3: "查询多边形区域数据", 4: "查询线路数据",
        }
        for qtype in (1, 2, 3, 4):
            with self.subTest(qtype=qtype):
                body = request_body(qtype, [0x01020304])
                self.assertEqual(len(body), 9)
                res = decode("2019", 0x8608, body)
                self.assertEqual((res.name, res.status), (REQ_NAME, BODY_FULL))
                self.assertEqual(res.diagnostics, [])
                self.assertEqual(field_names(res.fields),
                                 ["查询类型", "要查询的区域或线路的ID数量", "ID[1]"])
                self.assertEqual(values(res.fields), [qtype, 1, 0x01020304])
                self.assertEqual([f.raw for f in res.fields],
                                 [bytes([qtype]), u32(1), u32(0x01020304)])
                self.assertEqual([f.offset for f in res.fields], [0, 1, 5])
                self.assertEqual([f.length for f in res.fields], [1, 4, 4])
                self.assertIn(labels[qtype], res.fields[0].note)
                self.assertIn("DWORD", res.fields[1].note)
                check_partition(self, res, body)

    def test_multiple_ids_offsets_and_dword_boundaries(self):
        ids = [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]
        for qtype in (1, 2, 3, 4):
            with self.subTest(qtype=qtype):
                body = request_body(qtype, ids)
                self.assertEqual(len(body), 5 + 4 * len(ids))
                res = decode("2019", 0x8608, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                self.assertEqual(field_names(res.fields),
                                 ["查询类型", "要查询的区域或线路的ID数量"]
                                 + [f"ID[{i}]" for i in range(1, 6)])
                self.assertEqual(values(res.fields), [qtype, 5] + ids)
                self.assertEqual([f.offset for f in res.fields],
                                 [0, 1, 5, 9, 13, 17, 21])
                self.assertEqual([f.raw for f in res.fields][2:],
                                 [u32(v) for v in ids])
                self.assertIn("共 5 个 ID", res.fields[1].note)
                check_partition(self, res, body)

    def test_zero_count_means_query_all_and_has_no_ids(self):
        for qtype in (1, 2, 3, 4):
            with self.subTest(qtype=qtype):
                body = bytes([qtype]) + u32(0)
                res = decode("2019", 0x8608, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                self.assertEqual(field_names(res.fields),
                                 ["查询类型", "要查询的区域或线路的ID数量"])
                self.assertEqual(values(res.fields), [qtype, 0])
                self.assertEqual([f.offset for f in res.fields], [0, 1])
                self.assertEqual([f.length for f in res.fields], [1, 4])
                self.assertIn("0 表示查询所有区域或线路数据",
                              res.fields[1].note)
                check_partition(self, res, body)

    def test_unknown_query_type_warns_but_keeps_fixed_structure(self):
        for bad in (0, 5, 6, 0x7F, 0xFF):
            for ids in ([], [7, 0x80000000]):
                with self.subTest(qtype=bad, ids=ids):
                    body = request_body(bad, ids)
                    res = decode("2019", 0x8608, body)
                    self.assertEqual(res.status, BODY_FULL)
                    self.assertEqual(codes(res), [UNKNOWN_ENUM])
                    diag = res.diagnostics[0]
                    self.assertEqual((diag.severity, diag.layer),
                                     (WARNING, "body"))
                    self.assertEqual((diag.start, diag.end), (0, 1))
                    self.assertEqual(field_names(res.fields),
                                     ["查询类型", "要查询的区域或线路的ID数量"]
                                     + [f"ID[{i}]"
                                        for i in range(1, len(ids) + 1)])
                    self.assertEqual(values(res.fields),
                                     [bad, len(ids)] + list(ids))
                    self.assertEqual(res.fields[0].raw, bytes([bad]))
                    self.assertIn("未定义", res.fields[0].note)
                    self.assertIn("保留原始值", diag.message)
                    check_partition(self, res, body)

    def test_truncation_is_reader_error_and_keeps_partial_fields(self):
        with self.subTest(case="empty"):
            res = decode("2019", 0x8608, b"")
            self.assertEqual((res.name, res.status), (REQ_NAME, BODY_PARTIAL))
            self.assertEqual(res.fields, [])
            self.assertEqual(codes(res), [BODY_TRUNCATED])
            self.assertEqual(res.diagnostics[0].severity, ERROR)
            self.assertEqual(res.diagnostics[0].start, 0)
        with self.subTest(case="missing count"):
            res = decode("2019", 0x8608, b"\x01")
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(field_names(res.fields), ["查询类型"])
            self.assertEqual(codes(res), [BODY_TRUNCATED])
            self.assertEqual(res.diagnostics[0].start, 1)
            check_partition(self, res, b"\x01")
        with self.subTest(case="partial second id"):
            body = bytes([1]) + u32(2) + u32(10) + b"\x00\x00"
            res = decode("2019", 0x8608, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(field_names(res.fields),
                             ["查询类型", "要查询的区域或线路的ID数量",
                              "ID[1]", "错误后未继续解析的字节"])
            self.assertEqual(values(res.fields)[:3], [1, 2, 10])
            self.assertEqual(codes(res), [BODY_TRUNCATED])
            self.assertEqual(res.diagnostics[0].severity, ERROR)
            self.assertEqual(res.diagnostics[0].start, 9)
            self.assertEqual((res.fields[-1].offset, res.fields[-1].raw),
                             (9, b"\x00\x00"))
            check_partition(self, res, body)

    def test_trailing_bytes_are_preserved_and_make_partial(self):
        with self.subTest(case="after id"):
            body = request_body(2, [7]) + b"\xAA\xBB"
            res = decode("2019", 0x8608, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(codes(res), [BODY_TRAILING_BYTES])
            diag = res.diagnostics[0]
            self.assertEqual((diag.severity, diag.start, diag.end),
                             (WARNING, 9, None))
            self.assertEqual(field_names(res.fields),
                             ["查询类型", "要查询的区域或线路的ID数量",
                              "ID[1]", "未归属的尾部字节"])
            self.assertEqual(values(res.fields)[:3], [2, 1, 7])
            self.assertEqual((res.fields[-1].offset, res.fields[-1].raw),
                             (9, b"\xAA\xBB"))
            check_partition(self, res, body)
        with self.subTest(case="after zero count"):
            body = bytes([1]) + u32(0) + b"\xCC"
            res = decode("2019", 0x8608, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(codes(res), [BODY_TRAILING_BYTES])
            self.assertEqual(res.diagnostics[0].start, 5)
            self.assertEqual(field_names(res.fields),
                             ["查询类型", "要查询的区域或线路的ID数量",
                              "未归属的尾部字节"])
            self.assertEqual((res.fields[-1].offset, res.fields[-1].raw),
                             (5, b"\xCC"))
            check_partition(self, res, body)

    def test_base_offset_shifts_fields_and_warnings(self):
        body = request_body(9, [0x11223344]) + b"\xEE"
        res = decode("2019", 0x8608, body, base_offset=17)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(codes(res), [UNKNOWN_ENUM, BODY_TRAILING_BYTES])
        self.assertEqual([d.start for d in res.diagnostics], [17, 26])
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "要查询的区域或线路的ID数量",
                          "ID[1]", "未归属的尾部字节"])
        self.assertEqual([f.offset for f in res.fields], [17, 18, 22, 26])
        self.assertEqual(values(res.fields)[:3], [9, 1, 0x11223344])
        check_partition(self, res, body, base=17)


# ================================================================ 0x0608 应答
class Response0608Tests(unittest.TestCase):
    def test_empty_data_count_for_all_types_is_clean_full(self):
        for qtype in (1, 2, 3, 4):
            with self.subTest(qtype=qtype):
                body = bytes([qtype]) + u32(0)
                res = decode("2019", 0x0608, body)
                self.assertEqual((res.name, res.status), (ACK_NAME, BODY_FULL))
                self.assertEqual(res.diagnostics, [])
                self.assertEqual(field_names(res.fields),
                                 ["查询类型", "查询返回的数据数量"])
                self.assertEqual(values(res.fields), [qtype, 0])
                self.assertEqual([f.offset for f in res.fields], [0, 1])
                self.assertIn("表45-1", res.fields[0].note)
                self.assertIn("表60", res.fields[0].note)
                check_partition(self, res, body)

    def test_circle_single_data_full_layout_and_values(self):
        item = circle_item(
            area_id=0x01020304, attr=0x0003, lat=39904500, lon=116407200,
            radius=500, speed=80, duration=10, night=60, name="禁行区域A",
        )
        data = set_region_body(1, [item])
        body = response_body(1, [data])
        self.assertEqual(body[:5], b"\x01" + u32(1))
        res = decode("2019", 0x0608, body)
        self.assertEqual((res.name, res.status), (ACK_NAME, BODY_FULL))
        self.assertEqual(codes(res), [SOURCE_ERRATUM])
        diag = res.diagnostics[0]
        self.assertEqual((diag.severity, diag.layer, diag.start, diag.end),
                         (INFO, "body", 5, None))
        self.assertIn("DWORD", diag.message)
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量", "DATA[1]"])
        self.assertEqual(values(res.fields),
                         [1, 1, "设置圆形区域消息体（设置属性=1，区域总数=1）"])
        self.assertEqual([f.offset for f in res.fields], [0, 1, 5])
        self.assertEqual([f.length for f in res.fields],
                         [1, 4, len(data)])
        self.assertEqual(res.fields[2].raw, data)
        self.assertIn("表45", res.fields[2].note)

        data_field = res.fields[2]
        self.assertEqual(field_names(data_field.children),
                         ["设置属性", "区域总数", "区域项[1]"])
        self.assertEqual(values(data_field.children), [1, 1, "区域ID=16909060"])
        self.assertEqual([c.offset for c in data_field.children], [5, 6, 7])
        area = data_field.children[2]
        self.assertEqual(area.name, "区域项[1]")
        self.assertEqual((area.offset, area.raw), (7, item))
        self.assertIn("表46", area.note)
        self.assertEqual(field_names(area.children), CIRCLE_FULL)
        self.assertEqual(values(area.children), [
            0x01020304, 3, 39904500, 116407200, 500,
            START_DIGITS, END_DIGITS, 80, 10, 60, 9, "禁行区域A",
        ])
        self.assertEqual([c.offset for c in area.children],
                         [7, 11, 13, 17, 21, 25, 31, 37, 39, 40, 42, 44])
        self.assertEqual([c.length for c in area.children],
                         [4, 2, 4, 4, 4, 6, 6, 2, 1, 2, 2, 9])
        self.assertEqual(area.children[-2].value, 9)
        self.assertEqual(area.children[-1].raw,
                         "禁行区域A".encode("gbk"))
        check_partition(self, res, body)

    def test_circle_multi_data_and_conditional_fields(self):
        a = circle_item(area_id=0xA1, attr=0, lat=1, lon=2, radius=3, name="A")
        b = circle_item(area_id=0xA2, attr=0x02, lat=4, lon=5, radius=6,
                        speed=70, duration=5, night=50, name="")
        c = circle_item(area_id=0xA3, attr=0x01, lat=7, lon=8, radius=9,
                        name="时段区")
        data1 = set_region_body(1, [a, b])
        data2 = set_region_body(0, [])
        data3 = set_region_body(2, [c])
        body = response_body(1, [data1, data2, data3])
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM])
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量",
                          "DATA[1]", "DATA[2]", "DATA[3]"])
        self.assertEqual(values(res.fields), [
            1, 3,
            "设置圆形区域消息体（设置属性=1，区域总数=2）",
            "设置圆形区域消息体（设置属性=0，区域总数=0）",
            "设置圆形区域消息体（设置属性=2，区域总数=1）",
        ])
        self.assertEqual([f.offset for f in res.fields],
                         [0, 1, 5, 5 + len(data1), 5 + len(data1) + len(data2)])
        self.assertEqual([f.length for f in res.fields],
                         [1, 4, len(data1), len(data2), len(data3)])
        d1, d2, d3 = res.fields[2], res.fields[3], res.fields[4]
        self.assertEqual((d1.raw, d2.raw, d3.raw), (data1, data2, data3))
        self.assertEqual(field_names(d1.children),
                         ["设置属性", "区域总数", "区域项[1]", "区域项[2]"])
        self.assertEqual(field_names(d1.children[2].children), CIRCLE_PLAIN)
        self.assertEqual(field_names(d1.children[3].children),
                         ["区域ID", "区域属性", "中心点纬度", "中心点经度",
                          "半径", "最高速度", "超速持续时间", "夜间最高速度",
                          "名称长度", "区域名称"])
        self.assertEqual(values(d1.children[3].children),
                         [0xA2, 2, 4, 5, 6, 70, 5, 50, 0, ""])
        self.assertIn("空名称", d1.children[3].children[-1].note)
        # DATA[2]：设置圆形区域体本身允许区域总数为 0（仅 2 字节）。
        self.assertEqual(field_names(d2.children), ["设置属性", "区域总数"])
        self.assertEqual(values(d2.children), [0, 0])
        self.assertEqual((d2.offset, d2.length), (5 + len(data1), 2))
        # DATA[3]：仅时间位，不出现速度三项。
        self.assertEqual(field_names(d3.children[2].children),
                         ["区域ID", "区域属性", "中心点纬度", "中心点经度",
                          "半径", "起始时间", "结束时间", "名称长度", "区域名称"])
        self.assertEqual(values(d3.children[2].children),
                         [0xA3, 1, 7, 8, 9, START_DIGITS, END_DIGITS,
                          len("时段区".encode("gbk")), "时段区"])
        check_partition(self, res, body)

    def test_rect_response_structure_and_conditional_fields(self):
        r1 = rect_item(
            area_id=0xB1, attr=0x03, top_left=(39904500, 116407200),
            bottom_right=(39903500, 116407000), speed=90, duration=15,
            night=70, name="矩形禁区",
        )
        r2 = rect_item(area_id=0xB2, attr=0, top_left=(1, 2),
                       bottom_right=(3, 4), name="")
        data = set_region_body(2, [r1, r2])
        body = response_body(2, [data])
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM])
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量", "DATA[1]"])
        self.assertEqual(values(res.fields),
                         [2, 1, "设置矩形区域消息体（设置属性=2，区域总数=2）"])
        self.assertIn("表49", res.fields[2].note)
        df = res.fields[2]
        self.assertEqual(field_names(df.children),
                         ["设置属性", "区域总数", "区域项[1]", "区域项[2]"])
        item1, item2 = df.children[2], df.children[3]
        self.assertEqual(field_names(item1.children), RECT_FULL)
        self.assertEqual(values(item1.children), [
            0xB1, 3, 39904500, 116407200, 39903500, 116407000,
            START_DIGITS, END_DIGITS, 90, 15, 70, 8, "矩形禁区",
        ])
        self.assertEqual([c.offset for c in item1.children],
                         [7, 11, 13, 17, 21, 25, 29, 35, 41, 43, 44, 46, 48])
        self.assertEqual([c.length for c in item1.children],
                         [4, 2, 4, 4, 4, 4, 6, 6, 2, 1, 2, 2, 8])
        self.assertIn("表50", item1.note)
        self.assertEqual(field_names(item2.children), RECT_PLAIN)
        self.assertEqual(values(item2.children), [0xB2, 0, 1, 2, 3, 4, 0, ""])
        self.assertIn("空名称", item2.children[-1].note)
        check_partition(self, res, body)

    def test_polygon_response_is_single_region_per_data_item(self):
        p1 = polygon_body(
            area_id=0x11223344, attr=0x03,
            vertices=((39904500, 116407200), (39904600, 116407300),
                      (39904700, 116407400)),
            speed=60, duration=20, night=45, name="多边形区域",
        )
        p2 = polygon_body(area_id=5, attr=0, vertices=((1, 2),), name="")
        body = response_body(3, [p1, p2])
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM])
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量", "DATA[1]", "DATA[2]"])
        self.assertEqual(values(res.fields), [
            3, 2,
            "设置多边形区域消息体；区域ID=287454020",
            "设置多边形区域消息体；区域ID=5",
        ])
        self.assertEqual([f.offset for f in res.fields],
                         [0, 1, 5, 5 + len(p1)])
        self.assertEqual([f.length for f in res.fields],
                         [1, 4, len(p1), len(p2)])
        d1, d2 = res.fields[2], res.fields[3]
        self.assertIn("表52", d1.note)
        self.assertEqual(field_names(d1.children), POLY_FULL)
        self.assertEqual(values(d1.children), [
            0x11223344, 3, START_DIGITS, END_DIGITS, 60, 20, 3,
            "纬度=39904500, 经度=116407200",
            "纬度=39904600, 经度=116407300",
            "纬度=39904700, 经度=116407400",
            45, 10, "多边形区域",
        ])
        self.assertEqual([c.offset for c in d1.children],
                         [5, 9, 11, 17, 23, 25, 26, 28, 36, 44, 52, 54, 56])
        self.assertEqual([c.length for c in d1.children],
                         [4, 2, 6, 6, 2, 1, 2, 8, 8, 8, 2, 2, 10])
        for index, start in enumerate((28, 36, 44), start=1):
            vertex = d1.children[6 + index]
            self.assertEqual(vertex.name, f"顶点项[{index}]")
            self.assertEqual(vertex.offset, start)
            self.assertEqual((vertex.length, vertex.raw),
                             (8, p1[start - 5:start - 5 + 8]))
            self.assertEqual(field_names(vertex.children), VERTEX_NAMES)
            self.assertIn("表53", vertex.note)
        # 无设置属性/区域总数外壳；DATA[2] 仅 1 个顶点且空名称。
        self.assertEqual(d2.offset, 5 + len(p1))
        self.assertEqual(field_names(d2.children), POLY_PLAIN)
        self.assertEqual(values(d2.children),
                         [5, 0, 1, "纬度=1, 经度=2", 0, ""])
        self.assertEqual([c.offset for c in d2.children],
                         [66, 70, 72, 74, 82, 84])
        self.assertEqual(d2.children[-1].raw, b"")
        check_partition(self, res, body)

    def test_route_response_structure_and_conditional_fields(self):
        wp_full = waypoint_item(wid=1, sid=10, lat=39904500, lon=116407200,
                                width=8, attr=0x0F, long_thr=300,
                                short_thr=60, speed=80, duration=10, night=55)
        wp_plain = waypoint_item(wid=2, sid=11, lat=39904600, lon=116407300,
                                 width=6, attr=0x00)
        r1 = route_body(route_id=0x55667788, attr=0x003D,
                        waypoints=[wp_full, wp_plain], name="机场专线")
        wp_time = waypoint_item(wid=3, sid=12, lat=1, lon=2, width=5,
                                attr=0x01, long_thr=100, short_thr=20)
        wp_speed = waypoint_item(wid=4, sid=13, lat=3, lon=4, width=7,
                                 attr=0x02, speed=50, duration=5, night=40)
        r2 = route_body(route_id=9, attr=0, waypoints=[wp_time, wp_speed],
                        name="")
        self.assertEqual((len(wp_full), len(wp_plain)), (27, 18))
        body = response_body(4, [r1, r2])
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM])
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量", "DATA[1]", "DATA[2]"])
        self.assertEqual(values(res.fields), [
            4, 2,
            "设置路线消息体；路线ID=1432778632",
            "设置路线消息体；路线ID=9",
        ])
        self.assertEqual([f.offset for f in res.fields],
                         [0, 1, 5, 5 + len(r1)])
        self.assertEqual([f.length for f in res.fields],
                         [1, 4, len(r1), len(r2)])
        d1, d2 = res.fields[2], res.fields[3]
        self.assertIn("表55", d1.note)
        self.assertEqual(field_names(d1.children), ROUTE_FULL)
        self.assertEqual(values(d1.children), [
            0x55667788, 0x003D, START_DIGITS, END_DIGITS, 2,
            "拐点ID=1, 路段ID=10", "拐点ID=2, 路段ID=11", 8, "机场专线",
        ])
        self.assertEqual([c.offset for c in d1.children],
                         [5, 9, 11, 17, 23, 25, 52, 70, 72])
        self.assertEqual([c.length for c in d1.children],
                         [4, 2, 6, 6, 2, 27, 18, 2, 8])
        w1, w2 = d1.children[5], d1.children[6]
        self.assertEqual(field_names(w1.children), WP_FULL)
        self.assertEqual(values(w1.children),
                         [1, 10, 39904500, 116407200, 8, 0x0F, 300, 60, 80,
                          10, 55])
        self.assertEqual([c.offset for c in w1.children],
                         [25, 29, 33, 37, 41, 42, 43, 45, 47, 49, 50])
        self.assertIn("表57", w1.note)
        self.assertEqual(field_names(w2.children), WP_PLAIN)
        self.assertEqual(values(w2.children),
                         [2, 11, 39904600, 116407300, 6, 0])
        # DATA[2]：路线属性=0 无路线级时间；拐点分别只含阈值/只含速度。
        self.assertEqual(field_names(d2.children), ROUTE_PLAIN)
        self.assertEqual(values(d2.children), [
            9, 0, 2, "拐点ID=3, 路段ID=12", "拐点ID=4, 路段ID=13", 0, "",
        ])
        self.assertEqual([c.offset for c in d2.children],
                         [80, 84, 86, 88, 110, 133, 135])
        self.assertEqual([c.length for c in d2.children],
                         [4, 2, 2, 22, 23, 2, 0])
        wt, ws = d2.children[3], d2.children[4]
        self.assertEqual(field_names(wt.children), WP_TIME)
        self.assertEqual(values(wt.children), [3, 12, 1, 2, 5, 0x01, 100, 20])
        self.assertEqual(field_names(ws.children), WP_SPEED)
        self.assertEqual(values(ws.children), [4, 13, 3, 4, 7, 0x02, 50, 5, 40])
        check_partition(self, res, body)

    def test_circle_reserved_attr_and_unknown_set_attr_warn_but_full(self):
        item = circle_item(area_id=0x01020304, attr=0x3E03, lat=1, lon=2,
                           radius=3, speed=80, duration=10, night=60, name="X")
        data = set_region_body(9, [item])
        body = response_body(1, [data])
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM, UNKNOWN_ENUM, RESERVED_BIT])
        self.assertEqual([d.severity for d in res.diagnostics],
                         [INFO, WARNING, WARNING])
        self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                         [(5, None), (5, 6), (11, 13)])
        self.assertIn("设置属性", res.diagnostics[1].message)
        self.assertIn("区域属性", res.diagnostics[2].message)
        df = res.fields[2]
        self.assertEqual(field_names(df.children),
                         ["设置属性", "区域总数", "区域项[1]"])
        self.assertEqual(df.children[0].value, 9)
        self.assertEqual(df.children[0].raw, b"\x09")
        area = df.children[2]
        self.assertEqual(field_names(area.children), CIRCLE_FULL)
        self.assertEqual(area.children[1].value, 0x3E03)
        self.assertEqual(area.children[1].raw, b"\x3E\x03")
        self.assertEqual(area.children[8].value, 10)  # 仍按 bit1 读速度三项
        self.assertEqual(area.children[9].value, 60)
        check_partition(self, res, body)

    def test_route_and_segment_reserved_bits_warn_but_full(self):
        wp = waypoint_item(wid=1, sid=2, lat=1, lon=2, width=3, attr=0xF2,
                           speed=50, duration=5, night=40)
        route = route_body(route_id=0x55667788, attr=0xFFC3, waypoints=[wp],
                           name="R")
        body = response_body(4, [route])
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM, RESERVED_BIT, RESERVED_BIT])
        self.assertEqual([d.severity for d in res.diagnostics],
                         [INFO, WARNING, WARNING])
        self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                         [(5, None), (9, 11), (42, 43)])
        self.assertIn("路线属性", res.diagnostics[1].message)
        self.assertIn("路段属性", res.diagnostics[2].message)
        df = res.fields[2]
        self.assertEqual(field_names(df.children),
                         ["路线ID", "路线属性", "起始时间", "结束时间",
                          "路线总拐点数", "拐点项[1]", "名称长度", "路线名称"])
        self.assertEqual(df.children[1].value, 0xFFC3)
        self.assertEqual(df.children[1].raw, b"\xFF\xC3")
        wp_field = df.children[5]
        self.assertEqual(field_names(wp_field.children), WP_SPEED)
        self.assertEqual(wp_field.children[5].value, 0xF2)
        self.assertEqual(wp_field.children[5].raw, b"\xF2")
        self.assertEqual(values(wp_field.children)[6:], [50, 5, 40])
        check_partition(self, res, body)

    def test_unknown_query_type_zero_count_warns_and_is_full(self):
        for bad in (0, 5, 0x7F, 0xFF):
            with self.subTest(qtype=bad):
                body = bytes([bad]) + u32(0)
                res = decode("2019", 0x0608, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(codes(res), [UNKNOWN_ENUM])
                diag = res.diagnostics[0]
                self.assertEqual((diag.severity, diag.start, diag.end),
                                 (WARNING, 0, 1))
                self.assertEqual(field_names(res.fields),
                                 ["查询类型", "查询返回的数据数量"])
                self.assertEqual(values(res.fields), [bad, 0])
                self.assertIn("45-1", res.fields[0].note)
                self.assertIn("未定义", res.fields[0].note)
                check_partition(self, res, body)

    def test_unknown_query_type_with_data_is_partial_and_tail_raw(self):
        for bad in (0, 5, 0x7F, 0xFF):
            for tail in (b"\xDE\xAD\xBE\xEF\x01", b""):
                with self.subTest(qtype=bad, tail=tail):
                    body = bytes([bad]) + u32(2) + tail
                    res = decode("2019", 0x0608, body)
                    self.assertEqual((res.name, res.status),
                                     (ACK_NAME, BODY_PARTIAL))
                    self.assertEqual(codes(res), [UNKNOWN_ENUM])
                    diag = res.diagnostics[0]
                    self.assertEqual(diag.severity, WARNING)
                    # partial_rest 先保留尾部原始字节，再以最后一个字段
                    # （有尾部时是原始字节字段，否则是数量字段）为告警起点。
                    self.assertEqual((diag.start, diag.end),
                                     (5 if tail else 1, None))
                    self.assertIn("不在表60", diag.message)
                    self.assertIn("2 个 DATA", diag.message)
                    expected = ["查询类型", "查询返回的数据数量"]
                    expected_values = [bad, 2]
                    expected_offsets = [0, 1]
                    if tail:
                        expected.append("未知查询类型对应的 DATA 数据（原始字节）")
                        expected_values.append(None)
                        expected_offsets.append(5)
                        self.assertEqual(res.fields[-1].raw, tail)
                        self.assertIn("原始字节", res.fields[-1].note)
                    self.assertEqual(field_names(res.fields), expected)
                    self.assertEqual(values(res.fields), expected_values)
                    self.assertEqual([f.offset for f in res.fields],
                                     expected_offsets)
                    check_partition(self, res, body)

    def test_header_truncation_is_reader_error(self):
        cases = [
            (b"", [], 0, None),
            (b"\x01", ["查询类型"], 1, None),
            (b"\x01\x00\x00",
             ["查询类型", "错误后未继续解析的字节"], 1, b"\x00\x00"),
        ]
        for body, expected_names, err_start, tail in cases:
            with self.subTest(body=body.hex()):
                res = decode("2019", 0x0608, body)
                self.assertEqual((res.name, res.status),
                                 (ACK_NAME, BODY_PARTIAL))
                self.assertEqual(field_names(res.fields), expected_names)
                self.assertEqual(codes(res), [BODY_TRUNCATED])
                self.assertEqual(res.diagnostics[0].severity, ERROR)
                self.assertEqual(res.diagnostics[0].start, err_start)
                if tail is not None:
                    self.assertEqual((res.fields[-1].offset,
                                      res.fields[-1].raw), (1, tail))
                check_partition(self, res, body)

    def test_data_truncation_collects_partial_groups(self):
        with self.subTest(case="no data bytes"):
            body = bytes([1]) + u32(1)
            res = decode("2019", 0x0608, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(codes(res), [SOURCE_ERRATUM, BODY_TRUNCATED])
            self.assertEqual(res.diagnostics[1].severity, ERROR)
            self.assertEqual(res.diagnostics[1].start, 5)
            self.assertEqual(field_names(res.fields),
                             ["查询类型", "查询返回的数据数量"])
            check_partition(self, res, body)
        with self.subTest(case="only set attr in DATA1"):
            body = bytes([1]) + u32(1) + b"\x01"
            res = decode("2019", 0x0608, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(codes(res), [SOURCE_ERRATUM, BODY_TRUNCATED])
            self.assertEqual(res.diagnostics[1].start, 6)
            self.assertEqual(field_names(res.fields),
                             ["查询类型", "查询返回的数据数量", "DATA[1]"])
            df = res.fields[2]
            self.assertEqual((df.offset, df.length, df.raw), (5, 1, b"\x01"))
            self.assertEqual(field_names(df.children), ["设置属性"])
            self.assertEqual(values(df.children), [1])
            check_partition(self, res, body)
        with self.subTest(case="circle name short"):
            item = circle_item(area_id=1, attr=0, lat=1, lon=2, radius=3,
                               name="AB")
            data = set_region_body(1, [item])
            full = response_body(1, [data])
            body = full[:-1]
            res = decode("2019", 0x0608, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(codes(res), [SOURCE_ERRATUM, BODY_TRUNCATED])
            self.assertEqual(res.diagnostics[1].start, len(body) - 1)
            self.assertEqual(field_names(res.fields),
                             ["查询类型", "查询返回的数据数量", "DATA[1]",
                              "错误后未继续解析的字节"])
            df = res.fields[2]
            # r.string 读取 2 字节名称时因仅剩 1 字节在读取前即抛错，
            # 这 1 字节（"A"）既不属于 DATA[1]，也不属于区域项[1]。
            self.assertEqual(df.raw, data[:-2])
            self.assertEqual(values(df.children)[:2], [1, 1])
            self.assertEqual(field_names(df.children),
                             ["设置属性", "区域总数", "区域项[1]"])
            area = df.children[2]
            self.assertEqual(field_names(area.children),
                             ["区域ID", "区域属性", "中心点纬度", "中心点经度",
                              "半径", "名称长度"])
            self.assertEqual(area.children[-1].value, 2)
            self.assertEqual(res.fields[-1].raw, body[-1:])
            self.assertEqual(res.fields[-1].offset, len(body) - 1)
            check_partition(self, res, body)
        with self.subTest(case="second DATA short"):
            a = circle_item(area_id=0xA1, attr=0, lat=1, lon=2, radius=3,
                            name="A")
            b = circle_item(area_id=0xA2, attr=0, lat=4, lon=5, radius=6,
                            name="B")
            data1 = set_region_body(1, [a])
            data2 = set_region_body(1, [b])
            full = response_body(1, [data1, data2])
            body = full[:-1]
            res = decode("2019", 0x0608, body)
            self.assertEqual(codes(res), [SOURCE_ERRATUM, BODY_TRUNCATED])
            # data2 只剩名称长度 1 字节（名称 "B" 被截掉）；在读取 1 字节
            # 名称前抛错，错误位于消息体末尾，无剩余原始字节。
            self.assertEqual(res.diagnostics[1].start, len(body))
            self.assertEqual(field_names(res.fields),
                             ["查询类型", "查询返回的数据数量", "DATA[1]",
                              "DATA[2]"])
            self.assertEqual(res.fields[2].raw, data1)
            self.assertEqual(res.fields[3].offset, 5 + len(data1))
            self.assertEqual(res.fields[3].raw, data2[:-1])
            self.assertEqual(field_names(res.fields[3].children),
                             ["设置属性", "区域总数", "区域项[1]"])
            self.assertEqual(res.fields[3].children[2].children[-1].name,
                             "名称长度")
            self.assertEqual(res.fields[3].children[2].children[-1].value, 1)
            check_partition(self, res, body)

    def test_invalid_bcd_in_nested_region_is_reader_error(self):
        item = circle_item(area_id=1, attr=0x01, lat=1, lon=2, radius=3,
                           name="X")
        data = set_region_body(1, [item])
        body = bytearray(response_body(1, [data]))
        self.assertEqual(bytes(body[25:31]), TIME_START)
        body[25] = 0x1A
        body = bytes(body)
        data = body[5:5 + len(data)]
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM, INVALID_BCD])
        err = res.diagnostics[1]
        self.assertEqual(err.severity, ERROR)
        self.assertEqual(err.start, 25)
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量", "DATA[1]",
                          "错误后未继续解析的字节"])
        df = res.fields[2]
        self.assertEqual(df.raw, data[:26])
        self.assertEqual(field_names(df.children),
                         ["设置属性", "区域总数", "区域项[1]"])
        area = df.children[2]
        self.assertEqual(field_names(area.children),
                         ["区域ID", "区域属性", "中心点纬度", "中心点经度",
                          "半径", "起始时间"])
        bad = area.children[-1]
        self.assertEqual((bad.name, bad.raw), ("起始时间", bytes(body[25:31])))
        self.assertEqual(bad.value, "1A0102083000")
        self.assertEqual(res.fields[-1].raw, body[31:])
        self.assertEqual(res.fields[-1].offset, 31)
        check_partition(self, res, body)

    def test_invalid_gbk_name_preserves_raw_and_marks_partial(self):
        item = circle_item(area_id=1, attr=0, lat=1, lon=2, radius=3,
                           name=b"\xFF\xFF")
        data = set_region_body(1, [item])
        body = response_body(1, [data])
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM, INVALID_ENCODING])
        err = res.diagnostics[1]
        self.assertEqual(err.severity, ERROR)
        self.assertEqual(err.start, 27)
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量", "DATA[1]"])
        area = res.fields[2].children[2]
        self.assertEqual(field_names(area.children), CIRCLE_PLAIN[:-1]
                         + ["区域名称（解码失败，保留原始字节）"])
        bad = area.children[-1]
        self.assertEqual((bad.offset, bad.raw), (27, b"\xFF\xFF"))
        self.assertEqual(bad.value, "FF FF")
        self.assertEqual(bad.length, 2)
        self.assertIn("gbk", bad.note)
        self.assertEqual(area.children[-2].value, 2)
        check_partition(self, res, body)

    def test_trailing_bytes_after_data_are_preserved_and_partial(self):
        item = circle_item(area_id=1, attr=0, lat=1, lon=2, radius=3, name="A")
        data = set_region_body(1, [item])
        body = response_body(1, [data]) + b"\x01\x02\x03"
        res = decode("2019", 0x0608, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(codes(res), [SOURCE_ERRATUM, BODY_TRAILING_BYTES])
        diag = res.diagnostics[1]
        self.assertEqual((diag.severity, diag.start, diag.end),
                         (WARNING, 5 + len(data), None))
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量", "DATA[1]",
                          "未归属的尾部字节"])
        self.assertEqual(res.fields[2].raw, data)
        tail = res.fields[-1]
        self.assertEqual((tail.offset, tail.raw), (5 + len(data), b"\x01\x02\x03"))
        check_partition(self, res, body)
        with self.subTest(case="zero count with tail"):
            body0 = bytes([3]) + u32(0) + b"\xAA"
            res0 = decode("2019", 0x0608, body0)
            self.assertEqual(res0.status, BODY_PARTIAL)
            self.assertEqual(codes(res0), [BODY_TRAILING_BYTES])
            self.assertEqual(field_names(res0.fields),
                             ["查询类型", "查询返回的数据数量",
                              "未归属的尾部字节"])
            self.assertEqual((res0.fields[-1].offset, res0.fields[-1].raw),
                             (5, b"\xAA"))
            check_partition(self, res0, body0)

    def test_base_offset_shifts_nested_offsets_and_diagnostics(self):
        item = circle_item(area_id=0x01020304, attr=0x3E03, lat=1, lon=2,
                           radius=3, speed=80, duration=10, night=60, name="X")
        data = set_region_body(9, [item])
        body = response_body(1, [data]) + b"\xAA"
        base = 17
        res = decode("2019", 0x0608, body, base_offset=base)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(codes(res),
                         [SOURCE_ERRATUM, UNKNOWN_ENUM, RESERVED_BIT,
                          BODY_TRAILING_BYTES])
        self.assertEqual([d.severity for d in res.diagnostics],
                         [INFO, WARNING, WARNING, WARNING])
        self.assertEqual([d.start for d in res.diagnostics],
                         [base + 5, base + 5, base + 11, base + 5 + len(data)])
        self.assertEqual([d.end for d in res.diagnostics],
                         [None, base + 6, base + 13, None])
        self.assertEqual(field_names(res.fields),
                         ["查询类型", "查询返回的数据数量", "DATA[1]",
                          "未归属的尾部字节"])
        self.assertEqual([f.offset for f in res.fields],
                         [base, base + 1, base + 5, base + 5 + len(data)])
        df = res.fields[2]
        self.assertEqual(df.offset, base + 5)
        self.assertEqual(field_names(df.children),
                         ["设置属性", "区域总数", "区域项[1]"])
        self.assertEqual([c.offset for c in df.children],
                         [base + 5, base + 6, base + 7])
        area = df.children[2]
        self.assertEqual(area.offset, base + 7)
        self.assertEqual(area.children[1].offset, base + 11)
        self.assertEqual(area.children[1].raw, b"\x3E\x03")
        check_partition(self, res, body, base=base)


# ================================================================ 全量不变量
class ResponseInvariantTests(unittest.TestCase):
    def samples(self):
        return {
            1: response_body(1, [
                set_region_body(1, [circle_item(area_id=1, attr=0x03,
                                                name="圆区域")]),
                set_region_body(0, []),
            ]),
            2: response_body(2, [
                set_region_body(2, [rect_item(area_id=2, attr=0x03,
                                              name="矩形"), rect_item(
                                                  area_id=3, attr=0, name="")]),
            ]),
            3: response_body(3, [
                polygon_body(area_id=4, attr=0x03,
                             vertices=((1, 2), (3, 4)), name="多边形"),
                polygon_body(area_id=5, attr=0, vertices=(), name=""),
            ]),
            4: response_body(4, [
                route_body(route_id=6, attr=0x003D, waypoints=[
                    waypoint_item(wid=1, sid=2, attr=0x0F),
                    waypoint_item(wid=3, sid=4, attr=0),
                ], name="路线"),
                route_body(route_id=7, attr=0, waypoints=(), name=""),
            ]),
        }

    def test_all_four_types_partition_notes_and_base_offset(self):
        samples = self.samples()
        self.assertEqual(set(samples), {1, 2, 3, 4})
        for qtype, body in samples.items():
            for base in (0, 17):
                with self.subTest(qtype=qtype, base=base):
                    res = decode("2019", 0x0608, body, base_offset=base)
                    self.assertEqual(res.name, ACK_NAME)
                    self.assertEqual(res.status, BODY_FULL)
                    self.assertEqual(codes(res), [SOURCE_ERRATUM])
                    self.assertEqual(res.fields[0].offset, base)
                    self.assertEqual(res.fields[2].name, "DATA[1]")
                    self.assertEqual(res.fields[2].offset, base + 5)
                    check_partition(self, res, body, base=base)


if __name__ == "__main__":
    unittest.main()
