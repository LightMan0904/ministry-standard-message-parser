"""0x8600–0x8607 区域/路线消息体测试（JT/T 808-2013 参考版 与 2019 版）。

期望字节布局按原文表独立构造（2013：表 56–70；2019：表 45–59），不复用
生产解码辅助生成期望值，避免两侧犯同一个布局错误。两版差异按原文：

- 2019 圆形/矩形/多边形：区域属性 bit1 同时控制 最高速度 WORD、超速持续
  时间 BYTE、夜间最高速度 WORD；名称长度 WORD + GBK 名称。
- 2019 多边形：夜间最高速度、名称长度、区域名称在全部顶点项之后。
- 2019 路线：无路线级夜间最高速度；路线属性只控制起止时间；每个拐点末尾
  加路段夜间最高速度 WORD（受路段属性 bit1 控制）；全部拐点项后加
  名称长度 WORD + GBK 路线名称。
- 删除类两版同构：数量 BYTE + n 个 DWORD ID。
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
    BODY_TRAILING_BYTES, BODY_TRUNCATED, ERROR, INVALID_BCD, INVALID_ENCODING,
    RESERVED_BIT, UNKNOWN_ENUM, WARNING,
)
from msgcheck.jt808.schemas import areas  # noqa: E402
from msgcheck.jt808.schemas._base import Schema, decode_schema  # noqa: E402
from msgcheck.report import BODY_FULL, BODY_PARTIAL  # noqa: E402


# ------------------------------------------------------------------ 测试数据
TIME_START = bytes.fromhex("260102083000")   # 26-01-02 08:30:00
TIME_END = bytes.fromhex("260102180000")     # 26-01-02 18:00:00
START_DIGITS = "260102083000"
END_DIGITS = "260102180000"

EXPECTED_SCHEMAS = {
    "2013": {
        0x8600: "设置圆形区域",
        0x8601: "删除圆形区域",
        0x8602: "设置矩形区域",
        0x8603: "删除矩形区域",
        0x8604: "设置多边形区域",
        0x8605: "删除多边形区域",
        0x8606: "设置路线",
        0x8607: "删除路线",
    },
    "2019": {
        0x8600: "设置圆形区域",
        0x8601: "删除圆形区域",
        0x8602: "设置矩形区域",
        0x8603: "删除矩形区域",
        0x8604: "设置多边形区域",
        0x8605: "删除多边形区域",
        0x8606: "设置路线",
        0x8607: "删除路线",
    },
}


# -------------------------------------------------------------- 独立报文构造
def u16(value: int) -> bytes:
    return struct.pack(">H", value)


def u32(value: int) -> bytes:
    return struct.pack(">I", value)


def name_field(text: str) -> bytes:
    """2019：名称长度 WORD（GBK 字节数）+ 名称 GBK STRING。"""
    raw = text.encode("gbk")
    return u16(len(raw)) + raw


def set_envelope(set_attr: int, total: int, items: bytes = b"") -> bytes:
    """设置圆形/矩形区域外壳：设置属性 BYTE + 区域总数 BYTE + 区域项。"""
    return bytes([set_attr, total]) + items


def circle_item(version: str, *, area_id: int = 0x01020304, attr: int = 0x0003,
                lat: int = 39904500, lon: int = 116407200, radius: int = 500,
                speed: int = 80, duration: int = 10, night: int = 60,
                name: str | None = None) -> bytes:
    """一个圆形区域项：2013 表 57；2019 表 46。"""
    out = (u32(area_id) + u16(attr) + u32(lat) + u32(lon) + u32(radius))
    if attr & 0x0001:                       # 区域属性 bit0：起止时间
        out += TIME_START + TIME_END
    if attr & 0x0002:                       # 区域属性 bit1：限速相关
        out += u16(speed) + bytes([duration])
        if version == "2019":               # 2019 新增夜间最高速度 WORD
            out += u16(night)
    if version == "2019":                   # 2019 新增名称长度 WORD + 区域名称
        out += name_field("" if name is None else name)
    return out


def rect_item(version: str, *, area_id: int = 0x01020304, attr: int = 0x0003,
              ul_lat: int = 39900000, ul_lon: int = 116300000,
              lr_lat: int = 39800000, lr_lon: int = 116500000,
              speed: int = 90, duration: int = 15, night: int = 70,
              name: str | None = None) -> bytes:
    """一个矩形区域项：2013 表 61；2019 表 50。"""
    out = (u32(area_id) + u16(attr) + u32(ul_lat) + u32(ul_lon)
           + u32(lr_lat) + u32(lr_lon))
    if attr & 0x0001:
        out += TIME_START + TIME_END
    if attr & 0x0002:
        out += u16(speed) + bytes([duration])
        if version == "2019":
            out += u16(night)
    if version == "2019":
        out += name_field("" if name is None else name)
    return out


def polygon_body(version: str, *, area_id: int = 0x01020304,
                 attr: int = 0x0003,
                 vertices: list[tuple[int, int]] | None = None,
                 speed: int = 100, duration: int = 20, night: int = 60,
                 name: str | None = None, count: int | None = None) -> bytes:
    """多边形消息体：2013 表 63/64；2019 表 52/53（无外壳，直接区域项）。"""
    if vertices is None:
        vertices = [(39900000, 116300000), (39910000, 116400000),
                    (39920000, 116500000)]
    out = u32(area_id) + u16(attr)
    if attr & 0x0001:
        out += TIME_START + TIME_END
    if attr & 0x0002:
        out += u16(speed) + bytes([duration])
    out += u16(len(vertices) if count is None else count)
    for lat, lon in vertices:
        out += u32(lat) + u32(lon)
    if version == "2019":
        # 表 52(续)：夜间最高速度、名称均在全部顶点项之后。
        if attr & 0x0002:
            out += u16(night)
        out += name_field("" if name is None else name)
    return out


def waypoint_item(version: str, *, wid: int = 1, sid: int = 10,
                  lat: int = 39910000, lon: int = 116400000,
                  width: int = 12, sattr: int = 0x03,
                  long_thr: int = 300, short_thr: int = 60,
                  speed: int = 80, duration: int = 10,
                  night: int = 55) -> bytes:
    """一个路线拐点项：2013 表 68；2019 表 57。"""
    out = (u32(wid) + u32(sid) + u32(lat) + u32(lon)
           + bytes([width, sattr]))
    if sattr & 0x01:                        # 路段属性 bit0：行驶时间
        out += u16(long_thr) + u16(short_thr)
    if sattr & 0x02:                        # 路段属性 bit1：限速
        out += u16(speed) + bytes([duration])
        if version == "2019":               # 2019 新增路段夜间最高速度 WORD
            out += u16(night)
    return out


def route_body(version: str, *, route_id: int = 0x11223344,
               attr: int = 0x0001, waypoints: list[bytes] | tuple = (),
               count: int | None = None, name: str | None = None) -> bytes:
    """路线消息体：2013 表 66；2019 表 55。"""
    out = u32(route_id) + u16(attr)
    if attr & 0x0001:                       # 路线属性 bit0：根据时间
        out += TIME_START + TIME_END
    out += u16(len(waypoints) if count is None else count)
    for wp in waypoints:
        out += wp
    if version == "2019":                   # 2019 新增名称长度 WORD + 路线名称
        out += name_field("" if name is None else name)
    return out


# ------------------------------------------------------------------ 解码工具
def schema_for(version: str, message_id: int) -> Schema:
    for item in areas.SCHEMAS:
        if item.version == version and item.message_id == message_id:
            return item
    raise AssertionError(f"missing schema {version} 0x{message_id:04X}")


def decode(version: str, message_id: int, body: bytes):
    return decode_schema(schema_for(version, message_id), body,
                         version=version)


def sig(fields) -> list[tuple[str, int, int]]:
    return [(f.name, f.offset, f.length) for f in fields]


def names(fields) -> list[str]:
    return [f.name for f in fields]


def values(fields) -> list:
    return [f.value for f in fields]


def error_codes(res) -> list[str]:
    return [d.code for d in res.diagnostics if d.severity == ERROR]


def warning_codes(res) -> list[str]:
    return [d.code for d in res.diagnostics if d.severity == WARNING]


def assert_only_warning(case: unittest.TestCase, res, code: str) -> None:
    case.assertEqual(len(res.diagnostics), 1, res.diagnostics)
    diag = res.diagnostics[0]
    case.assertEqual((diag.code, diag.severity, diag.layer),
                     (code, WARNING, "body"))


def assert_only_error(case: unittest.TestCase, res, code: str) -> None:
    case.assertEqual(len(res.diagnostics), 1, res.diagnostics)
    diag = res.diagnostics[0]
    case.assertEqual((diag.code, diag.severity, diag.layer),
                     (code, ERROR, "body"))


def walk_fields(fields):
    for field in fields:
        yield field
        yield from walk_fields(field.children)


def has_cjk(text: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in text)


# ------------------------------------------------------------------ 注册清单
class SchemaRegistrationTests(unittest.TestCase):
    def test_exports_sixteen_versioned_schemas(self):
        self.assertEqual(len(areas.SCHEMAS), 16)
        seen = set()
        for item in areas.SCHEMAS:
            self.assertIsInstance(item, Schema)
            self.assertIn(item.version, ("2013", "2019"))
            self.assertEqual(EXPECTED_SCHEMAS[item.version][item.message_id],
                             item.name)
            self.assertTrue(callable(item.decoder))
            key = (item.version, item.message_id)
            self.assertNotIn(key, seen)
            seen.add(key)
        expected = {(v, mid) for v, table in EXPECTED_SCHEMAS.items()
                    for mid in table}
        self.assertEqual(seen, expected)

    def test_all_sixteen_decode_minimal_body_with_registered_name(self):
        # 每版每 ID 的最小合法构造：删除类 count=0；设置类 0 个区域项；
        # 多边形/路线为 属性=0、顶点/拐点=0（2019 另带空名称长度 0）。
        minimal = {
            ("2013", 0x8600): b"\x00\x00",
            ("2013", 0x8601): b"\x00",
            ("2013", 0x8602): b"\x00\x00",
            ("2013", 0x8603): b"\x00",
            ("2013", 0x8604): b"\x00\x00\x00\x00\x00\x00\x00\x00",
            ("2013", 0x8605): b"\x00",
            ("2013", 0x8606): b"\x00\x00\x00\x00\x00\x00\x00\x00",
            ("2013", 0x8607): b"\x00",
            ("2019", 0x8600): b"\x00\x00",
            ("2019", 0x8601): b"\x00",
            ("2019", 0x8602): b"\x00\x00",
            ("2019", 0x8603): b"\x00",
            ("2019", 0x8604): b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            ("2019", 0x8605): b"\x00",
            ("2019", 0x8606): b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            ("2019", 0x8607): b"\x00",
        }
        for item in areas.SCHEMAS:
            key = (item.version, item.message_id)
            with self.subTest(schema=key):
                res = decode_schema(item, minimal[key], version=item.version)
                self.assertEqual(res.name, item.name)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])

    def test_2019_minimal_bodies_keep_their_extra_tail_fields(self):
        poly = decode("2019", 0x8604, b"\x00" * 8 + u16(0))
        self.assertEqual(names(poly.fields), [
            "区域ID", "区域属性", "区域总顶点数", "名称长度", "区域名称"])
        self.assertEqual(poly.fields[3].value, 0)
        self.assertEqual(poly.fields[4].value, "")
        route = decode("2019", 0x8606, b"\x00" * 8 + u16(0))
        self.assertEqual(names(route.fields), [
            "路线ID", "路线属性", "路线总拐点数", "名称长度", "路线名称"])
        self.assertEqual(route.fields[3].value, 0)
        self.assertEqual(route.fields[4].value, "")
        self.assertEqual(route.status, BODY_FULL)


# ------------------------------------------------------------------ 0x8600 圆形
class CircleTests(unittest.TestCase):
    def test_2013_full_layout_with_time_and_speed(self):
        item = circle_item("2013", area_id=0x01020304, attr=0x003F,
                           lat=39904500, lon=116407200, radius=500,
                           speed=80, duration=10)
        self.assertEqual(len(item), 33)
        body = set_envelope(1, 1, item)
        self.assertEqual(len(body), 35)
        res = decode("2013", 0x8600, body)
        self.assertEqual(res.name, "设置圆形区域")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(sig(res.fields), [
            ("设置属性", 0, 1), ("区域总数", 1, 1), ("区域项[1]", 2, 33)])
        self.assertEqual(values(res.fields[:2]), [1, 1])
        parent = res.fields[2]
        self.assertEqual(parent.raw, item)
        self.assertEqual(parent.value, "区域ID=16909060")
        self.assertEqual(sig(parent.children), [
            ("区域ID", 2, 4),
            ("区域属性", 6, 2),
            ("中心点纬度", 8, 4),
            ("中心点经度", 12, 4),
            ("半径", 16, 4),       # 原文 DWORD，非 WORD
            ("起始时间", 20, 6),
            ("结束时间", 26, 6),
            ("最高速度", 32, 2),
            ("超速持续时间", 34, 1),  # 原文 BYTE，非 WORD
        ])
        self.assertEqual(values(parent.children), [
            0x01020304, 0x003F, 39904500, 116407200, 500,
            START_DIGITS, END_DIGITS, 80, 10,
        ])
        self.assertEqual(parent.children[0].raw, b"\x01\x02\x03\x04")
        self.assertEqual(parent.children[1].raw, b"\x00\x3f")
        self.assertEqual(parent.children[4].raw, b"\x00\x00\x01\xf4")
        self.assertEqual(parent.children[5].raw, TIME_START)
        self.assertEqual(parent.children[6].raw, TIME_END)
        self.assertEqual(parent.children[7].raw, b"\x00\x50")
        self.assertEqual(parent.children[8].raw, b"\x0a")

    def test_2013_attribute_branches(self):
        base = ["区域ID", "区域属性", "中心点纬度", "中心点经度", "半径"]
        cases = {
            0x0000: base,
            0x0001: base + ["起始时间", "结束时间"],
            0x0002: base + ["最高速度", "超速持续时间"],
            0x0003: base + ["起始时间", "结束时间", "最高速度", "超速持续时间"],
            # bit6/7/8/14/15 均为已定义位（南北纬/东西经/开门/通信/GNSS），
            # 不是保留位：不应告警，也不产生时段/限速字段。
            0xC1C0: base,
        }
        for attr, expected in cases.items():
            with self.subTest(attr=hex(attr)):
                item = circle_item("2013", area_id=7, attr=attr, lat=1, lon=2,
                                   radius=3, speed=4, duration=5)
                body = set_envelope(0, 1, item)
                res = decode("2013", 0x8600, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                self.assertEqual(names(res.fields), ["设置属性", "区域总数", "区域项[1]"])
                parent = res.fields[2]
                self.assertEqual(parent.raw, item)
                self.assertEqual(names(parent.children), expected)
                self.assertEqual(parent.children[1].value, attr)
                self.assertEqual(parent.children[1].raw, u16(attr))

    def test_2013_trailing_bytes_are_partial(self):
        item = circle_item("2013", attr=0x0000)
        body = set_envelope(0, 1, item) + b"\xaa"
        res = decode("2013", 0x8600, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
        self.assertEqual(error_codes(res), [])
        self.assertEqual(names(res.fields),
                         ["设置属性", "区域总数", "区域项[1]", "未归属的尾部字节"])
        tail = res.fields[-1]
        self.assertEqual(tail.raw, b"\xaa")
        self.assertEqual((tail.offset, tail.length), (len(body) - 1, 1))
        self.assertEqual(len(res.fields[2].children), 5)

    def test_2013_truncated_conditional_time_is_partial(self):
        full = set_envelope(0, 1, circle_item("2013", attr=0x0001,
                                              area_id=1, lat=2, lon=3, radius=4))
        # 布局：外壳 2 + ID4 + 属性2 + 纬度4 + 经度4 + 半径4 = 20，随后 BCD[6]。
        self.assertEqual(len(full), 32)
        base_children = ["区域ID", "区域属性", "中心点纬度", "中心点经度", "半径"]
        with self.subTest(cut="mid 起始时间"):
            body = full[:23]            # 起始时间仅 3/6 字节
            res = decode("2013", 0x8600, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(warning_codes(res), [])
            self.assertEqual(names(res.fields),
                             ["设置属性", "区域总数", "区域项[1]",
                              "错误后未继续解析的字节"])
            item = res.fields[2]
            self.assertEqual(names(item.children), base_children)
            self.assertEqual((item.offset, item.length), (2, 18))
            rest = res.fields[3]
            self.assertEqual((rest.offset, rest.length), (20, 3))
            self.assertEqual(rest.raw, full[20:23])
            self.assertNotIn("起始时间", names(item.children))
            self.assertEqual([(d.code, d.start, d.end) for d in res.diagnostics],
                             [(BODY_TRUNCATED, 20, 3)])
        with self.subTest(cut="conditional block entirely absent"):
            body = full[:20]            # 属性声明有时段，但时段字段一个字节都没有
            res = decode("2013", 0x8600, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields),
                             ["设置属性", "区域总数", "区域项[1]"])
            item = res.fields[2]
            self.assertEqual(names(item.children), base_children)
            self.assertEqual((item.offset, item.length), (2, 18))
            self.assertEqual([(d.code, d.start, d.end) for d in res.diagnostics],
                             [(BODY_TRUNCATED, 20, 0)])

    def test_2013_invalid_bcd_time_is_partial(self):
        base = (u32(1) + u16(0x0001) + u32(1) + u32(2) + u32(3))
        bad_start = bytes.fromhex("260102083A00")   # 末字节低半字节 A 非十进制
        body = set_envelope(0, 1, base + bad_start + TIME_END)
        res = decode("2013", 0x8600, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(error_codes(res), [INVALID_BCD])
        item = res.fields[2]
        self.assertEqual(names(item.children), [
            "区域ID", "区域属性", "中心点纬度", "中心点经度", "半径", "起始时间"])
        bad = item.children[-1]
        self.assertEqual(bad.raw, bad_start)
        self.assertEqual(bad.value, "260102083A00")
        self.assertEqual(res.fields[-1].name, "错误后未继续解析的字节")
        self.assertEqual(res.fields[-1].raw, TIME_END)

    def test_2013_reserved_region_attr_bits_warn_and_do_not_shift_fields(self):
        base = ["区域ID", "区域属性", "中心点纬度", "中心点经度", "半径"]
        with self.subTest(attr=0x2200):
            item = circle_item("2013", area_id=9, attr=0x2200, lat=1, lon=2,
                               radius=3)
            body = set_envelope(0, 1, item)
            res = decode("2013", 0x8600, body)
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, RESERVED_BIT)
            diag = res.diagnostics[0]
            self.assertEqual((diag.start, diag.end), (6, 8))
            parent = res.fields[2]
            self.assertEqual(names(parent.children), base)
            attr_field = parent.children[1]
            self.assertEqual(attr_field.value, 0x2200)
            self.assertEqual(attr_field.raw, b"\x22\x00")
            self.assertEqual(parent.raw, item)
        with self.subTest(attr="reserved bit + time bit"):
            # 保留位非零不改变条件字段边界：bit0=1 仍有时段。
            item = circle_item("2013", area_id=9, attr=0x0201, lat=1, lon=2,
                               radius=3)
            body = set_envelope(0, 1, item)
            res = decode("2013", 0x8600, body)
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, RESERVED_BIT)
            parent = res.fields[2]
            self.assertEqual(names(parent.children), base + ["起始时间", "结束时间"])
            self.assertEqual(parent.children[1].value, 0x0201)
            self.assertEqual(parent.children[1].raw, b"\x02\x01")

    def test_2013_unknown_set_attr_warns_and_continues(self):
        for bad in (3, 0x7F, 0xFF):
            with self.subTest(set_attr=bad, empty=True):
                res = decode("2013", 0x8600, bytes([bad, 0]))
                self.assertEqual(res.status, BODY_FULL)
                assert_only_warning(self, res, UNKNOWN_ENUM)
                self.assertEqual(names(res.fields), ["设置属性", "区域总数"])
                self.assertEqual(res.fields[0].value, bad)
                self.assertEqual(res.fields[0].raw, bytes([bad]))
                self.assertEqual((res.diagnostics[0].start,
                                  res.diagnostics[0].end), (0, 1))
        with self.subTest(set_attr="unknown but still parses region"):
            item = circle_item("2013", attr=0, area_id=5, lat=1, lon=2, radius=3)
            res = decode("2013", 0x8600, set_envelope(0x09, 1, item))
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, UNKNOWN_ENUM)
            self.assertEqual(res.fields[0].value, 9)
            self.assertEqual(res.fields[2].raw, item)
            self.assertEqual(names(res.fields[2].children),
                             ["区域ID", "区域属性", "中心点纬度", "中心点经度", "半径"])

    def test_2019_full_layout_with_night_speed_and_gbk_name(self):
        text = "禁行区域A"
        gbk = text.encode("gbk")
        self.assertEqual(len(gbk), 9)       # 4 个汉字×2 + 1 个 ASCII
        item = circle_item("2019", area_id=0x01020304, attr=0x4103,
                           lat=39904500, lon=116407200, radius=500,
                           speed=80, duration=10, night=60, name=text)
        self.assertEqual(len(item), 46)
        body = set_envelope(2, 1, item)
        self.assertEqual(len(body), 48)
        res = decode("2019", 0x8600, body)
        self.assertEqual(res.name, "设置圆形区域")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(sig(res.fields), [
            ("设置属性", 0, 1), ("区域总数", 1, 1), ("区域项[1]", 2, 46)])
        self.assertEqual(values(res.fields[:2]), [2, 1])
        parent = res.fields[2]
        self.assertEqual(parent.raw, item)
        self.assertEqual(parent.value, "区域ID=16909060")
        self.assertEqual(sig(parent.children), [
            ("区域ID", 2, 4),
            ("区域属性", 6, 2),
            ("中心点纬度", 8, 4),
            ("中心点经度", 12, 4),
            ("半径", 16, 4),            # DWORD
            ("起始时间", 20, 6),
            ("结束时间", 26, 6),
            ("最高速度", 32, 2),
            ("超速持续时间", 34, 1),      # BYTE
            ("夜间最高速度", 35, 2),      # 2019 新增，WORD，受区域属性 bit1 控制
            ("名称长度", 37, 2),          # 2019 新增，WORD（非 BYTE）
            ("区域名称", 39, 9),          # GBK，9 字节
        ])
        self.assertEqual(values(parent.children), [
            0x01020304, 0x4103, 39904500, 116407200, 500,
            START_DIGITS, END_DIGITS, 80, 10, 60, 9, text,
        ])
        self.assertEqual(parent.children[9].raw, b"\x00\x3c")
        self.assertEqual(parent.children[10].raw, b"\x00\x09")
        self.assertEqual(parent.children[11].raw, gbk)

    def test_2019_attribute_branches(self):
        base = ["区域ID", "区域属性", "中心点纬度", "中心点经度", "半径"]
        tail = ["名称长度", "区域名称"]
        cases = {
            0x0000: base + tail,
            0x0001: base + ["起始时间", "结束时间"] + tail,
            0x0002: base + ["最高速度", "超速持续时间", "夜间最高速度"] + tail,
            0x0003: base + ["起始时间", "结束时间", "最高速度", "超速持续时间",
                            "夜间最高速度"] + tail,
            0xC1C0: base + tail,      # 已定义位，无保留位告警
        }
        for attr, expected in cases.items():
            with self.subTest(attr=hex(attr)):
                item = circle_item("2019", area_id=7, attr=attr, lat=1, lon=2,
                                   radius=3, speed=4, duration=5, night=6,
                                   name="区")
                body = set_envelope(1, 1, item)
                res = decode("2019", 0x8600, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                parent = res.fields[2]
                self.assertEqual(parent.raw, item)
                self.assertEqual(names(parent.children), expected)
                self.assertEqual(parent.children[1].value, attr)
                name_len = parent.children[-2]
                name = parent.children[-1]
                self.assertEqual((name_len.value, name_len.length), (2, 2))
                self.assertEqual(name.value, "区")
                self.assertEqual(name.raw, "区".encode("gbk"))

    def test_2019_empty_name_and_word_sized_name_length(self):
        with self.subTest(name="empty"):
            item = circle_item("2019", attr=0x0000, area_id=1, lat=2, lon=3,
                               radius=4, name="")
            body = set_envelope(0, 1, item)
            res = decode("2019", 0x8600, body)
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            parent = res.fields[2]
            self.assertEqual(sig(parent.children), [
                ("区域ID", 2, 4), ("区域属性", 6, 2), ("中心点纬度", 8, 4),
                ("中心点经度", 12, 4), ("半径", 16, 4),
                ("名称长度", 20, 2), ("区域名称", 22, 0)])
            self.assertEqual(parent.children[-2].value, 0)
            self.assertEqual(parent.children[-1].value, "")
            self.assertEqual(parent.children[-1].raw, b"")
        with self.subTest(name="300 bytes proves 名称长度 is WORD"):
            text = "A" * 300
            item = circle_item("2019", attr=0x0000, area_id=1, lat=2, lon=3,
                               radius=4, name=text)
            body = set_envelope(0, 1, item)
            self.assertEqual(len(body), 2 + 18 + 2 + 300)
            res = decode("2019", 0x8600, body)
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            parent = res.fields[2]
            name_len = parent.children[-2]
            name = parent.children[-1]
            self.assertEqual((name_len.value, name_len.length,
                              name_len.raw), (300, 2, b"\x01\x2c"))
            self.assertEqual((name.offset, name.length, name.value),
                             (22, 300, text))
            self.assertEqual(name.raw, b"A" * 300)

    def test_2019_invalid_gbk_name_keeps_raw_and_is_partial(self):
        item = (u32(1) + u16(0x0000) + u32(1) + u32(2) + u32(3)
                + u16(2) + b"\xff\xff")
        body = set_envelope(0, 1, item)
        res = decode("2019", 0x8600, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(error_codes(res), [INVALID_ENCODING])
        parent = res.fields[2]
        self.assertEqual(names(parent.children), [
            "区域ID", "区域属性", "中心点纬度", "中心点经度", "半径",
            "名称长度", "区域名称（解码失败，保留原始字节）"])
        failed = parent.children[-1]
        self.assertEqual(failed.raw, b"\xff\xff")
        self.assertEqual(failed.value, "FF FF")
        self.assertEqual(parent.raw, item)

    def test_2019_reserved_region_attr_bits_warn_and_preserve(self):
        item = circle_item("2019", attr=0x2200, area_id=9, lat=1, lon=2,
                           radius=3, name="X")
        body = set_envelope(0, 1, item)
        res = decode("2019", 0x8600, body)
        self.assertEqual(res.status, BODY_FULL)
        assert_only_warning(self, res, RESERVED_BIT)
        diag = res.diagnostics[0]
        self.assertEqual((diag.start, diag.end), (6, 8))
        parent = res.fields[2]
        self.assertEqual(names(parent.children), [
            "区域ID", "区域属性", "中心点纬度", "中心点经度", "半径",
            "名称长度", "区域名称"])
        self.assertEqual(parent.children[1].value, 0x2200)
        self.assertEqual(parent.children[1].raw, b"\x22\x00")
        self.assertEqual(parent.raw, item)

    def test_2019_unknown_set_attr_warns_and_continues(self):
        res = decode("2019", 0x8600, b"\x07\x00")
        self.assertEqual(res.status, BODY_FULL)
        assert_only_warning(self, res, UNKNOWN_ENUM)
        self.assertEqual(names(res.fields), ["设置属性", "区域总数"])
        self.assertEqual(res.fields[0].value, 7)
        self.assertEqual(res.fields[0].raw, b"\x07")
        item = circle_item("2019", attr=0, area_id=5, lat=1, lon=2, radius=3,
                           name="")
        res = decode("2019", 0x8600, set_envelope(0xFE, 1, item))
        self.assertEqual(res.status, BODY_FULL)
        assert_only_warning(self, res, UNKNOWN_ENUM)
        self.assertEqual(res.fields[0].value, 0xFE)
        self.assertEqual(res.fields[2].raw, item)
        self.assertEqual(res.fields[2].children[-1].value, "")

    def test_2019_truncated_tail_is_partial(self):
        text = "禁行区域A"
        gbk = text.encode("gbk")
        full = set_envelope(0, 1, circle_item("2019", attr=0x0003, area_id=1,
                                              lat=2, lon=3, radius=4, speed=80,
                                              duration=10, night=60, name=text))
        # 2 + 18 + 12 + 2 + 1 = 35 到超速持续时间末尾；夜间@35..37、名称长度@37..39、名称@39..48。
        self.assertEqual(len(full), 2 + 18 + 12 + 2 + 1 + 2 + 2 + len(gbk))
        with self.subTest(cut="missing 夜间最高速度"):
            res = decode("2019", 0x8600, full[:35])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            item = res.fields[2]
            self.assertEqual(names(item.children), [
                "区域ID", "区域属性", "中心点纬度", "中心点经度", "半径",
                "起始时间", "结束时间", "最高速度", "超速持续时间"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(35, 0)])
            self.assertEqual(names(res.fields), ["设置属性", "区域总数", "区域项[1]"])
        with self.subTest(cut="missing 名称长度"):
            res = decode("2019", 0x8600, full[:37])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            item = res.fields[2]
            self.assertEqual(names(item.children)[-1], "夜间最高速度")
            self.assertEqual(item.children[-1].value, 60)
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(37, 0)])
        with self.subTest(cut="truncated 区域名称"):
            cut = len(full) - 4
            res = decode("2019", 0x8600, full[:cut])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields),
                             ["设置属性", "区域总数", "区域项[1]",
                              "错误后未继续解析的字节"])
            item = res.fields[2]
            self.assertEqual(names(item.children)[-2:],
                             ["夜间最高速度", "名称长度"])
            self.assertEqual(item.children[-1].value, len(gbk))
            rest = res.fields[3]
            self.assertEqual((rest.offset, rest.length), (39, len(gbk) - 4))
            self.assertEqual(rest.raw, gbk[:-4])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(39, len(gbk) - 4)])

    def test_circle_cross_version_lengths_and_old_layout_not_full(self):
        body13 = set_envelope(1, 1, circle_item("2013", attr=0x003F))
        body19 = set_envelope(2, 1, circle_item(
            "2019", attr=0x4103, name="禁行区域A"))
        self.assertEqual((len(body13), len(body19)), (35, 48))
        self.assertNotEqual(len(body13), len(body19))
        with self.subTest(direction="2019 body decoded as 2013"):
            res = decode("2013", 0x8600, body19)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
            self.assertEqual(error_codes(res), [])
            item = res.fields[2]
            # 旧版只认到超速持续时间（body 偏移 35）；夜间/名称是未归属尾部。
            self.assertEqual(names(item.children), [
                "区域ID", "区域属性", "中心点纬度", "中心点经度", "半径",
                "起始时间", "结束时间", "最高速度", "超速持续时间"])
            self.assertEqual((item.offset, item.length), (2, 33))
            self.assertEqual(res.fields[-1].name, "未归属的尾部字节")
            self.assertEqual(res.fields[-1].raw, body19[35:])
            self.assertEqual(res.fields[-1].length, 13)
        with self.subTest(direction="2013 body decoded as 2019"):
            res = decode("2019", 0x8600, body13)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(warning_codes(res), [])
            item = res.fields[2]
            # 2019 读到超速持续时间后仍要求夜间最高速度 WORD、名称长度 WORD。
            self.assertEqual(names(item.children), [
                "区域ID", "区域属性", "中心点纬度", "中心点经度", "半径",
                "起始时间", "结束时间", "最高速度", "超速持续时间"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(35, 0)])

    def test_2019_circle_unsigned_max_values(self):
        item = circle_item("2019", area_id=0xFFFFFFFF, attr=0x0003,
                           lat=0xFFFFFFFF, lon=0x80000000, radius=0xFFFFFFFF,
                           speed=0xFFFF, duration=0xFF, night=0xFFFF,
                           name="边界")
        body = set_envelope(2, 1, item)
        res = decode("2019", 0x8600, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(values(res.fields[2].children), [
            0xFFFFFFFF, 0x0003, 0xFFFFFFFF, 0x80000000, 0xFFFFFFFF,
            START_DIGITS, END_DIGITS, 0xFFFF, 0xFF, 0xFFFF, 4, "边界",
        ])

    def test_multiple_regions_and_region_count_boundaries_both_versions(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                first = circle_item(version, area_id=1, attr=0x0003,
                                    name="甲" if version == "2019" else None)
                second = circle_item(version, area_id=2, attr=0x0000,
                                     name="" if version == "2019" else None)
                # 两个区域项：第一项有时段/限速，第二项无；字段分组互不串位。
                res = decode(version, 0x8600,
                             set_envelope(1, 2, first + second))
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                first_off = 2
                second_off = 2 + len(first)
                self.assertEqual(sig(res.fields), [
                    ("设置属性", 0, 1), ("区域总数", 1, 1),
                    ("区域项[1]", first_off, len(first)),
                    ("区域项[2]", second_off, len(second)),
                ])
                one, two = res.fields[2], res.fields[3]
                self.assertEqual((one.raw, two.raw), (first, second))
                self.assertEqual(one.value, "区域ID=1")
                self.assertEqual(two.value, "区域ID=2")
                self.assertEqual(one.children[0].offset, first_off)
                self.assertEqual(two.children[0].offset, second_off)
                self.assertEqual(two.children[0].value, 2)
                expected_second = ["区域ID", "区域属性", "中心点纬度",
                                   "中心点经度", "半径"]
                if version == "2019":
                    expected_second += ["名称长度", "区域名称"]
                    self.assertEqual(two.children[-2].value, 0)
                    self.assertEqual((two.children[-1].offset,
                                      two.children[-1].value,
                                      two.children[-1].length),
                                     (second_off + 20, "", 0))
                self.assertEqual(names(two.children), expected_second)
                self.assertEqual(two.children[-1].offset,
                                 second_off + (20 if version == "2019" else 14))
                # 区域总数=255 但后续 0 字节：截断 partial，不臆造区域项。
                res = decode(version, 0x8600, b"\x00\xff")
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [BODY_TRUNCATED])
                self.assertEqual(names(res.fields), ["设置属性", "区域总数"])
                self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                                 [(2, 0)])
                # 声明 2 项但只有第 1 项：第 2 项起始处截断。
                res = decode(version, 0x8600, set_envelope(0, 2, first))
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [BODY_TRUNCATED])
                self.assertEqual(names(res.fields),
                                 ["设置属性", "区域总数", "区域项[1]"])
                self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                                 [(second_off, 0)])
                # 声明 1 项却给了 2 项：第 2 项成为未归属尾部，不并入第 1 项。
                res = decode(version, 0x8600, set_envelope(0, 1, first + second))
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                self.assertEqual(names(res.fields), [
                    "设置属性", "区域总数", "区域项[1]", "未归属的尾部字节"])
                tail = res.fields[-1]
                self.assertEqual((tail.raw, tail.offset, tail.length),
                                 (second, second_off, len(second)))


# ------------------------------------------------------------------ 0x8602 矩形
class RectangleTests(unittest.TestCase):
    COORDS = (39900000, 116300000, 39800000, 116500000)

    def test_2013_full_layout_with_time_and_speed(self):
        item = rect_item("2013", area_id=0x01020304, attr=0x003F,
                         ul_lat=self.COORDS[0], ul_lon=self.COORDS[1],
                         lr_lat=self.COORDS[2], lr_lon=self.COORDS[3],
                         speed=90, duration=15)
        self.assertEqual(len(item), 37)
        body = set_envelope(1, 1, item)
        self.assertEqual(len(body), 39)
        res = decode("2013", 0x8602, body)
        self.assertEqual(res.name, "设置矩形区域")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(sig(res.fields), [
            ("设置属性", 0, 1), ("区域总数", 1, 1), ("区域项[1]", 2, 37)])
        parent = res.fields[2]
        self.assertEqual(parent.raw, item)
        self.assertEqual(parent.value, "区域ID=16909060")
        self.assertEqual(sig(parent.children), [
            ("区域ID", 2, 4),
            ("区域属性", 6, 2),
            ("左上点纬度", 8, 4),
            ("左上点经度", 12, 4),
            ("右下点纬度", 16, 4),
            ("右下点经度", 20, 4),
            ("起始时间", 24, 6),
            ("结束时间", 30, 6),
            ("最高速度", 36, 2),
            ("超速持续时间", 38, 1),
        ])
        self.assertEqual(values(parent.children), [
            0x01020304, 0x003F, *self.COORDS,
            START_DIGITS, END_DIGITS, 90, 15,
        ])
        self.assertEqual(parent.children[8].raw, b"\x00\x5a")
        self.assertEqual(parent.children[9].raw, b"\x0f")

    def test_2013_attribute_branches(self):
        base = ["区域ID", "区域属性", "左上点纬度", "左上点经度",
                "右下点纬度", "右下点经度"]
        cases = {
            0x0000: base,
            0x0001: base + ["起始时间", "结束时间"],
            0x0002: base + ["最高速度", "超速持续时间"],
            0x0003: base + ["起始时间", "结束时间", "最高速度", "超速持续时间"],
            0xC000: base,
        }
        for attr, expected in cases.items():
            with self.subTest(attr=hex(attr)):
                item = rect_item("2013", area_id=3, attr=attr, speed=88,
                                 duration=12)
                res = decode("2013", 0x8602, set_envelope(0, 1, item))
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                parent = res.fields[2]
                self.assertEqual(parent.raw, item)
                self.assertEqual(names(parent.children), expected)
                self.assertEqual(parent.children[1].value, attr)
                self.assertEqual(parent.children[1].raw, u16(attr))

    def test_2013_truncated_conditional_speed_is_partial(self):
        full = set_envelope(0, 1, rect_item("2013", attr=0x0002, area_id=1,
                                            speed=90, duration=15))
        # 2 + 22 = 24 到坐标末尾；最高速度@24..26、超速持续时间@26..27。
        self.assertEqual(len(full), 27)
        res = decode("2013", 0x8602, full[:25])     # 最高速度仅 1/2 字节
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(error_codes(res), [BODY_TRUNCATED])
        self.assertEqual(names(res.fields),
                         ["设置属性", "区域总数", "区域项[1]",
                          "错误后未继续解析的字节"])
        parent = res.fields[2]
        self.assertEqual(names(parent.children), [
            "区域ID", "区域属性", "左上点纬度", "左上点经度",
            "右下点纬度", "右下点经度"])
        self.assertEqual((parent.offset, parent.length), (2, 22))
        rest = res.fields[3]
        self.assertEqual((rest.offset, rest.length), (24, 1))
        self.assertEqual(rest.raw, full[24:25])
        self.assertEqual([(d.code, d.start, d.end) for d in res.diagnostics],
                         [(BODY_TRUNCATED, 24, 1)])

    def test_2013_trailing_bytes_are_partial(self):
        item = rect_item("2013", attr=0x0000, area_id=1)
        res = decode("2013", 0x8602, set_envelope(0, 1, item) + b"\xde\xad")
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
        self.assertEqual(error_codes(res), [])
        self.assertEqual(names(res.fields),
                         ["设置属性", "区域总数", "区域项[1]", "未归属的尾部字节"])
        self.assertEqual(res.fields[-1].raw, b"\xde\xad")
        self.assertEqual(len(res.fields[2].children), 6)

    def test_2019_full_layout_with_night_speed_and_gbk_name(self):
        text = "矩形禁区"
        gbk = text.encode("gbk")
        self.assertEqual(len(gbk), 8)
        item = rect_item("2019", area_id=0x01020304, attr=0x0103,
                         ul_lat=self.COORDS[0], ul_lon=self.COORDS[1],
                         lr_lat=self.COORDS[2], lr_lon=self.COORDS[3],
                         speed=90, duration=15, night=70, name=text)
        self.assertEqual(len(item), 49)
        body = set_envelope(2, 1, item)
        self.assertEqual(len(body), 51)
        res = decode("2019", 0x8602, body)
        self.assertEqual(res.name, "设置矩形区域")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(sig(res.fields), [
            ("设置属性", 0, 1), ("区域总数", 1, 1), ("区域项[1]", 2, 49)])
        parent = res.fields[2]
        self.assertEqual(parent.raw, item)
        self.assertEqual(parent.value, "区域ID=16909060")
        self.assertEqual(sig(parent.children), [
            ("区域ID", 2, 4),
            ("区域属性", 6, 2),
            ("左上点纬度", 8, 4),
            ("左上点经度", 12, 4),
            ("右下点纬度", 16, 4),
            ("右下点经度", 20, 4),
            ("起始时间", 24, 6),
            ("结束时间", 30, 6),
            ("最高速度", 36, 2),
            ("超速持续时间", 38, 1),
            ("夜间最高速度", 39, 2),
            ("名称长度", 41, 2),
            ("区域名称", 43, 8),
        ])
        self.assertEqual(values(parent.children), [
            0x01020304, 0x0103, *self.COORDS,
            START_DIGITS, END_DIGITS, 90, 15, 70, 8, text,
        ])
        self.assertEqual(parent.children[10].raw, b"\x00\x46")
        self.assertEqual(parent.children[11].raw, b"\x00\x08")
        self.assertEqual(parent.children[12].raw, gbk)

    def test_2019_attribute_branches(self):
        base = ["区域ID", "区域属性", "左上点纬度", "左上点经度",
                "右下点纬度", "右下点经度"]
        tail = ["名称长度", "区域名称"]
        cases = {
            0x0000: base + tail,
            0x0001: base + ["起始时间", "结束时间"] + tail,
            0x0002: base + ["最高速度", "超速持续时间", "夜间最高速度"] + tail,
            0x0003: base + ["起始时间", "结束时间", "最高速度", "超速持续时间",
                            "夜间最高速度"] + tail,
            0xC000: base + tail,
        }
        for attr, expected in cases.items():
            with self.subTest(attr=hex(attr)):
                item = rect_item("2019", area_id=3, attr=attr, speed=88,
                                 duration=12, night=66, name="R")
                res = decode("2019", 0x8602, set_envelope(0, 1, item))
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                parent = res.fields[2]
                self.assertEqual(parent.raw, item)
                self.assertEqual(names(parent.children), expected)
                self.assertEqual(parent.children[1].value, attr)
                self.assertEqual(parent.children[-2].value, 1)
                self.assertEqual(parent.children[-1].value, "R")

    def test_2019_truncated_name_is_partial(self):
        text = "矩形禁区"
        gbk = text.encode("gbk")
        full = set_envelope(0, 1, rect_item("2019", attr=0x0000, area_id=1,
                                            name=text))
        # 2 + 22 + 2 = 26 到名称长度末尾；名称@26..34。
        self.assertEqual(len(full), 2 + 22 + 2 + len(gbk))
        cut = len(full) - 4
        res = decode("2019", 0x8602, full[:cut])
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(error_codes(res), [BODY_TRUNCATED])
        self.assertEqual(names(res.fields),
                         ["设置属性", "区域总数", "区域项[1]",
                          "错误后未继续解析的字节"])
        parent = res.fields[2]
        # 仅剩“名称长度”：名称字段因截断未建立，截断的 4 字节原样保留。
        self.assertEqual(names(parent.children), [
            "区域ID", "区域属性", "左上点纬度", "左上点经度",
            "右下点纬度", "右下点经度", "名称长度"])
        self.assertEqual(parent.children[-1].value, len(gbk))
        self.assertEqual(parent.children[-1].raw, b"\x00\x08")
        rest = res.fields[3]
        self.assertEqual((rest.offset, rest.length), (26, len(gbk) - 4))
        self.assertEqual(rest.raw, gbk[:-4])
        self.assertEqual([(d.code, d.start, d.end) for d in res.diagnostics],
                         [(BODY_TRUNCATED, 26, len(gbk) - 4)])

    def test_2019_trailing_bytes_are_partial(self):
        item = rect_item("2019", attr=0x0000, area_id=1, name="")
        body = set_envelope(0, 1, item) + b"\x00"
        res = decode("2019", 0x8602, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
        self.assertEqual(names(res.fields)[-1], "未归属的尾部字节")
        self.assertEqual(res.fields[-1].raw, b"\x00")
        self.assertEqual(len(res.fields[2].children), 8)

    def test_rect_cross_version_lengths_and_old_layout_not_full(self):
        body13 = set_envelope(1, 1, rect_item("2013", attr=0x0003))
        body19 = set_envelope(2, 1, rect_item("2019", attr=0x0103,
                                              name="矩形禁区"))
        self.assertEqual((len(body13), len(body19)), (39, 51))
        self.assertNotEqual(len(body13), len(body19))
        with self.subTest(direction="2019 body decoded as 2013"):
            res = decode("2013", 0x8602, body19)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
            self.assertEqual(error_codes(res), [])
            item = res.fields[2]
            self.assertEqual(names(item.children), [
                "区域ID", "区域属性", "左上点纬度", "左上点经度",
                "右下点纬度", "右下点经度", "起始时间", "结束时间",
                "最高速度", "超速持续时间"])
            self.assertEqual((item.offset, item.length), (2, 37))
            self.assertEqual(res.fields[-1].raw, body19[39:])
            self.assertEqual(res.fields[-1].length, 12)
        with self.subTest(direction="2013 body decoded as 2019"):
            res = decode("2019", 0x8602, body13)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            item = res.fields[2]
            self.assertEqual(names(item.children)[-1], "超速持续时间")
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(39, 0)])

    def test_multiple_regions_and_region_count_boundaries_both_versions(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                first = rect_item(version, area_id=1, attr=0x0003,
                                  name="甲" if version == "2019" else None)
                second = rect_item(version, area_id=2, attr=0x0000,
                                   name="" if version == "2019" else None)
                res = decode(version, 0x8602,
                             set_envelope(1, 2, first + second))
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                first_off = 2
                second_off = 2 + len(first)
                self.assertEqual(sig(res.fields), [
                    ("设置属性", 0, 1), ("区域总数", 1, 1),
                    ("区域项[1]", first_off, len(first)),
                    ("区域项[2]", second_off, len(second)),
                ])
                one, two = res.fields[2], res.fields[3]
                self.assertEqual((one.raw, two.raw), (first, second))
                self.assertEqual((one.children[0].offset,
                                  two.children[0].offset), (first_off, second_off))
                self.assertEqual(two.children[0].value, 2)
                expected_second = ["区域ID", "区域属性", "左上点纬度",
                                   "左上点经度", "右下点纬度", "右下点经度"]
                if version == "2019":
                    expected_second += ["名称长度", "区域名称"]
                    self.assertEqual(two.children[-2].value, 0)
                    self.assertEqual((two.children[-1].offset,
                                      two.children[-1].value,
                                      two.children[-1].length),
                                     (second_off + 24, "", 0))
                self.assertEqual(names(two.children), expected_second)
                self.assertEqual(two.children[-1].offset,
                                 second_off + (24 if version == "2019" else 18))
                # 区域总数=255 但后续 0 字节：截断 partial。
                res = decode(version, 0x8602, b"\x00\xff")
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [BODY_TRUNCATED])
                self.assertEqual(names(res.fields), ["设置属性", "区域总数"])
                self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                                 [(2, 0)])
                # 声明 2 项但只有第 1 项：第 2 项起始处截断。
                res = decode(version, 0x8602, set_envelope(0, 2, first))
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [BODY_TRUNCATED])
                self.assertEqual(names(res.fields),
                                 ["设置属性", "区域总数", "区域项[1]"])
                self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                                 [(second_off, 0)])
                # 声明 1 项却给了 2 项：第 2 项成为未归属尾部。
                res = decode(version, 0x8602, set_envelope(0, 1, first + second))
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                tail = res.fields[-1]
                self.assertEqual(tail.name, "未归属的尾部字节")
                self.assertEqual((tail.raw, tail.offset, tail.length),
                                 (second, second_off, len(second)))


# ------------------------------------------------------------------ 0x8604 多边形
class PolygonTests(unittest.TestCase):
    VERTICES = [(39900000, 116300000), (39910000, 116400000),
                (39920000, 116500000)]

    def test_2013_full_layout_with_vertices(self):
        body = polygon_body("2013", area_id=0x01020304, attr=0x003F,
                            vertices=self.VERTICES, speed=100, duration=20)
        self.assertEqual(len(body), 47)
        res = decode("2013", 0x8604, body)
        self.assertEqual(res.name, "设置多边形区域")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(sig(res.fields), [
            ("区域ID", 0, 4),
            ("区域属性", 4, 2),
            ("起始时间", 6, 6),
            ("结束时间", 12, 6),
            ("最高速度", 18, 2),
            ("超速持续时间", 20, 1),
            ("区域总顶点数", 21, 2),
            ("顶点项[1]", 23, 8),
            ("顶点项[2]", 31, 8),
            ("顶点项[3]", 39, 8),
        ])
        self.assertEqual(values(res.fields[:7]), [
            0x01020304, 0x003F, START_DIGITS, END_DIGITS, 100, 20, 3])
        self.assertEqual(res.fields[6].raw, b"\x00\x03")
        for index, (lat, lon) in enumerate(self.VERTICES):
            parent = res.fields[7 + index]
            start = 23 + 8 * index
            self.assertEqual((parent.offset, parent.length), (start, 8))
            self.assertEqual(parent.value, f"纬度={lat}, 经度={lon}")
            self.assertEqual(sig(parent.children), [
                ("顶点纬度", start, 4), ("顶点经度", start + 4, 4)])
            self.assertEqual(values(parent.children), [lat, lon])
        self.assertEqual(res.fields[7].raw,
                         u32(self.VERTICES[0][0]) + u32(self.VERTICES[0][1]))

    def test_2013_attribute_branches(self):
        vertices = [(100, 200), (300, 400)]
        for attr in (0x0000, 0x0001, 0x0002, 0x0003):
            with self.subTest(attr=hex(attr)):
                body = polygon_body("2013", attr=attr, vertices=vertices,
                                    speed=50, duration=5)
                res = decode("2013", 0x8604, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                expected = ["区域ID", "区域属性"]
                if attr & 1:
                    expected += ["起始时间", "结束时间"]
                if attr & 2:
                    expected += ["最高速度", "超速持续时间"]
                expected += ["区域总顶点数", "顶点项[1]", "顶点项[2]"]
                self.assertEqual(names(res.fields), expected)
                # 条件字段紧跟在区域属性之后、区域总顶点数之前。
                count_off = 6 + (12 if attr & 1 else 0) + (3 if attr & 2 else 0)
                count_field = res.fields[expected.index("区域总顶点数")]
                self.assertEqual((count_field.offset, count_field.length,
                                  count_field.value), (count_off, 2, 2))
                first_vertex = res.fields[expected.index("顶点项[1]")]
                self.assertEqual((first_vertex.offset, first_vertex.length),
                                 (count_off + 2, 8))
                second_vertex = res.fields[expected.index("顶点项[2]")]
                self.assertEqual((second_vertex.offset, second_vertex.length),
                                 (count_off + 10, 8))

    def test_2013_vertex_count_boundaries(self):
        with self.subTest(count=0):
            res = decode("2013", 0x8604,
                         polygon_body("2013", attr=0, vertices=[]))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            self.assertEqual(sig(res.fields), [
                ("区域ID", 0, 4), ("区域属性", 4, 2), ("区域总顶点数", 6, 2)])
            self.assertEqual(res.fields[2].value, 0)
        with self.subTest(count=2, note="原文表未规定最小顶点数"):
            body = polygon_body("2013", attr=0, vertices=[(1, 2), (3, 4)])
            res = decode("2013", 0x8604, body)
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            self.assertEqual(names(res.fields), [
                "区域ID", "区域属性", "区域总顶点数", "顶点项[1]", "顶点项[2]"])
        with self.subTest(count=0xFFFF, note="WORD 最大值但无顶点字节→截断"):
            body = u32(1) + u16(0) + u16(0xFFFF)
            res = decode("2013", 0x8604, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields),
                             ["区域ID", "区域属性", "区域总顶点数"])
            self.assertEqual(res.fields[2].value, 0xFFFF)
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(8, 0)])

    def test_2013_truncated_vertex_is_partial(self):
        header = u32(1) + u16(0) + u16(3)
        two_vertices = u32(1) + u32(2) + u32(3) + u32(4)
        with self.subTest(cut="exactly two vertices then end"):
            body = header + two_vertices
            res = decode("2013", 0x8604, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields), [
                "区域ID", "区域属性", "区域总顶点数", "顶点项[1]", "顶点项[2]"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(24, 0)])
        with self.subTest(cut="third vertex only 3 of 4 latitude bytes"):
            body = header + two_vertices + b"\x01\x02\x03"
            res = decode("2013", 0x8604, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields), [
                "区域ID", "区域属性", "区域总顶点数", "顶点项[1]", "顶点项[2]",
                "错误后未继续解析的字节"])
            rest = res.fields[-1]
            self.assertEqual((rest.offset, rest.length), (24, 3))
            self.assertEqual(rest.raw, b"\x01\x02\x03")
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(24, 3)])

    def test_2019_full_layout_tail_after_vertices(self):
        text = "多边形区域"
        gbk = text.encode("gbk")
        self.assertEqual(len(gbk), 10)
        body = polygon_body("2019", area_id=0x01020304, attr=0x003F,
                            vertices=self.VERTICES, speed=100, duration=20,
                            night=60, name=text)
        self.assertEqual(len(body), 61)
        res = decode("2019", 0x8604, body)
        self.assertEqual(res.name, "设置多边形区域")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(sig(res.fields), [
            ("区域ID", 0, 4),
            ("区域属性", 4, 2),
            ("起始时间", 6, 6),
            ("结束时间", 12, 6),
            ("最高速度", 18, 2),
            ("超速持续时间", 20, 1),
            ("区域总顶点数", 21, 2),
            ("顶点项[1]", 23, 8),
            ("顶点项[2]", 31, 8),
            ("顶点项[3]", 39, 8),
            ("夜间最高速度", 47, 2),   # 顶点项之后，不是最高速度之后
            ("名称长度", 49, 2),
            ("区域名称", 51, 10),
        ])
        self.assertEqual(values(res.fields)[:7], [
            0x01020304, 0x003F, START_DIGITS, END_DIGITS, 100, 20, 3])
        self.assertEqual(values(res.fields[10:]), [60, 10, text])
        self.assertEqual(res.fields[10].raw, b"\x00\x3c")
        self.assertEqual(res.fields[11].raw, b"\x00\x0a")
        self.assertEqual(res.fields[12].raw, gbk)
        for index, (lat, lon) in enumerate(self.VERTICES):
            parent = res.fields[7 + index]
            self.assertEqual(values(parent.children), [lat, lon])
            self.assertEqual(parent.children[0].offset, 23 + 8 * index)
            self.assertEqual(parent.children[1].offset, 27 + 8 * index)

    def test_2019_attribute_branches(self):
        vertices = [(100, 200), (300, 400)]
        for attr in (0x0000, 0x0001, 0x0002, 0x0003):
            with self.subTest(attr=hex(attr)):
                body = polygon_body("2019", attr=attr, vertices=vertices,
                                    speed=50, duration=5, night=40, name="P")
                res = decode("2019", 0x8604, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                expected = ["区域ID", "区域属性"]
                if attr & 1:
                    expected += ["起始时间", "结束时间"]
                if attr & 2:
                    expected += ["最高速度", "超速持续时间"]
                expected += ["区域总顶点数", "顶点项[1]", "顶点项[2]"]
                if attr & 2:
                    expected += ["夜间最高速度"]
                expected += ["名称长度", "区域名称"]
                self.assertEqual(names(res.fields), expected)
                count_off = 6 + (12 if attr & 1 else 0) + (3 if attr & 2 else 0)
                count_field = res.fields[expected.index("区域总顶点数")]
                self.assertEqual((count_field.offset, count_field.value),
                                 (count_off, 2))
                vertices_end = count_off + 2 + 16
                if attr & 2:
                    night = res.fields[expected.index("夜间最高速度")]
                    self.assertEqual((night.offset, night.length, night.value),
                                     (vertices_end, 2, 40))
                    vertices_end += 2
                name_len = res.fields[expected.index("名称长度")]
                name = res.fields[expected.index("区域名称")]
                self.assertEqual((name_len.offset, name_len.value),
                                 (vertices_end, 1))
                self.assertEqual((name.offset, name.length, name.value),
                                 (vertices_end + 2, 1, "P"))

    def test_2019_vertex_count_boundaries(self):
        with self.subTest(count=0):
            body = polygon_body("2019", attr=0, vertices=[], name="空")
            self.assertEqual(len(body), 12)
            res = decode("2019", 0x8604, body)
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            self.assertEqual(sig(res.fields), [
                ("区域ID", 0, 4), ("区域属性", 4, 2), ("区域总顶点数", 6, 2),
                ("名称长度", 8, 2), ("区域名称", 10, 2)])
            self.assertEqual(values(res.fields[2:]), [0, 2, "空"])
        with self.subTest(count=2, note="原文表未规定最小顶点数"):
            body = polygon_body("2019", attr=0, vertices=[(1, 2), (3, 4)],
                                name="N")
            res = decode("2019", 0x8604, body)
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            self.assertEqual(names(res.fields), [
                "区域ID", "区域属性", "区域总顶点数", "顶点项[1]", "顶点项[2]",
                "名称长度", "区域名称"])
            name_len = res.fields[-2]
            self.assertEqual((name_len.offset, name_len.value), (24, 1))
            self.assertEqual((res.fields[-1].offset, res.fields[-1].value),
                             (26, "N"))
        with self.subTest(count=0xFFFF, note="WORD 最大值但后面无顶点字节"):
            body = u32(1) + u16(0) + u16(0xFFFF)
            res = decode("2019", 0x8604, body)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields),
                             ["区域ID", "区域属性", "区域总顶点数"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(8, 0)])

    def test_2019_truncated_tail_is_partial(self):
        vertices = [(1, 2), (3, 4)]
        with self.subTest(cut="missing 夜间最高速度 before name"):
            full = polygon_body("2019", attr=0x0003, vertices=vertices,
                                speed=50, duration=5, night=40, name="X")
            # 6 + 12 + 3 + 2 + 16 = 39 到顶点末尾；夜间@39..41。
            res = decode("2019", 0x8604, full[:39])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields), [
                "区域ID", "区域属性", "起始时间", "结束时间", "最高速度",
                "超速持续时间", "区域总顶点数", "顶点项[1]", "顶点项[2]"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(39, 0)])
        with self.subTest(cut="missing 名称长度 when no speed bit"):
            full = polygon_body("2019", attr=0x0000, vertices=vertices,
                                name="")
            self.assertEqual(len(full), 8 + 16 + 2)
            res = decode("2019", 0x8604, full[:24])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields), [
                "区域ID", "区域属性", "区域总顶点数", "顶点项[1]", "顶点项[2]"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(24, 0)])
        with self.subTest(cut="truncated 区域名称"):
            text = "多边形"
            gbk = text.encode("gbk")     # 6 字节
            full = polygon_body("2019", attr=0, vertices=vertices, name=text)
            self.assertEqual(len(full), 8 + 16 + 2 + 6)
            res = decode("2019", 0x8604, full[:-2])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields), [
                "区域ID", "区域属性", "区域总顶点数", "顶点项[1]", "顶点项[2]",
                "名称长度", "错误后未继续解析的字节"])
            self.assertEqual(res.fields[-2].value, 6)
            rest = res.fields[-1]
            self.assertEqual((rest.offset, rest.length), (26, 4))
            self.assertEqual(rest.raw, gbk[:-2])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(26, 4)])

    def test_polygon_cross_version_lengths_and_old_layout_not_full(self):
        body13 = polygon_body("2013", attr=0x003F, vertices=self.VERTICES)
        body19 = polygon_body("2019", attr=0x003F, vertices=self.VERTICES,
                              name="多边形区域")
        self.assertEqual((len(body13), len(body19)), (47, 61))
        self.assertNotEqual(len(body13), len(body19))
        with self.subTest(direction="2019 body decoded as 2013"):
            res = decode("2013", 0x8604, body19)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
            self.assertEqual(error_codes(res), [])
            self.assertEqual(names(res.fields), [
                "区域ID", "区域属性", "起始时间", "结束时间", "最高速度",
                "超速持续时间", "区域总顶点数", "顶点项[1]", "顶点项[2]",
                "顶点项[3]", "未归属的尾部字节"])
            self.assertEqual(res.fields[-1].raw, body19[47:])
            self.assertEqual(res.fields[-1].length, 14)
        with self.subTest(direction="2013 body decoded as 2019"):
            res = decode("2019", 0x8604, body13)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(warning_codes(res), [])
            self.assertEqual(names(res.fields)[-1], "顶点项[3]")
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(47, 0)])


# ------------------------------------------------------------------ 0x8606 路线
class RouteTests(unittest.TestCase):
    def test_2013_full_layout_with_waypoint_branches(self):
        wp1 = waypoint_item("2013", wid=1, sid=10, lat=39910000,
                            lon=116400000, width=12, sattr=0x0F,
                            long_thr=300, short_thr=60, speed=80, duration=10)
        wp2 = waypoint_item("2013", wid=2, sid=11, lat=39920000,
                            lon=116500000, width=8, sattr=0x00)
        self.assertEqual((len(wp1), len(wp2)), (25, 18))
        body = route_body("2013", route_id=0x11223344, attr=0x003D,
                          waypoints=[wp1, wp2])
        self.assertEqual(len(body), 63)
        res = decode("2013", 0x8606, body)
        self.assertEqual(res.name, "设置路线")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(sig(res.fields), [
            ("路线ID", 0, 4),
            ("路线属性", 4, 2),
            ("起始时间", 6, 6),
            ("结束时间", 12, 6),
            ("路线总拐点数", 18, 2),
            ("拐点项[1]", 20, 25),
            ("拐点项[2]", 45, 18),
        ])
        self.assertEqual(values(res.fields[:5]), [
            0x11223344, 0x003D, START_DIGITS, END_DIGITS, 2])
        first, second = res.fields[5], res.fields[6]
        self.assertEqual((first.raw, second.raw), (wp1, wp2))
        self.assertEqual(first.value, "拐点ID=1, 路段ID=10")
        self.assertEqual(second.value, "拐点ID=2, 路段ID=11")
        self.assertEqual(sig(first.children), [
            ("拐点ID", 20, 4),
            ("路段ID", 24, 4),
            ("拐点纬度", 28, 4),
            ("拐点经度", 32, 4),
            ("路段宽度", 36, 1),
            ("路段属性", 37, 1),
            ("路段行驶过长阈值", 38, 2),
            ("路段行驶不足阈值", 40, 2),
            ("路段最高速度", 42, 2),
            ("路段超速持续时间", 44, 1),
        ])
        self.assertEqual(values(first.children), [
            1, 10, 39910000, 116400000, 12, 0x0F, 300, 60, 80, 10])
        self.assertEqual(sig(second.children), [
            ("拐点ID", 45, 4),
            ("路段ID", 49, 4),
            ("拐点纬度", 53, 4),
            ("拐点经度", 57, 4),
            ("路段宽度", 61, 1),
            ("路段属性", 62, 1),
        ])
        self.assertEqual(values(second.children), [
            2, 11, 39920000, 116500000, 8, 0x00])

    def test_2013_route_attribute_time_branch(self):
        for attr in (0x0000, 0x0001, 0x003D):
            with self.subTest(attr=hex(attr)):
                body = route_body("2013", attr=attr, waypoints=[])
                res = decode("2013", 0x8606, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(res.diagnostics, [])
                expected = ["路线ID", "路线属性"]
                if attr & 1:
                    expected += ["起始时间", "结束时间"]
                expected += ["路线总拐点数"]
                self.assertEqual(names(res.fields), expected)
                count_off = 18 if attr & 1 else 6
                count_field = res.fields[-1]
                self.assertEqual((count_field.offset, count_field.length,
                                  count_field.value), (count_off, 2, 0))
                self.assertEqual(len(body), count_off + 2)

    def test_waypoint_segment_attribute_branches_both_versions(self):
        base = ["拐点ID", "路段ID", "拐点纬度", "拐点经度",
                "路段宽度", "路段属性"]
        for version in ("2013", "2019"):
            for sattr in (0x00, 0x01, 0x02, 0x03, 0x0C):
                with self.subTest(version=version, sattr=hex(sattr)):
                    wp = waypoint_item(version, wid=7, sid=8, lat=1, lon=2,
                                       width=9, sattr=sattr, long_thr=11,
                                       short_thr=22, speed=33, duration=44,
                                       night=55)
                    body = route_body(version, attr=0, waypoints=[wp],
                                      name="")
                    res = decode(version, 0x8606, body)
                    self.assertEqual(res.status, BODY_FULL)
                    self.assertEqual(res.diagnostics, [])
                    expected_top = ["路线ID", "路线属性", "路线总拐点数", "拐点项[1]"]
                    if version == "2019":
                        expected_top += ["名称长度", "路线名称"]
                    self.assertEqual(names(res.fields), expected_top)
                    parent = res.fields[3]
                    self.assertEqual((parent.offset, parent.raw), (8, wp))
                    expected = list(base)
                    if sattr & 1:
                        expected += ["路段行驶过长阈值", "路段行驶不足阈值"]
                    if sattr & 2:
                        expected += ["路段最高速度", "路段超速持续时间"]
                        if version == "2019":
                            expected += ["路段夜间最高速度"]
                    self.assertEqual(names(parent.children), expected)
                    expected_sig = []
                    cursor = 8
                    for fname in expected:
                        size = {"拐点ID": 4, "路段ID": 4, "拐点纬度": 4,
                                "拐点经度": 4, "路段宽度": 1, "路段属性": 1,
                                "路段行驶过长阈值": 2, "路段行驶不足阈值": 2,
                                "路段最高速度": 2, "路段超速持续时间": 1,
                                "路段夜间最高速度": 2}[fname]
                        expected_sig.append((fname, cursor, size))
                        cursor += size
                    self.assertEqual(sig(parent.children), expected_sig)
                    self.assertEqual(cursor, 8 + len(wp))
                    self.assertEqual(cursor - 8, parent.length)
                    self.assertEqual(
                        parent.length,
                        18 + (4 if sattr & 1 else 0) + (3 if sattr & 2 else 0)
                        + (2 if version == "2019" and sattr & 2 else 0))
                    if sattr == 0x0C:
                        # bit2/3 是已定义南北纬/东西经标志，不得告警。
                        self.assertEqual(warning_codes(res), [])
                    if sattr & 2:
                        last = parent.children[-1]
                        if version == "2019":
                            self.assertEqual((last.name, last.value,
                                              last.length), ("路段夜间最高速度", 55, 2))
                        else:
                            self.assertEqual((last.name, last.value,
                                              last.length), ("路段超速持续时间", 44, 1))

    def test_2013_reserved_attr_bits_warn_and_do_not_shift_fields(self):
        with self.subTest(field="路线属性"):
            for attr in (0x0002, 0x0040, 0x8000):
                res = decode("2013", 0x8606,
                             route_body("2013", attr=attr, waypoints=[]))
                self.assertEqual(res.status, BODY_FULL)
                assert_only_warning(self, res, RESERVED_BIT)
                self.assertEqual(names(res.fields),
                                 ["路线ID", "路线属性", "路线总拐点数"])
                attr_field = res.fields[1]
                self.assertEqual((attr_field.value, attr_field.raw),
                                 (attr, u16(attr)))
                count_field = res.fields[2]
                self.assertEqual((count_field.offset, count_field.value), (6, 0))
                diag = res.diagnostics[0]
                self.assertEqual((diag.start, diag.end), (4, 6))
            # 保留位非零不改变 bit0 条件字段：bit0=1 仍有起止时间。
            attr = 0x0043        # bit0 时间 + bit1/bit6 保留
            res = decode("2013", 0x8606,
                         route_body("2013", attr=attr, waypoints=[]))
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, RESERVED_BIT)
            self.assertEqual(names(res.fields), [
                "路线ID", "路线属性", "起始时间", "结束时间", "路线总拐点数"])
            self.assertEqual(res.fields[1].value, attr)
            self.assertEqual((res.fields[4].offset, res.fields[4].value),
                             (18, 0))
            self.assertEqual(len(res.fields), 5)
        with self.subTest(field="路段属性"):
            wp = waypoint_item("2013", sattr=0x90)
            res = decode("2013", 0x8606,
                         route_body("2013", attr=0, waypoints=[wp]))
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, RESERVED_BIT)
            parent = res.fields[3]
            self.assertEqual(names(parent.children), [
                "拐点ID", "路段ID", "拐点纬度", "拐点经度", "路段宽度", "路段属性"])
            self.assertEqual((parent.children[-1].value, parent.children[-1].raw),
                             (0x90, b"\x90"))
            self.assertEqual((res.diagnostics[0].start,
                              res.diagnostics[0].end), (25, 26))
            # 保留位与 bit0/bit1 同时置位：仍按 bit0/bit1 出现全部条件字段。
            wp = waypoint_item("2013", sattr=0x13)
            res = decode("2013", 0x8606,
                         route_body("2013", attr=0, waypoints=[wp]))
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, RESERVED_BIT)
            parent = res.fields[3]
            self.assertEqual(names(parent.children), [
                "拐点ID", "路段ID", "拐点纬度", "拐点经度", "路段宽度",
                "路段属性", "路段行驶过长阈值", "路段行驶不足阈值",
                "路段最高速度", "路段超速持续时间"])
            self.assertEqual((parent.length, parent.children[5].value), (25, 0x13))
            self.assertEqual(parent.children[-1].name, "路段超速持续时间")

    def test_2019_reserved_attr_bits_warn_and_do_not_shift_fields(self):
        with self.subTest(field="路线属性"):
            # bit1 + bit6 + bit15 均保留；bit0=0 无线程时段；名称长度=0。
            attr = 0x8042
            res = decode("2019", 0x8606,
                         route_body("2019", attr=attr, waypoints=[], name=""))
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, RESERVED_BIT)
            self.assertEqual(names(res.fields), [
                "路线ID", "路线属性", "路线总拐点数", "名称长度", "路线名称"])
            self.assertEqual((res.fields[1].value, res.fields[1].raw),
                             (attr, u16(attr)))
            count_field = res.fields[2]
            self.assertEqual((count_field.offset, count_field.value), (6, 0))
            name_len = res.fields[3]
            self.assertEqual((name_len.offset, name_len.value), (8, 0))
            self.assertEqual((res.diagnostics[0].start,
                              res.diagnostics[0].end), (4, 6))
            # 保留位 + bit0=1：起止时间仍出现，计数与名称长度顺延。
            attr = 0x0043
            res = decode("2019", 0x8606,
                         route_body("2019", attr=attr, waypoints=[], name=""))
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, RESERVED_BIT)
            self.assertEqual(sig(res.fields), [
                ("路线ID", 0, 4), ("路线属性", 4, 2),
                ("起始时间", 6, 6), ("结束时间", 12, 6),
                ("路线总拐点数", 18, 2), ("名称长度", 20, 2),
                ("路线名称", 22, 0)])
            self.assertEqual(res.fields[1].value, attr)
        with self.subTest(field="路段属性"):
            for sattr in (0x10, 0x80, 0x90):
                wp = waypoint_item("2019", sattr=sattr, night=55)
                res = decode("2019", 0x8606,
                             route_body("2019", attr=0, waypoints=[wp],
                                        name=""))
                self.assertEqual(res.status, BODY_FULL)
                assert_only_warning(self, res, RESERVED_BIT)
                parent = res.fields[3]
                self.assertEqual(names(parent.children), [
                    "拐点ID", "路段ID", "拐点纬度", "拐点经度",
                    "路段宽度", "路段属性"])
                self.assertEqual((parent.children[-1].value,
                                  parent.children[-1].raw), (sattr, bytes([sattr])))
                self.assertEqual(parent.length, 18)
                self.assertEqual((res.diagnostics[0].start,
                                  res.diagnostics[0].end), (25, 26))
            # 保留位 + bit1=1：限速/持续/夜间仍出现，路段长度增加 5 字节。
            sattr = 0x92         # bit1 限速 + bit4/bit7 保留
            wp = waypoint_item("2019", sattr=sattr, night=55)
            res = decode("2019", 0x8606,
                         route_body("2019", attr=0, waypoints=[wp], name=""))
            self.assertEqual(res.status, BODY_FULL)
            assert_only_warning(self, res, RESERVED_BIT)
            parent = res.fields[3]
            self.assertEqual(names(parent.children), [
                "拐点ID", "路段ID", "拐点纬度", "拐点经度", "路段宽度",
                "路段属性", "路段最高速度", "路段超速持续时间",
                "路段夜间最高速度"])
            self.assertEqual((parent.length, parent.children[5].value),
                             (23, sattr))
            self.assertEqual(parent.children[-1].value, 55)
            self.assertEqual((res.diagnostics[0].start,
                              res.diagnostics[0].end), (25, 26))

    def test_2013_truncated_header_and_waypoint_are_partial(self):
        with self.subTest(cut="mid 起始时间 in header"):
            full = route_body("2013", attr=0x0001, waypoints=[])
            self.assertEqual(len(full), 20)
            res = decode("2013", 0x8606, full[:9])   # ID4+属性2+起始时间 3/6 字节
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields),
                             ["路线ID", "路线属性", "错误后未继续解析的字节"])
            self.assertEqual((res.fields[-1].offset, res.fields[-1].length),
                             (6, 3))
            self.assertEqual(res.fields[-1].raw, full[6:9])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(6, 3)])
        with self.subTest(cut="waypoint sattr bit1 expects speed but body ends"):
            wp = waypoint_item("2013", sattr=0x02, speed=80, duration=10)
            full = route_body("2013", attr=0, waypoints=[wp])
            # 路线头 8 字节 + 拐点固定头 18 字节 = 26；最高速度@26..28。
            res = decode("2013", 0x8606, full[:27])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields), [
                "路线ID", "路线属性", "路线总拐点数", "拐点项[1]",
                "错误后未继续解析的字节"])
            parent = res.fields[3]
            self.assertEqual((parent.offset, parent.length), (8, 18))
            self.assertEqual(names(parent.children), [
                "拐点ID", "路段ID", "拐点纬度", "拐点经度", "路段宽度", "路段属性"])
            self.assertEqual((res.fields[-1].offset, res.fields[-1].length),
                             (26, 1))
            self.assertEqual(res.fields[-1].raw, full[26:27])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(26, 1)])

    def test_2019_full_layout_with_night_speed_and_gbk_name(self):
        text = "机场专线"
        gbk = text.encode("gbk")
        self.assertEqual(len(gbk), 8)
        wp1 = waypoint_item("2019", wid=1, sid=10, lat=39910000,
                            lon=116400000, width=12, sattr=0x0F,
                            long_thr=300, short_thr=60, speed=80, duration=10,
                            night=55)
        wp2 = waypoint_item("2019", wid=2, sid=11, lat=39920000,
                            lon=116500000, width=8, sattr=0x00)
        self.assertEqual((len(wp1), len(wp2)), (27, 18))
        body = route_body("2019", route_id=0x11223344, attr=0x003D,
                          waypoints=[wp1, wp2], name=text)
        self.assertEqual(len(body), 75)
        res = decode("2019", 0x8606, body)
        self.assertEqual(res.name, "设置路线")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(sig(res.fields), [
            ("路线ID", 0, 4),
            ("路线属性", 4, 2),
            ("起始时间", 6, 6),
            ("结束时间", 12, 6),
            ("路线总拐点数", 18, 2),
            ("拐点项[1]", 20, 27),
            ("拐点项[2]", 47, 18),
            ("名称长度", 65, 2),
            ("路线名称", 67, 8),
        ])
        self.assertEqual(values(res.fields[:5]), [
            0x11223344, 0x003D, START_DIGITS, END_DIGITS, 2])
        self.assertEqual(values(res.fields[7:]), [8, text])
        self.assertEqual(res.fields[7].raw, b"\x00\x08")
        self.assertEqual(res.fields[8].raw, gbk)
        first, second = res.fields[5], res.fields[6]
        self.assertEqual((first.raw, second.raw), (wp1, wp2))
        self.assertEqual(sig(first.children), [
            ("拐点ID", 20, 4),
            ("路段ID", 24, 4),
            ("拐点纬度", 28, 4),
            ("拐点经度", 32, 4),
            ("路段宽度", 36, 1),
            ("路段属性", 37, 1),
            ("路段行驶过长阈值", 38, 2),
            ("路段行驶不足阈值", 40, 2),
            ("路段最高速度", 42, 2),
            ("路段超速持续时间", 44, 1),
            ("路段夜间最高速度", 45, 2),
        ])
        self.assertEqual(values(first.children), [
            1, 10, 39910000, 116400000, 12, 0x0F, 300, 60, 80, 10, 55])
        self.assertEqual(first.children[-1].raw, b"\x00\x37")
        self.assertEqual(sig(second.children), [
            ("拐点ID", 47, 4),
            ("路段ID", 51, 4),
            ("拐点纬度", 55, 4),
            ("拐点经度", 59, 4),
            ("路段宽度", 63, 1),
            ("路段属性", 64, 1),
        ])

    def test_2019_route_attribute_branches_and_name_after_waypoints(self):
        with self.subTest(attr="bit0=1, no waypoints, name present"):
            res = decode("2019", 0x8606,
                         route_body("2019", attr=0x0001, waypoints=[],
                                    name="直达"))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            self.assertEqual(sig(res.fields), [
                ("路线ID", 0, 4), ("路线属性", 4, 2),
                ("起始时间", 6, 6), ("结束时间", 12, 6),
                ("路线总拐点数", 18, 2), ("名称长度", 20, 2),
                ("路线名称", 22, 4)])
            self.assertEqual(values(res.fields[4:]), [0, 4, "直达"])
        with self.subTest(attr="bit0=0, no waypoints, empty name"):
            res = decode("2019", 0x8606,
                         route_body("2019", attr=0x0000, waypoints=[], name=""))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(names(res.fields), [
                "路线ID", "路线属性", "路线总拐点数", "名称长度", "路线名称"])
            self.assertEqual(sig(res.fields[2:]), [
                ("路线总拐点数", 6, 2), ("名称长度", 8, 2), ("路线名称", 10, 0)])
            self.assertEqual(values(res.fields[2:]), [0, 0, ""])
        with self.subTest(attr="bit0=0, one waypoint with both speed groups"):
            wp = waypoint_item("2019", wid=1, sid=10, lat=1, lon=2, width=8,
                               sattr=0x03, long_thr=10, short_thr=20,
                               speed=30, duration=40, night=50)
            self.assertEqual(len(wp), 27)
            res = decode("2019", 0x8606,
                         route_body("2019", attr=0, waypoints=[wp], name="N"))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            self.assertEqual(sig(res.fields), [
                ("路线ID", 0, 4), ("路线属性", 4, 2), ("路线总拐点数", 6, 2),
                ("拐点项[1]", 8, 27), ("名称长度", 35, 2), ("路线名称", 37, 1)])
            parent = res.fields[3]
            self.assertEqual(names(parent.children), [
                "拐点ID", "路段ID", "拐点纬度", "拐点经度", "路段宽度",
                "路段属性", "路段行驶过长阈值", "路段行驶不足阈值",
                "路段最高速度", "路段超速持续时间", "路段夜间最高速度"])
            self.assertEqual(values(parent.children),
                             [1, 10, 1, 2, 8, 0x03, 10, 20, 30, 40, 50])
            self.assertEqual((parent.children[-1].offset,
                              parent.children[-1].length), (33, 2))
            self.assertEqual((res.fields[4].value, res.fields[5].value), (1, "N"))

    def test_2019_truncated_tail_and_waypoint_night_speed_are_partial(self):
        with self.subTest(cut="missing route 名称长度"):
            body = route_body("2019", attr=0, waypoints=[], name="")
            self.assertEqual(len(body), 10)
            res = decode("2019", 0x8606, body[:8])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields),
                             ["路线ID", "路线属性", "路线总拐点数"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(8, 0)])
        with self.subTest(cut="waypoint sattr bit1 expects 夜间最高速度"):
            wp = waypoint_item("2019", sattr=0x03, speed=30, duration=40,
                               night=50)
            full = route_body("2019", attr=0, waypoints=[wp], name="N")
            # 路线头 8 + 固定头 18 + 长/不足 4 + 最高速度 2 + 持续 1 = 33；
            # 路段夜间最高速度@33..35。截到 33。
            res = decode("2019", 0x8606, full[:33])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(names(res.fields), [
                "路线ID", "路线属性", "路线总拐点数", "拐点项[1]"])
            parent = res.fields[3]
            self.assertEqual((parent.offset, parent.length), (8, 25))
            self.assertEqual(names(parent.children), [
                "拐点ID", "路段ID", "拐点纬度", "拐点经度", "路段宽度",
                "路段属性", "路段行驶过长阈值", "路段行驶不足阈值",
                "路段最高速度", "路段超速持续时间"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(33, 0)])
        with self.subTest(cut="truncated route name"):
            text = "机场专线"
            gbk = text.encode("gbk")
            full = route_body("2019", attr=0, waypoints=[], name=text)
            # 头 8 + 名称长度 2 = 10；名称@10..18。
            res = decode("2019", 0x8606, full[:-3])
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(sig(res.fields), [
                ("路线ID", 0, 4), ("路线属性", 4, 2), ("路线总拐点数", 6, 2),
                ("名称长度", 8, 2), ("错误后未继续解析的字节", 10, 5)])
            self.assertEqual(res.fields[3].value, len(gbk))
            self.assertEqual(res.fields[4].raw, gbk[:-3])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(10, 5)])

    def test_route_cross_version_lengths_and_old_layout_not_full(self):
        # 干净对照：拐点不含 2019 夜间速度（sattr bit1=0），仅路线尾部新增名称。
        wp13 = waypoint_item("2013", wid=1, sid=10, lat=1, lon=2, width=8,
                             sattr=0x01, long_thr=300, short_thr=60)
        wp19_same = waypoint_item("2019", wid=1, sid=10, lat=1, lon=2, width=8,
                                  sattr=0x01, long_thr=300, short_thr=60)
        self.assertEqual(wp13, wp19_same)       # 无夜间速度时拐点字节相同
        body13 = route_body("2013", attr=0x0001, waypoints=[wp13])
        body19 = route_body("2019", attr=0x0001, waypoints=[wp19_same],
                            name="路线X")
        self.assertEqual((len(body13), len(body19)), (42, 49))
        self.assertNotEqual(len(body13), len(body19))
        with self.subTest(direction="2019 body decoded as 2013"):
            res = decode("2013", 0x8606, body19)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
            self.assertEqual(error_codes(res), [])
            self.assertEqual(names(res.fields), [
                "路线ID", "路线属性", "起始时间", "结束时间", "路线总拐点数",
                "拐点项[1]", "未归属的尾部字节"])
            self.assertEqual(res.fields[-1].raw, body19[42:])
            self.assertEqual(res.fields[-1].length, 7)
            self.assertEqual(names(res.fields[5].children), [
                "拐点ID", "路段ID", "拐点纬度", "拐点经度", "路段宽度",
                "路段属性", "路段行驶过长阈值", "路段行驶不足阈值"])
        with self.subTest(direction="2013 body decoded as 2019"):
            res = decode("2019", 0x8606, body13)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertEqual(error_codes(res), [BODY_TRUNCATED])
            self.assertEqual(warning_codes(res), [])
            self.assertEqual(names(res.fields), [
                "路线ID", "路线属性", "起始时间", "结束时间", "路线总拐点数",
                "拐点项[1]"])
            self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                             [(42, 0)])
        with self.subTest(direction="2019 body with waypoint night decoded as 2013"):
            # 2019 拐点内有 2 字节夜间速度，旧版没有该字段；跨版解码不得判 full。
            wp_night13 = waypoint_item("2013", sattr=0x0F)
            wp_night19 = waypoint_item("2019", sattr=0x0F)
            old = route_body("2013", attr=0x003D, waypoints=[wp_night13,
                                                              wp_night13])
            new = route_body("2019", attr=0x003D, waypoints=[wp_night19,
                                                              wp_night19],
                             name="机场专线")
            self.assertNotEqual(len(old), len(new))
            res = decode("2013", 0x8606, new)
            self.assertEqual(res.status, BODY_PARTIAL)
            self.assertIn(BODY_TRAILING_BYTES, warning_codes(res))
            self.assertEqual(names(res.fields)[-1], "未归属的尾部字节")


# ------------------------------------------------------------------ 删除类
class DeleteTests(unittest.TestCase):
    CASES = [
        (0x8601, "区域数", "区域ID"),
        (0x8603, "区域数", "区域ID"),
        (0x8605, "区域数", "区域ID"),
        (0x8607, "路线数", "路线ID"),
    ]

    def test_normal_construction_both_versions_all_delete_ids(self):
        for version in ("2013", "2019"):
            for mid, count_name, id_name in self.CASES:
                with self.subTest(version=version, mid=hex(mid)):
                    # 0 表示删除全部：仅 1 字节，不跟 ID。
                    res = decode(version, mid, b"\x00")
                    self.assertEqual(res.name, EXPECTED_SCHEMAS[version][mid])
                    self.assertEqual(res.status, BODY_FULL)
                    self.assertEqual(res.diagnostics, [])
                    self.assertEqual(sig(res.fields), [(count_name, 0, 1)])
                    self.assertEqual(res.fields[0].value, 0)
                    self.assertEqual(res.fields[0].raw, b"\x00")
                    # DWORD ID 按无符号大端：最高位为 1 的 ID 不是负数。
                    body = (b"\x02" + u32(0x01020304) + u32(0xFFFFFFFF))
                    res = decode(version, mid, body)
                    self.assertEqual(res.status, BODY_FULL)
                    self.assertEqual(res.diagnostics, [])
                    self.assertEqual(sig(res.fields), [
                        (count_name, 0, 1),
                        (f"{id_name}[1]", 1, 4),
                        (f"{id_name}[2]", 5, 4),
                    ])
                    self.assertEqual(values(res.fields),
                                     [2, 0x01020304, 0xFFFFFFFF])
                    self.assertEqual(res.fields[1].raw, b"\x01\x02\x03\x04")
                    self.assertEqual(res.fields[2].raw, b"\xff\xff\xff\xff")

    def test_count_boundaries_0_125_126_255(self):
        # 原文：数量不超过 125 个，多于 125 个建议用多条消息。该表述不改变
        # 线格式；按 BYTE 计数逐项读取 DWORD ID，故 126/255 结构上仍可解码。
        for version in ("2013", "2019"):
            for mid, count_name, id_name in self.CASES:
                for count in (1, 125, 126, 255):
                    with self.subTest(version=version, mid=hex(mid),
                                      count=count):
                        ids = b"".join(u32(i) for i in range(count))
                        body = bytes([count]) + ids
                        res = decode(version, mid, body)
                        self.assertEqual(res.status, BODY_FULL)
                        self.assertEqual(res.diagnostics, [])
                        self.assertEqual(len(res.fields), count + 1)
                        self.assertEqual(res.fields[0].name, count_name)
                        self.assertEqual((res.fields[0].offset,
                                          res.fields[0].value), (0, count))
                        last = res.fields[-1]
                        self.assertEqual(last.name, f"{id_name}[{count}]")
                        self.assertEqual((last.offset, last.length, last.value),
                                         (1 + 4 * (count - 1), 4, count - 1))
                        self.assertEqual(res.fields[1].name, f"{id_name}[1]")
                        self.assertEqual((res.fields[1].offset,
                                          res.fields[1].value), (1, 0))

    def test_truncated_id_list_is_partial(self):
        for version in ("2013", "2019"):
            for mid, count_name, id_name in self.CASES:
                with self.subTest(version=version, mid=hex(mid),
                                  cut="mid ID with remainder"):
                    # 区域数=2，仅 1 个完整 ID + 下一个 ID 的前 2 字节。
                    body = b"\x02" + u32(7) + b"\x00\x01"
                    res = decode(version, mid, body)
                    self.assertEqual(res.status, BODY_PARTIAL)
                    self.assertEqual(error_codes(res), [BODY_TRUNCATED])
                    self.assertEqual(warning_codes(res), [])
                    self.assertEqual(names(res.fields), [
                        count_name, f"{id_name}[1]", "错误后未继续解析的字节"])
                    self.assertEqual(values(res.fields[:2]), [2, 7])
                    rest = res.fields[2]
                    self.assertEqual((rest.offset, rest.length, rest.raw),
                                     (5, 2, b"\x00\x01"))
                    self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                                     [(5, 2)])
                with self.subTest(version=version, mid=hex(mid),
                                  cut="exactly at next ID boundary"):
                    # 区域数=3，仅 2 个完整 ID，无剩余字节。
                    body = b"\x03" + u32(7) + u32(8)
                    res = decode(version, mid, body)
                    self.assertEqual(res.status, BODY_PARTIAL)
                    self.assertEqual(error_codes(res), [BODY_TRUNCATED])
                    self.assertEqual(names(res.fields), [
                        count_name, f"{id_name}[1]", f"{id_name}[2]"])
                    self.assertEqual(values(res.fields), [3, 7, 8])
                    self.assertEqual([(d.start, d.end) for d in res.diagnostics],
                                     [(9, 0)])

    def test_trailing_ids_beyond_count_are_partial(self):
        for version in ("2013", "2019"):
            for mid, count_name, id_name in self.CASES:
                with self.subTest(version=version, mid=hex(mid), case="count=0"):
                    body = b"\x00" + u32(0xCAFEBABE)
                    res = decode(version, mid, body)
                    self.assertEqual(res.status, BODY_PARTIAL)
                    self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                    self.assertEqual(error_codes(res), [])
                    self.assertEqual(names(res.fields),
                                     [count_name, "未归属的尾部字节"])
                    self.assertEqual(res.fields[1].raw, u32(0xCAFEBABE))
                    self.assertEqual((res.fields[1].offset,
                                      res.fields[1].length), (1, 4))
                with self.subTest(version=version, mid=hex(mid), case="count=1, two IDs"):
                    body = b"\x01" + u32(7) + u32(8)
                    res = decode(version, mid, body)
                    self.assertEqual(res.status, BODY_PARTIAL)
                    self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                    self.assertEqual(error_codes(res), [])
                    self.assertEqual(names(res.fields), [
                        count_name, f"{id_name}[1]", "未归属的尾部字节"])
                    self.assertEqual(values(res.fields[:2]), [1, 7])
                    self.assertEqual(res.fields[2].raw, u32(8))
                    self.assertEqual((res.fields[2].offset,
                                      res.fields[2].length), (5, 4))

    def test_2013_and_2019_delete_wire_layouts_are_identical(self):
        body = b"\x02" + u32(0x11223344) + u32(0x80000000)
        for mid, _, _ in self.CASES:
            with self.subTest(mid=hex(mid)):
                r13 = decode("2013", mid, body)
                r19 = decode("2019", mid, body)
                self.assertEqual(sig(r13.fields), sig(r19.fields))
                self.assertEqual(values(r13.fields), values(r19.fields))
                self.assertEqual((r13.status, r19.status),
                                 (BODY_FULL, BODY_FULL))
                self.assertEqual(r13.diagnostics, [])
                self.assertEqual(r19.diagnostics, [])


# ------------------------------------------------------ 全量不变量（两版所有 ID）
class AllAreasInvariantTests(unittest.TestCase):
    """对 16 个 schema 各解一个完整样本，检查字段切片、分区与中文注释不变量。"""

    def sample_bodies(self) -> dict[tuple[str, int], bytes]:
        wp13_full = waypoint_item("2013", wid=1, sid=10, sattr=0x0F,
                                  long_thr=300, short_thr=60, speed=80,
                                  duration=10)
        wp13_plain = waypoint_item("2013", wid=2, sid=11, sattr=0x00,
                                   width=8)
        wp19_full = waypoint_item("2019", wid=1, sid=10, sattr=0x0F,
                                  long_thr=300, short_thr=60, speed=80,
                                  duration=10, night=55)
        wp19_plain = waypoint_item("2019", wid=2, sid=11, sattr=0x00,
                                   width=8)
        return {
            ("2013", 0x8600): set_envelope(1, 1, circle_item(
                "2013", attr=0x003F, area_id=0x01020304, lat=39904500,
                lon=116407200, radius=500, speed=80, duration=10)),
            ("2013", 0x8601): b"\x02" + u32(0x01020304) + u32(0xFFFFFFFF),
            ("2013", 0x8602): set_envelope(1, 1, rect_item(
                "2013", attr=0x003F, speed=90, duration=15)),
            ("2013", 0x8603): b"\x01" + u32(0xFFFFFFFF),
            ("2013", 0x8604): polygon_body("2013", attr=0x003F),
            ("2013", 0x8605): b"\x01" + u32(0x01020304),
            ("2013", 0x8606): route_body("2013", attr=0x003D,
                                         waypoints=[wp13_full, wp13_plain]),
            ("2013", 0x8607): b"\x02" + u32(1) + u32(0xFFFFFFFF),
            ("2019", 0x8600): set_envelope(2, 1, circle_item(
                "2019", attr=0x4103, area_id=0x01020304, lat=39904500,
                lon=116407200, radius=500, speed=80, duration=10, night=60,
                name="禁行区域A")),
            ("2019", 0x8601): b"\x02" + u32(0x01020304) + u32(0xFFFFFFFF),
            ("2019", 0x8602): set_envelope(2, 1, rect_item(
                "2019", attr=0x0103, speed=90, duration=15, night=70,
                name="矩形禁区")),
            ("2019", 0x8603): b"\x01" + u32(0xFFFFFFFF),
            ("2019", 0x8604): polygon_body("2019", attr=0x003F,
                                           name="多边形区域"),
            ("2019", 0x8605): b"\x01" + u32(0x01020304),
            ("2019", 0x8606): route_body("2019", attr=0x003D,
                                         waypoints=[wp19_full, wp19_plain],
                                         name="机场专线"),
            ("2019", 0x8607): b"\x02" + u32(1) + u32(0xFFFFFFFF),
        }

    def test_field_partition_notes_and_base_offset_for_all_sixteen(self):
        bodies = self.sample_bodies()
        self.assertEqual(len(bodies), 16)
        self.assertEqual(set(bodies), {(v, m) for v in ("2013", "2019")
                                       for m in range(0x8600, 0x8608)})
        for item in areas.SCHEMAS:
            key = (item.version, item.message_id)
            body = bodies[key]
            for base in (0, 17):
                with self.subTest(schema=key, base_offset=base):
                    res = decode_schema(item, body, version=item.version,
                                        base_offset=base)
                    self.assertEqual(res.name, item.name)
                    self.assertEqual(res.status, BODY_FULL)
                    self.assertEqual(res.diagnostics, [])
                    # 顶层字段按顺序无重叠、无空隙覆盖整个消息体。
                    cursor = base
                    for field in res.fields:
                        self.assertEqual(field.offset, cursor)
                        self.assertEqual(field.length, len(field.raw))
                        self.assertEqual(
                            field.raw,
                            body[cursor - base:cursor - base + field.length])
                        cursor += field.length
                    self.assertEqual(cursor, base + len(body))
                    for field in walk_fields(res.fields):
                        self.assertGreaterEqual(field.offset, base)
                        self.assertEqual(field.length, len(field.raw))
                        start = field.offset - base
                        self.assertEqual(
                            field.raw, body[start:start + field.length])
                        # 每个字段都带中文注释，原始字节从不丢弃。
                        self.assertTrue(field.note, field.name)
                        self.assertTrue(has_cjk(field.note),
                                        f"{field.name}: {field.note!r}")
                        if field.children:
                            child_cursor = field.offset
                            for child in field.children:
                                self.assertEqual(child.offset, child_cursor)
                                child_cursor += child.length
                            self.assertEqual(child_cursor,
                                             field.offset + field.length)

    def test_base_offset_shifts_diagnostics_too(self):
        item = circle_item("2019", attr=0x2200, area_id=9, lat=1, lon=2,
                           radius=3, name="X")
        res = decode_schema(schema_for("2019", 0x8600),
                            set_envelope(0, 1, item),
                            version="2019", base_offset=17)
        self.assertEqual(res.status, BODY_FULL)
        assert_only_warning(self, res, RESERVED_BIT)
        diag = res.diagnostics[0]
        self.assertEqual((diag.start, diag.end), (17 + 6, 17 + 8))
        parent = res.fields[2]
        self.assertEqual(parent.offset, 17 + 2)
        self.assertEqual(parent.children[1].offset, 17 + 6)
        # attr=0x2200 无条件时段/限速：条目内 名称长度@18、区域名称@20。
        self.assertEqual(parent.children[-1].name, "区域名称")
        self.assertEqual(parent.children[-1].offset, 17 + 2 + 20)


if __name__ == "__main__":
    unittest.main()
