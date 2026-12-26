"""Synthetic unit tests for the JT/T 808 location-family schemas.

All bodies are built independently from production code (plain struct packing),
so a decoder bug cannot be hidden by reusing the same encoder on both sides.
Run from the tool root with::

    python -B -m unittest tests.test_schemas_location
"""
from __future__ import annotations

import json
import os
import random
import struct
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from msgcheck.diagnostics import (  # noqa: E402
    BODY_TRAILING_BYTES, BODY_TRUNCATED, CODE_DESCRIPTIONS, INVALID_BCD,
    OPAQUE_PAYLOAD, PENDING_CONFIRMATION, SOURCE_ERRATUM, UNKNOWN_ENUM,
    UNKNOWN_TLV,
)
from msgcheck.engine import decode_sources  # noqa: E402
from msgcheck.inputs import load_raw_bytes  # noqa: E402
from msgcheck.jt1078 import PROFILE as JTT1078_PROFILE  # noqa: E402
from msgcheck.jt808.schemas import location  # noqa: E402
from msgcheck.jt808.schemas._base import Schema, decode_schema  # noqa: E402
from msgcheck.report import (  # noqa: E402
    BODY_FULL, BODY_PARTIAL, INTEGRITY_PASS, Field,
)
from tests.builders import frame808  # noqa: E402


# ---------------------------------------------------------------------------
# Independent builders / helpers
# ---------------------------------------------------------------------------
SCHEMA_MAP = {(item.version, item.message_id): item for item in location.SCHEMAS}

LAT = 31_230_400            # 31.230400°, north
LON = 121_473_700           # 121.473700°, east
ALT = 1250                  # m
SPEED = 888                 # 88.8 km/h
DIRECTION = 270             # 正西
TIME_HEX = "261226143242"   # 26-12-26 14:32:42 (synthetic)
BASIC_NAMES = ["报警标志", "状态", "纬度", "经度", "高程", "速度", "方向", "时间"]
BASIC_OFFSETS = [0, 4, 8, 12, 16, 18, 20, 22]
BASIC_LENGTHS = [4, 4, 4, 4, 2, 2, 2, 6]
BASIC_VALUES = [0, 0, LAT, LON, ALT, SPEED, DIRECTION, TIME_HEX]


def u16(value: int) -> bytes:
    return struct.pack(">H", value)


def u32(value: int) -> bytes:
    return struct.pack(">I", value)


def tlv(tag: int, payload: bytes, declared: int | None = None) -> bytes:
    """One additional-info TLV; declared may lie to build malformed fixtures."""
    length = len(payload) if declared is None else declared
    return bytes([tag, length]) + payload


def loc_body(*, alarm: int = 0, status: int = 0, lat: int = LAT, lon: int = LON,
             alt: int = ALT, speed: int = SPEED, direction: int = DIRECTION,
             time_hex: str = TIME_HEX, tlvs: bytes = b"") -> bytes:
    return (u32(alarm) + u32(status) + u32(lat) + u32(lon) + u16(alt) +
            u16(speed) + u16(direction) + bytes.fromhex(time_hex) + tlvs)


BASIC = loc_body()


def decode(version: str, message_id: int, body: bytes, *, base_offset: int = 0,
           profile: str = "core"):
    item = SCHEMA_MAP[(version, message_id)]
    return decode_schema(item, body, version=version, profile=profile,
                         message_id=message_id, base_offset=base_offset)


def codes(result) -> list[str]:
    return [diag.code for diag in result.diagnostics]


def names(fields) -> list[str]:
    return [item.name for item in fields]


def field(result, name: str) -> Field:
    matches = [item for item in result.fields if item.name == name]
    if not matches:
        raise AssertionError(f"字段 {name!r} 不存在；实际 {names(result.fields)}")
    return matches[0]


def children_by_name(parent: Field) -> dict[str, Field]:
    result: dict[str, Field] = {}
    for child in parent.children:
        if child.name in result:
            raise AssertionError(f"重复子字段名 {child.name!r}")
        result[child.name] = child
    return result


def tlv_name(tag: int, label: str) -> str:
    return f"附加信息[0x{tag:02X} {label}]"


# Frequently reused TLV payloads (all synthetic).
P_MILEAGE = u32(123456)                 # 12345.6 km
P_FUEL = u16(400)                       # 40.0 L
P_REC_SPEED = u16(500)                  # 50.0 km/h
P_EVENT_ID = u16(7)
P_TIRE = bytes([230, 231, 0xFF] + list(range(1, 28)))   # 30 bytes
P_TEMP = u16(0x0014)                    # raw WORD 20
P_OVER_1 = bytes([0])                   # 无特定位置
P_OVER_5 = bytes([4]) + u32(0x00001234)  # 路段 + ID
P_AREA = bytes([1]) + u32(0x00005678) + bytes([0])      # 圆形区域, 进
P_SEG = u32(0x42) + u16(600) + bytes([1])               # 路段 66, 600s, 过长
P_EXT = u32(0x00004005)
P_IO = u16(0x0001)
P_ANALOG = u32(0x12345678)
P_RSSI = bytes([0x1E])
P_SATS = bytes([0x0C])
P_E0 = u32(12)
P_CUSTOM = b"\xDE\xAD\xBE\xEF"
P_FF = b"\x00\x01"


class RegistryTests(unittest.TestCase):
    def test_twelve_schemas_two_versions_six_message_ids(self):
        expected_ids = {0x0200, 0x0201, 0x0704, 0x8201, 0x8202, 0x8203}
        self.assertEqual(len(location.SCHEMAS), 12)
        self.assertEqual(set(SCHEMA_MAP), {
            (version, mid) for version in ("2013", "2019") for mid in expected_ids
        })
        for item in location.SCHEMAS:
            self.assertIsInstance(item, Schema)
            self.assertTrue(item.name)
            self.assertNotIn(item.name, ("", "未命名"))

    def test_standard_message_names(self):
        expected = {
            0x0200: "位置信息汇报",
            0x0201: "位置信息查询应答",
            0x0704: "定位数据批量上传",
            0x8201: "位置信息查询",
            0x8202: "临时位置跟踪控制",
            0x8203: "人工确认报警消息",
        }
        for version in ("2013", "2019"):
            for mid, name in expected.items():
                with self.subTest(version=version, mid=hex(mid)):
                    self.assertEqual(SCHEMA_MAP[(version, mid)].name, name)

    def test_per_version_decoders_are_independently_registered(self):
        # 0200 / 0201 / 0704 have version-specific semantics; each version must
        # get its own decorated decoder object, never share one registration.
        for mid in (0x0200, 0x0201, 0x0704):
            with self.subTest(mid=hex(mid)):
                self.assertIsNot(SCHEMA_MAP[("2013", mid)].decoder,
                                 SCHEMA_MAP[("2019", mid)].decoder)
        for mid in (0x8201, 0x8202, 0x8203):
            self.assertIsNot(SCHEMA_MAP[("2013", mid)].decoder,
                             SCHEMA_MAP[("2019", mid)].decoder)


# ---------------------------------------------------------------------------
# 0x0200 basic information
# ---------------------------------------------------------------------------
class BasicInfoTests(unittest.TestCase):
    def test_2013_basic_28_bytes_full_with_nonfatal_time_erratum(self):
        r = decode("2013", 0x0200, BASIC)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.name, "位置信息汇报")
        self.assertEqual(names(r.fields), BASIC_NAMES)
        self.assertEqual([f.offset for f in r.fields], BASIC_OFFSETS)
        self.assertEqual([f.length for f in r.fields], BASIC_LENGTHS)
        self.assertEqual([f.value for f in r.fields], BASIC_VALUES)
        self.assertEqual([f.raw for f in r.fields], [
            u32(0), u32(0), u32(LAT), u32(LON), u16(ALT), u16(SPEED),
            u16(DIRECTION), bytes.fromhex(TIME_HEX),
        ])
        # Only the non-fatal erratum; no error, still full.
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        diag = r.diagnostics[0]
        self.assertEqual(diag.severity, "warning")
        self.assertEqual(diag.layer, "body")
        self.assertEqual(diag.start, 0)
        self.assertIsNone(diag.end)
        for token in ("表23", "21", "22", "28", "笔误", "22 字节", "@0～@21",
                      "方向 WORD 的第二个字节"):
            self.assertIn(token, diag.message)
        # 前序 7 个字段共 22 字节（0～21），不是 21 字节；表印 @21 与方向字重叠。
        self.assertNotIn("共 21 字节", diag.message)
        self.assertTrue(all(d.severity != "error" for d in r.diagnostics))

    def test_2019_basic_28_bytes_full_without_any_diagnostic(self):
        r = decode("2019", 0x0200, BASIC)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(names(r.fields), BASIC_NAMES)
        self.assertEqual([f.offset for f in r.fields], BASIC_OFFSETS)
        self.assertEqual([f.length for f in r.fields], BASIC_LENGTHS)
        self.assertEqual([f.value for f in r.fields], BASIC_VALUES)
        self.assertEqual(r.diagnostics, [])

    def test_field_notes_document_units_and_time(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, BASIC)
                self.assertIn("海拔高度", field(r, "高程").note)
                self.assertIn("米", field(r, "高程").note)
                self.assertIn("1/10 km/h", field(r, "速度").note)
                # 展示工程换算值，同时字段 value 仍是原始 0.1 km/h 整数。
                self.assertIn("88.8 km/h", field(r, "速度").note)
                self.assertEqual(field(r, "速度").value, SPEED)
                self.assertIn("0～359", field(r, "方向").note)
                self.assertIn("正北为 0", field(r, "方向").note)
                self.assertIn("GMT+8", field(r, "时间").note)
                self.assertIn("BCD[6]", field(r, "时间").note)
                self.assertIn("@22", field(r, "时间").note)
                # 时间是 BCD[6]@22，不是表印的 @21；2019 不应出现勘误字样。
                if version == "2013":
                    self.assertIn("笔误", field(r, "时间").note)
                else:
                    self.assertNotIn("笔误", field(r, "时间").note)

    def test_base_offset_is_applied_to_all_field_offsets(self):
        body = loc_body(tlvs=tlv(0x01, P_MILEAGE))
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, body, base_offset=17)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual([f.offset for f in r.fields[:8]],
                                 [17, 21, 25, 29, 33, 35, 37, 39])
                tlv_field = r.fields[8]
                self.assertEqual(tlv_field.offset, 45)          # 17 + 28
                self.assertEqual(tlv_field.children[0].offset, 47)  # 17 + 28 + 2
                if version == "2013":
                    self.assertEqual(codes(r), [SOURCE_ERRATUM])
                    self.assertEqual(r.diagnostics[0].start, 17)
                else:
                    self.assertEqual(r.diagnostics, [])


# ---------------------------------------------------------------------------
# Alarm / status bit flags
# ---------------------------------------------------------------------------
class AlarmBitTests(unittest.TestCase):
    def test_2019_new_alarm_bits_15_16_17(self):
        r = decode("2019", 0x0200, loc_body(alarm=(1 << 15) | (1 << 16) | (1 << 17)))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        alarm = field(r, "报警标志")
        self.assertEqual(alarm.value, (1 << 15) | (1 << 16) | (1 << 17))
        self.assertEqual(names(alarm.children), [
            "bit15 违规行驶报警", "bit16 胎压预警", "bit17 右转盲区异常报警",
        ])
        self.assertEqual([c.value for c in alarm.children], [1, 1, 1])
        # Big-endian DWORD: bit15 is in byte 2, bit16/bit17 are in byte 1.
        self.assertEqual([c.offset for c in alarm.children], [2, 1, 1])
        self.assertIn("2019", alarm.note)
        self.assertIn("违规行驶", alarm.note)

    def test_2013_same_bits_15_16_17_are_reserved_not_2019_meanings(self):
        bits = (1 << 15) | (1 << 16) | (1 << 17)
        r = decode("2013", 0x0200, loc_body(alarm=bits))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        alarm = field(r, "报警标志")
        self.assertEqual(alarm.value, bits)
        self.assertEqual(names(alarm.children), [
            "bit15 保留（置位）", "bit16 保留（置位）", "bit17 保留（置位）",
        ])
        self.assertEqual([c.value for c in alarm.children], [1, 1, 1])
        joined = " ".join(c.name + c.note for c in alarm.children)
        for forbidden in ("违规行驶", "胎压", "右转盲区"):
            self.assertNotIn(forbidden, joined)

    def test_2019_bit3_dangerous_driving_and_bit29_collision_rollover(self):
        bits = (1 << 3) | (1 << 29)
        r = decode("2019", 0x0200, loc_body(alarm=bits))
        alarm = field(r, "报警标志")
        self.assertEqual(names(alarm.children), [
            "bit3 危险驾驶行为报警", "bit29 碰撞侧翻报警",
        ])
        self.assertEqual([c.value for c in alarm.children], [1, 1])
        self.assertEqual([c.offset for c in alarm.children], [3, 0])
        joined = " ".join(c.name for c in alarm.children)
        self.assertNotIn("危险预警", joined)
        self.assertNotIn("碰撞预警", joined)

    def test_2013_bit3_and_bit29_keep_2013_meanings(self):
        bits = (1 << 3) | (1 << 29)
        r = decode("2013", 0x0200, loc_body(alarm=bits))
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        alarm = field(r, "报警标志")
        self.assertEqual(names(alarm.children), [
            "bit3 危险预警", "bit29 碰撞预警",
        ])
        self.assertEqual([c.value for c in alarm.children], [1, 1])
        self.assertEqual([c.offset for c in alarm.children], [3, 0])
        joined = " ".join(c.name for c in alarm.children)
        self.assertNotIn("危险驾驶行为", joined)
        self.assertNotIn("碰撞侧翻", joined)

    def test_alarm_zero_has_no_set_bit_children(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, loc_body(alarm=0))
                self.assertEqual(field(r, "报警标志").children, [])
                self.assertEqual(r.status, BODY_FULL)

    def test_alarm_all_ones_covers_every_bit_without_warning(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, loc_body(alarm=0xFFFFFFFF))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [SOURCE_ERRATUM] if version == "2013" else [])
                alarm = field(r, "报警标志")
                self.assertEqual(alarm.value, 0xFFFFFFFF)
                self.assertEqual(len(alarm.children), 32)
                child_names = names(alarm.children)
                for bit in range(32):
                    self.assertTrue(any(n.startswith(f"bit{bit} ") for n in child_names),
                                    f"bit{bit} missing")
                self.assertEqual(len(set(child_names)), 32)
                self.assertEqual([c.value for c in alarm.children], [1] * 32)
                self.assertTrue(all(0 <= c.offset <= 3 for c in alarm.children))
                if version == "2019":
                    self.assertIn("bit3 危险驾驶行为报警", child_names)
                    self.assertIn("bit15 违规行驶报警", child_names)
                    self.assertIn("bit16 胎压预警", child_names)
                    self.assertIn("bit17 右转盲区异常报警", child_names)
                    self.assertIn("bit29 碰撞侧翻报警", child_names)
                    self.assertIn("bit31 保留（置位）", child_names)
                    self.assertNotIn("非法开门报警", " ".join(child_names))
                else:
                    self.assertIn("bit3 危险预警", child_names)
                    self.assertIn("bit29 碰撞预警", child_names)
                    self.assertIn("bit30 侧翻预警", child_names)
                    self.assertIn("bit31 非法开门报警", child_names)
                    self.assertIn("bit15 保留（置位）", child_names)
                    self.assertIn("bit16 保留（置位）", child_names)
                    self.assertIn("bit17 保留（置位）", child_names)
                    for forbidden in ("违规行驶", "胎压预警", "右转盲区", "危险驾驶行为", "碰撞侧翻"):
                        self.assertNotIn(forbidden, " ".join(child_names))


class StatusBitTests(unittest.TestCase):
    def test_2019_status_bit6_forward_collision_and_bit7_lane_departure(self):
        r = decode("2019", 0x0200, loc_body(status=(1 << 6) | (1 << 7)))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        status = field(r, "状态")
        kids = children_by_name(status)
        self.assertEqual(kids["bit6 前撞预警"].value, 1)
        self.assertEqual(kids["bit7 车道偏移预警"].value, 1)
        self.assertEqual(kids["bit6 前撞预警"].offset, 7)   # status@4 + byte3
        self.assertEqual(kids["bit7 车道偏移预警"].offset, 7)
        self.assertIn("前撞预警", kids["bit6 前撞预警"].note)
        self.assertIn("2019", kids["bit6 前撞预警"].note)
        # bit22=0 时也必须能直接看出“停止”。
        self.assertEqual(kids["bit22 车辆行驶状态（停止）"].value, 0)
        self.assertEqual(kids["bit22 车辆行驶状态（停止）"].offset, 5)
        self.assertNotIn("bit6 保留（置位）", kids)

    def test_2019_status_bit22_driving_and_stopped(self):
        for bit22 in (0, 1):
            with self.subTest(bit22=bit22):
                status_value = 1 << 22 if bit22 else 0
                r = decode("2019", 0x0200, loc_body(status=status_value))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.diagnostics, [])
                status = field(r, "状态")
                kids = children_by_name(status)
                expected_name = "bit22 车辆行驶状态（行驶）" if bit22 else "bit22 车辆行驶状态（停止）"
                self.assertIn(expected_name, kids)
                self.assertEqual(kids[expected_name].value, bit22)
                self.assertEqual(kids[expected_name].offset, 5)
                self.assertIn("停止", kids[expected_name].note)
                self.assertIn("行驶", kids[expected_name].note)
                # 没有额外的“保留”误判。
                self.assertFalse(any("保留" in n for n in kids))

    def test_2013_status_bits_6_7_22_are_reserved(self):
        status_value = (1 << 6) | (1 << 7) | (1 << 22)
        r = decode("2013", 0x0200, loc_body(status=status_value))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        status = field(r, "状态")
        kids = children_by_name(status)
        for bit in (6, 7, 22):
            name = f"bit{bit} 保留（置位）"
            self.assertIn(name, kids)
            self.assertEqual(kids[name].value, 1)
        joined = " ".join(c.name + c.note for c in status.children)
        for forbidden in ("前撞预警", "车道偏移", "车辆行驶状态", "行驶状态"):
            self.assertNotIn(forbidden, joined)

    def test_2013_status_bit22_clear_has_no_bit22_child(self):
        r = decode("2013", 0x0200, loc_body(status=0))
        status = field(r, "状态")
        self.assertFalse(any(c.name.startswith("bit22") for c in status.children))
        self.assertEqual(names(status.children), ["bit8-9 载重状态（空车）"])

    def test_status_all_ones_2019(self):
        r = decode("2019", 0x0200, loc_body(status=0xFFFFFFFF))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        status = field(r, "状态")
        kids = children_by_name(status)
        self.assertEqual(len(kids), 31)
        for bit in range(0, 8):
            self.assertTrue(any(n.startswith(f"bit{bit} ") for n in kids), f"bit{bit}")
        for bit in range(10, 23):
            self.assertTrue(any(n.startswith(f"bit{bit} ") for n in kids), f"bit{bit}")
        for bit in range(23, 32):
            self.assertIn(f"bit{bit} 保留（置位）", kids)
        self.assertEqual(kids["bit6 前撞预警"].value, 1)
        self.assertEqual(kids["bit7 车道偏移预警"].value, 1)
        self.assertEqual(kids["bit22 车辆行驶状态（行驶）"].value, 1)
        self.assertEqual(kids["bit8-9 载重状态（满载）"].value, "满载")
        self.assertNotIn("bit9", " ".join(k.name.split()[0] for k in status.children if k.name.startswith("bit9 ")))

    def test_status_all_ones_2013(self):
        r = decode("2013", 0x0200, loc_body(status=0xFFFFFFFF))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        status = field(r, "状态")
        kids = children_by_name(status)
        self.assertEqual(len(kids), 31)
        for bit in (6, 7, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31):
            self.assertIn(f"bit{bit} 保留（置位）", kids)
        self.assertEqual(kids["bit8-9 载重状态（满载）"].value, "满载")
        joined = " ".join(kids)
        for forbidden in ("前撞预警", "车道偏移", "车辆行驶状态"):
            self.assertNotIn(forbidden, joined)

    def test_status_bits_0_to_5_names_and_values(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, loc_body(status=0x3F))
                status = field(r, "状态")
                kids = children_by_name(status)
                for name in ("bit0 ACC", "bit1 定位", "bit2 南纬", "bit3 西经",
                             "bit4 停运状态", "bit5 经纬度加密"):
                    self.assertIn(name, kids)
                    self.assertEqual(kids[name].value, 1)
                self.assertIn("不解密", kids["bit5 经纬度加密"].note)
                self.assertIn("ACC 关", kids["bit0 ACC"].note)
                self.assertIn("未定位", kids["bit1 定位"].note)

    def test_load_state_bits_8_9_both_versions(self):
        expected = {0: "空车", 1: "半载", 2: "保留", 3: "满载"}
        for version in ("2013", "2019"):
            for state, label in expected.items():
                with self.subTest(version=version, state=state):
                    r = decode(version, 0x0200, loc_body(status=state << 8))
                    self.assertEqual(r.status, BODY_FULL)
                    status = field(r, "状态")
                    kids = children_by_name(status)
                    key = f"bit8-9 载重状态（{label}）"
                    self.assertIn(key, kids)
                    self.assertEqual(kids[key].value, label)
                    self.assertEqual(kids[key].offset, 6)   # status@4 + byte2
                    self.assertIn("00 空车", kids[key].note)
                    self.assertIn("11 满载", kids[key].note)
                    # bit8/bit9 are represented by the combined child only.
                    self.assertFalse(any(c.name.startswith(("bit8 ", "bit9 ")) for c in status.children))


# ---------------------------------------------------------------------------
# Coordinates, encryption hint and time
# ---------------------------------------------------------------------------
class CoordinateTimeTests(unittest.TestCase):
    def test_north_east_notes_and_raw_unsigned_values(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, BASIC)
                lat = field(r, "纬度")
                lon = field(r, "经度")
                self.assertEqual(lat.value, LAT)
                self.assertEqual(lon.value, LON)
                self.assertEqual(lat.raw, u32(LAT))
                self.assertEqual(lon.raw, u32(LON))
                self.assertIn("北纬 31.230400°", lat.note)
                self.assertIn("（N", lat.note)
                self.assertIn("bit2=0", lat.note)
                self.assertIn("东经 121.473700°", lon.note)
                self.assertIn("（E", lon.note)
                self.assertIn("bit3=0", lon.note)
                self.assertIn("百万分之一度", lat.note)
                self.assertIn("百万分之一度", lon.note)
                kids = children_by_name(field(r, "状态"))
                self.assertNotIn("bit2 南纬", kids)
                self.assertNotIn("bit3 西经", kids)

    def test_south_latitude_and_west_longitude(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, loc_body(status=(1 << 2) | (1 << 3)))
                self.assertEqual(r.status, BODY_FULL)
                lat = field(r, "纬度")
                lon = field(r, "经度")
                # 原始 DWORD 幅值保持不变；南纬/西经由状态位与 note 表达。
                self.assertEqual(lat.value, LAT)
                self.assertEqual(lon.value, LON)
                self.assertIn("南纬 31.230400°", lat.note)
                self.assertIn("（S", lat.note)
                self.assertIn("-31.230400", lat.note)
                self.assertIn("bit2=1", lat.note)
                self.assertIn("西经 121.473700°", lon.note)
                self.assertIn("（W", lon.note)
                self.assertIn("-121.473700", lon.note)
                self.assertIn("bit3=1", lon.note)
                self.assertNotIn("北纬", lat.note)
                self.assertNotIn("东经", lon.note)
                kids = children_by_name(field(r, "状态"))
                self.assertIn("bit2 南纬", kids)
                self.assertIn("bit3 西经", kids)
                self.assertEqual(kids["bit2 南纬"].value, 1)
                self.assertEqual(kids["bit3 西经"].value, 1)

    def test_zero_and_boundary_coordinates_are_not_rejected(self):
        cases = [
            (0, 0, "北纬 0.000000°", "东经 0.000000°"),
            (90_000_000, 180_000_000, "北纬 90.000000°", "东经 180.000000°"),
            (1, 1, "北纬 0.000001°", "东经 0.000001°"),
        ]
        for version in ("2013", "2019"):
            for lat, lon, lat_text, lon_text in cases:
                with self.subTest(version=version, lat=lat, lon=lon):
                    r = decode(version, 0x0200, loc_body(lat=lat, lon=lon))
                    self.assertEqual(r.status, BODY_FULL)
                    self.assertEqual(field(r, "纬度").value, lat)
                    self.assertEqual(field(r, "经度").value, lon)
                    self.assertIn(lat_text, field(r, "纬度").note)
                    self.assertIn(lon_text, field(r, "经度").note)
                    self.assertEqual(codes(r), [SOURCE_ERRATUM] if version == "2013" else [])

    def test_encrypted_flag_bit5_only_hints_raw_no_decryption(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                status_value = (1 << 5) | (1 << 2) | (1 << 3)
                r = decode(version, 0x0200, loc_body(status=status_value))
                self.assertEqual(r.status, BODY_FULL)
                lat = field(r, "纬度")
                lon = field(r, "经度")
                self.assertEqual(lat.value, LAT)       # 原始值原样保留
                self.assertEqual(lon.value, LON)
                for item in (lat, lon):
                    self.assertIn("加密", item.note)
                    self.assertIn("不尝试解密", item.note)
                    self.assertIn("原始", item.note)
                    self.assertNotIn("31.230400", item.note)
                    self.assertNotIn("121.473700", item.note)
                    self.assertNotIn("南纬", item.note)
                    self.assertNotIn("西经", item.note)
                kids = children_by_name(field(r, "状态"))
                self.assertIn("bit5 经纬度加密", kids)
                self.assertEqual(kids["bit5 经纬度加密"].value, 1)
                self.assertIn("不解密", kids["bit5 经纬度加密"].note)

    def test_valid_time_bcd_at_offset_22(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, loc_body(time_hex="991231235959"))
                self.assertEqual(r.status, BODY_FULL)
                time_field = field(r, "时间")
                self.assertEqual(time_field.offset, 22)
                self.assertEqual(time_field.length, 6)
                self.assertEqual(time_field.raw, bytes.fromhex("991231235959"))
                self.assertEqual(time_field.value, "991231235959")
                # 仅校验 BCD 半字节；不把 99 月/99 日等日历越界当作错误。
                self.assertIn("不校验日历合法性", time_field.note)
                self.assertEqual(codes(r), [SOURCE_ERRATUM] if version == "2013" else [])

    def test_invalid_bcd_time_is_partial_with_reader_error(self):
        bad = bytes.fromhex("261226143A42")   # nibble A in seconds high digit
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, loc_body(time_hex="000000000000")[:22] + bad)
                self.assertEqual(r.status, BODY_PARTIAL)
                expected = [SOURCE_ERRATUM, INVALID_BCD] if version == "2013" else [INVALID_BCD]
                self.assertEqual(codes(r), expected)
                diag = r.diagnostics[-1]
                self.assertEqual(diag.code, INVALID_BCD)
                self.assertEqual(diag.severity, "error")
                # decode_with passes BodyError.length into Diagnostic.end
                # (shared reader framework); INVALID_BCD covers 6 bytes.
                self.assertEqual(diag.start, 22)
                self.assertEqual(diag.end, 6)
                time_field = field(r, "时间")
                self.assertEqual(time_field.raw, bad)
                self.assertEqual(time_field.value, "261226143A42")
                self.assertIn("非十进制", diag.message)
                self.assertNotIn("未归属的尾部字节", names(r.fields))

    def test_invalid_bcd_time_stops_before_following_tlv_and_preserves_raw(self):
        tail = tlv(0x30, b"\x1E") + tlv(0x01, P_MILEAGE)
        body = loc_body(time_hex="261226143A42", tlvs=tail)
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                expected = [SOURCE_ERRATUM, INVALID_BCD] if version == "2013" else [INVALID_BCD]
                self.assertEqual(codes(r), expected)
                self.assertEqual(names(r.fields), BASIC_NAMES + ["错误后未继续解析的字节"])
                raw_tail = r.fields[-1]
                self.assertEqual(raw_tail.raw, tail)
                self.assertEqual(raw_tail.offset, 28)
                self.assertIn("错误后", raw_tail.name)


# ---------------------------------------------------------------------------
# TLV: known IDs with correct lengths
# ---------------------------------------------------------------------------
class TlvKnownTests(unittest.TestCase):
    def test_2019_all_known_tlvs_and_raw_only_tlvs(self):
        sequence = [
            (0x01, "里程", P_MILEAGE, 1),
            (0x02, "油量", P_FUEL, 1),
            (0x03, "行驶记录速度", P_REC_SPEED, 1),
            (0x04, "人工确认报警ID", P_EVENT_ID, 1),
            (0x05, "胎压", P_TIRE, 1),
            (0x06, "车厢温度", P_TEMP, 1),
            (0x11, "超速报警附加信息", P_OVER_1, 1),
            (0x11, "超速报警附加信息", P_OVER_5, 2),
            (0x12, "进出区域/路线报警附加信息", P_AREA, 3),
            (0x13, "路段行驶时间不足/过长报警附加信息", P_SEG, 3),
            (0x25, "扩展车辆信号状态位", P_EXT, 1),
            (0x2A, "IO状态位", P_IO, 1),
            (0x2B, "模拟量", P_ANALOG, 1),
            (0x30, "无线通信网络信号强度", P_RSSI, 1),
            (0x31, "GNSS定位卫星数", P_SATS, 1),
            (0xE0, "后续信息长度", P_E0, 0),
            (0xE1, "厂商自定义", P_CUSTOM, 0),
            (0xFF, "厂商自定义", P_FF, 0),
        ]
        tail = b"".join(tlv(tag, payload) for tag, _, payload, _ in sequence)
        r = decode("2019", 0x0200, loc_body(tlvs=tail))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        self.assertEqual(len(r.fields), 8 + len(sequence))
        self.assertEqual(names(r.fields[:8]), BASIC_NAMES)

        cursor = 28
        for index, (tag, label, payload, kid_count) in enumerate(sequence):
            with self.subTest(index=index, tag=hex(tag)):
                parent = r.fields[8 + index]
                raw = bytes([tag, len(payload)]) + payload
                self.assertEqual(parent.name, tlv_name(tag, label))
                self.assertEqual(parent.offset, cursor)
                self.assertEqual(parent.length, len(raw))
                self.assertEqual(parent.raw, raw)
                self.assertEqual(len(parent.children), kid_count)
                if kid_count:
                    self.assertEqual(parent.children[0].offset, cursor + 2)
                cursor += len(raw)
        self.assertEqual(cursor, len(r.fields[8].raw) + 28 + sum(
            len(f.raw) for f in r.fields[9:]))

        def parent(i):
            return r.fields[8 + i]

        # 0x01 里程: DWORD, 1/10 km
        self.assertEqual(parent(0).value, 123456)
        self.assertEqual(names(parent(0).children), ["里程"])
        self.assertEqual(parent(0).children[0].value, 123456)
        self.assertEqual(parent(0).children[0].raw, P_MILEAGE)
        self.assertEqual(parent(0).children[0].offset, 30)
        self.assertIn("12345.6 km", parent(0).children[0].note)
        self.assertIn("1/10 km", parent(0).note)

        # 0x02 油量: WORD, 1/10 L
        self.assertEqual(parent(1).value, 400)
        self.assertEqual(names(parent(1).children), ["油量"])
        self.assertEqual(parent(1).children[0].value, 400)
        self.assertIn("40.0 L", parent(1).children[0].note)

        # 0x03 行驶记录速度: WORD, 1/10 km/h
        self.assertEqual(parent(2).value, 500)
        self.assertEqual(names(parent(2).children), ["行驶记录速度"])
        self.assertEqual(parent(2).children[0].value, 500)
        self.assertIn("50.0 km/h", parent(2).children[0].note)

        # 0x04 人工确认报警事件 ID: WORD, from 1
        self.assertEqual(parent(3).value, 7)
        self.assertEqual(names(parent(3).children), ["报警事件ID"])
        self.assertEqual(parent(3).children[0].value, 7)
        self.assertIn("从 1 开始计数", parent(3).children[0].note)

        # 0x05 胎压: BYTE[30], kPa, 0xFF invalid
        self.assertEqual(parent(4).value, list(P_TIRE))
        self.assertEqual(names(parent(4).children), ["胎压"])
        self.assertEqual(parent(4).children[0].value, list(P_TIRE))
        self.assertEqual(parent(4).children[0].raw, P_TIRE)
        self.assertEqual(len(parent(4).children[0].value), 30)
        self.assertEqual(parent(4).children[0].value[2], 0xFF)
        for token in ("kPa", "0xFF", "前左1", "BYTE[30]"):
            self.assertIn(token, parent(4).children[0].note)

        # 0x06 车厢温度: WORD raw, sign bit described but not reinterpreted
        self.assertEqual(parent(5).value, 0x0014)
        self.assertEqual(names(parent(5).children), ["车厢温度"])
        self.assertEqual(parent(5).children[0].value, 0x0014)
        self.assertEqual(parent(5).children[0].raw, P_TEMP)
        self.assertIn("摄氏度", parent(5).children[0].note)
        self.assertIn("最高位为 1 表示负数", parent(5).children[0].note)
        self.assertIn("不擅自", parent(5).note)

        # 0x11 超速报警附加信息: 1 byte (type only) and 5 bytes (type + DWORD ID)
        over1 = parent(6)
        self.assertEqual(names(over1.children), ["位置类型"])
        self.assertEqual(over1.children[0].value, 0)
        self.assertEqual(over1.children[0].offset, over1.offset + 2)
        self.assertIn("无特定位置", over1.children[0].note)
        self.assertIn("1 字节", over1.note)
        over5 = parent(7)
        self.assertEqual(names(over5.children), ["位置类型", "区域或路段ID"])
        self.assertEqual([c.value for c in over5.children], [4, 0x1234])
        self.assertEqual([c.offset for c in over5.children], [over5.offset + 2, over5.offset + 3])
        self.assertEqual([c.raw for c in over5.children], [b"\x04", u32(0x1234)])
        self.assertIn("路段", over5.children[0].note)
        self.assertIn("5 字节", over5.note)

        # 0x12 进出区域/路线报警附加信息: BYTE[6]
        area = parent(8)
        self.assertEqual(names(area.children), ["位置类型", "区域或线路ID", "方向"])
        self.assertEqual([c.value for c in area.children], [1, 0x5678, 0])
        self.assertEqual([c.offset for c in area.children],
                         [area.offset + 2, area.offset + 3, area.offset + 7])
        self.assertIn("圆形区域", area.children[0].note)
        self.assertIn("0：进；1：出", area.children[2].note)
        self.assertIn("圆形区域", area.value)
        self.assertIn("进", area.value)

        # 0x13 路段行驶时间不足/过长报警附加信息: BYTE[7]
        seg = parent(9)
        self.assertEqual(names(seg.children), ["路段ID", "路段行驶时间", "结果"])
        self.assertEqual([c.value for c in seg.children], [0x42, 600, 1])
        self.assertEqual([c.offset for c in seg.children],
                         [seg.offset + 2, seg.offset + 6, seg.offset + 8])
        self.assertIn("秒", seg.children[1].note)
        self.assertIn("0：不足；1：过长", seg.children[2].note)
        self.assertIn("过长", seg.value)

        # 0x25 扩展车辆信号状态位: DWORD
        ext = parent(10)
        self.assertEqual(ext.value, 0x4005)
        self.assertEqual(names(ext.children), ["扩展车辆信号状态位"])
        self.assertEqual(ext.children[0].value, 0x4005)
        self.assertEqual(ext.children[0].raw, P_EXT)
        for token in ("近光灯", "远光灯", "离合器", "bit15–31 保留"):
            self.assertIn(token, ext.children[0].note)

        # 0x2A IO 状态位: WORD
        io = parent(11)
        self.assertEqual(io.value, 1)
        self.assertEqual(names(io.children), ["IO状态位"])
        self.assertEqual(io.children[0].value, 1)
        for token in ("深度休眠", "休眠状态", "bit2–15 保留"):
            self.assertIn(token, io.children[0].note)

        # 0x2B 模拟量: DWORD
        analog = parent(12)
        self.assertEqual(analog.value, 0x12345678)
        self.assertEqual(names(analog.children), ["模拟量"])
        self.assertEqual(analog.children[0].value, 0x12345678)
        self.assertIn("AD0", analog.children[0].note)
        self.assertIn("AD1", analog.children[0].note)

        # 0x30 无线通信网络信号强度: BYTE
        rssi = parent(13)
        self.assertEqual(rssi.value, 0x1E)
        self.assertEqual(names(rssi.children), ["无线通信网络信号强度"])
        self.assertEqual(rssi.children[0].value, 0x1E)
        self.assertEqual(rssi.children[0].raw, P_RSSI)

        # 0x31 GNSS 定位卫星数: BYTE
        sats = parent(14)
        self.assertEqual(sats.value, 0x0C)
        self.assertEqual(names(sats.children), ["GNSS定位卫星数"])
        self.assertEqual(sats.children[0].value, 0x0C)
        self.assertEqual(sats.children[0].raw, P_SATS)

        # 0xE0 后续信息长度: raw only, never used to split following TLVs
        e0 = parent(15)
        self.assertEqual(e0.children, [])
        self.assertEqual(e0.raw, b"\xE0\x04" + P_E0)
        self.assertEqual(e0.value, "00 00 00 0C")
        self.assertIn("后续信息长度", e0.note)
        self.assertIn("不据此切分", e0.note)
        # 0xE1–0xFF 厂商自定义: raw only
        for idx, tag, payload in ((16, 0xE1, P_CUSTOM), (17, 0xFF, P_FF)):
            raw_only = parent(idx)
            self.assertEqual(raw_only.children, [])
            self.assertEqual(raw_only.raw, bytes([tag, len(payload)]) + payload)
            self.assertEqual(raw_only.value, " ".join(f"{b:02X}" for b in payload))
            self.assertIn("厂商自定义", raw_only.note)

    def test_2013_common_tlvs_decode_and_2013_reserved_ids_stay_raw(self):
        common = [
            (0x01, "里程", P_MILEAGE), (0x02, "油量", P_FUEL),
            (0x03, "行驶记录速度", P_REC_SPEED), (0x04, "人工确认报警ID", P_EVENT_ID),
            (0x11, "超速报警附加信息", P_OVER_5),
            (0x12, "进出区域/路线报警附加信息", P_AREA),
            (0x13, "路段行驶时间不足/过长报警附加信息", P_SEG),
            (0x25, "扩展车辆信号状态位", P_EXT), (0x2A, "IO状态位", P_IO),
            (0x2B, "模拟量", P_ANALOG),
            (0x30, "无线通信网络信号强度", P_RSSI),
            (0x31, "GNSS定位卫星数", P_SATS),
            (0xE0, "后续信息长度", P_E0), (0xE1, "厂商自定义", P_CUSTOM),
        ]
        reserved = [(0x05, P_TIRE), (0x06, P_TEMP), (0x10, b"\x11\x22\x33"),
                    (0x14, u32(0)), (0x24, b"")]
        tail = (b"".join(tlv(tag, payload) for tag, _, payload in common) +
                b"".join(tlv(tag, payload) for tag, payload in reserved))
        r = decode("2013", 0x0200, loc_body(tlvs=tail))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        self.assertEqual(len(r.fields), 8 + len(common) + len(reserved))

        # 2013 不解释 2019 新增的 0x05 胎压 / 0x06 车厢温度。
        all_names = names(r.fields)
        self.assertNotIn(tlv_name(0x05, "胎压"), all_names)
        self.assertNotIn(tlv_name(0x06, "车厢温度"), all_names)

        for index, (tag, label, payload) in enumerate(common):
            parent = r.fields[8 + index]
            self.assertEqual(parent.name, tlv_name(tag, label))
            self.assertEqual(parent.raw, bytes([tag, len(payload)]) + payload)
            if tag in (0xE0, 0xE1):
                # Raw-only known items: 0xE0 后续信息长度 / 0xE1 厂商自定义.
                self.assertEqual(parent.children, [])
            else:
                self.assertGreaterEqual(len(parent.children), 1)

        reserved_start = 8 + len(common)
        for offset, (tag, payload) in enumerate(reserved):
            parent = r.fields[reserved_start + offset]
            with self.subTest(tag=hex(tag)):
                self.assertEqual(parent.name, tlv_name(tag, "保留"))
                self.assertEqual(parent.raw, bytes([tag, len(payload)]) + payload)
                self.assertEqual(parent.value, " ".join(f"{b:02X}" for b in payload))
                self.assertEqual(parent.children, [])
                self.assertIn("保留", parent.note)
                self.assertIn("2013", parent.note)
                self.assertIn("原始字节保留", parent.note)
        # 0x05 的 30 字节看起来像 2019 胎压，但 2013 只能原样保留。
        reserved_05 = r.fields[reserved_start]
        self.assertEqual(len(reserved_05.raw), 32)
        self.assertNotIn("胎压", reserved_05.note)

    def test_2019_reserved_ranges_are_raw_without_warning(self):
        reserved = [(0x07, b"\x01"), (0x10, b"\x02\x03"), (0x14, u32(5)),
                    (0x1A, b""), (0x24, b"\xFF\xEE")]
        tail = b"".join(tlv(tag, payload) for tag, payload in reserved)
        r = decode("2019", 0x0200, loc_body(tlvs=tail))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        for offset, (tag, payload) in enumerate(reserved):
            parent = r.fields[8 + offset]
            with self.subTest(tag=hex(tag)):
                self.assertEqual(parent.name, tlv_name(tag, "保留"))
                self.assertEqual(parent.raw, bytes([tag, len(payload)]) + payload)
                self.assertEqual(parent.value, " ".join(f"{b:02X}" for b in payload))
                self.assertEqual(parent.children, [])
                self.assertIn("2019", parent.note)
                self.assertIn("保留", parent.note)

    def test_overspeed_unknown_position_type_warns_but_full(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, loc_body(tlvs=tlv(0x11, bytes([9]) + u32(0))))
                self.assertEqual(r.status, BODY_FULL)
                expected = [SOURCE_ERRATUM, UNKNOWN_ENUM] if version == "2013" else [UNKNOWN_ENUM]
                self.assertEqual(codes(r), expected)
                warn = r.diagnostics[-1]
                self.assertEqual(warn.severity, "warning")
                self.assertEqual((warn.start, warn.end), (30, 31))
                parent = r.fields[8]
                self.assertEqual(parent.children[0].value, 9)
                self.assertIn("未知取值 9", parent.children[0].note)

    def test_overspeed_one_byte_nonzero_type_is_kept_without_fabricated_id(self):
        r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x11, bytes([1]))))
        self.assertEqual(r.status, BODY_FULL)
        parent = r.fields[8]
        self.assertEqual(names(parent.children), ["位置类型"])
        self.assertEqual(parent.children[0].value, 1)
        self.assertIn("未携带区域或路段 ID", parent.children[0].note)
        # 长度 1 是表27 允许的声明长度，不额外报错/告警。
        self.assertEqual(r.diagnostics, [])

    def test_overspeed_five_bytes_with_type_zero_still_exposes_id(self):
        r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x11, bytes([0]) + u32(0x01020304))))
        self.assertEqual(r.status, BODY_FULL)
        parent = r.fields[8]
        self.assertEqual(names(parent.children), ["位置类型", "区域或路段ID"])
        self.assertEqual(parent.children[1].value, 0x01020304)
        self.assertIn("声明长度 5 字节", parent.children[1].note)
        self.assertEqual(r.diagnostics, [])

    def test_area_direction_and_segment_result_unknown_enums_warn_only(self):
        # 0x12 unknown position type 7 and direction 2
        r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x12, bytes([7]) + u32(9) + bytes([2]))))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [UNKNOWN_ENUM, UNKNOWN_ENUM])
        self.assertEqual([(d.start, d.end) for d in r.diagnostics], [(30, 31), (35, 36)])
        area = r.fields[8]
        self.assertEqual([c.value for c in area.children], [7, 9, 2])
        self.assertIn("未知取值 7", area.children[0].note)
        self.assertIn("未知取值 2", area.children[2].note)

        # 0x13 unknown result 5
        r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x13, u32(1) + u16(30) + bytes([5]))))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [UNKNOWN_ENUM])
        diag = r.diagnostics[0]
        self.assertEqual((diag.start, diag.end), (36, 37))
        seg = r.fields[8]
        self.assertEqual([c.value for c in seg.children], [1, 30, 5])
        self.assertIn("未知取值 5", seg.children[2].note)

    def test_negative_looking_cabin_temperature_word_is_preserved_raw(self):
        # 0xFFFE: highest bit set. We deliberately keep the raw WORD and only
        # explain the original sign wording, without asserting a signed value.
        r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x06, b"\xFF\xFE")))
        self.assertEqual(r.status, BODY_FULL)
        temp = r.fields[8]
        self.assertEqual(temp.value, 0xFFFE)
        self.assertEqual(temp.children[0].value, 0xFFFE)
        self.assertEqual(temp.children[0].raw, b"\xFF\xFE")
        self.assertIn("0xFFFE", temp.note)

    def test_2019_tire_and_temperature_wrong_lengths_are_errors(self):
        for tag, payload in ((0x05, b"\x00" * 29), (0x05, b"\x00" * 31), (0x06, b"\x00")):
            with self.subTest(tag=hex(tag), length=len(payload)):
                r = decode("2019", 0x0200, loc_body(tlvs=tlv(tag, payload)))
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [UNKNOWN_TLV])
                self.assertEqual(r.diagnostics[0].severity, "error")
                parent = r.fields[8]
                self.assertEqual(parent.children, [])
                self.assertEqual(parent.value, " ".join(f"{b:02X}" for b in payload))


# ---------------------------------------------------------------------------
# TLV: unknown IDs, length mismatch, truncation
# ---------------------------------------------------------------------------
class TlvRawAndErrorTests(unittest.TestCase):
    def test_unknown_tlv_preserved_with_warning_not_broken(self):
        tail = tlv(0x00, b"") + tlv(0x32, b"\xAA") + tlv(0x7F, b"\x01\x02\x03")
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, loc_body(tlvs=tail))
                self.assertEqual(r.status, BODY_FULL)
                expected = [UNKNOWN_TLV, UNKNOWN_TLV, UNKNOWN_TLV]
                if version == "2013":
                    expected = [SOURCE_ERRATUM] + expected
                self.assertEqual(codes(r), expected)
                unknown_fields = r.fields[8:]
                self.assertEqual(len(unknown_fields), 3)
                cursor = 28
                for parent, (tag, payload) in zip(unknown_fields, ((0x00, b""), (0x32, b"\xAA"), (0x7F, b"\x01\x02\x03"))):
                    with self.subTest(tag=hex(tag)):
                        self.assertEqual(parent.name, tlv_name(tag, "未知"))
                        self.assertEqual(parent.raw, bytes([tag, len(payload)]) + payload)
                        self.assertEqual(parent.offset, cursor)
                        self.assertEqual(parent.length, 2 + len(payload))
                        self.assertEqual(parent.value, " ".join(f"{b:02X}" for b in payload))
                        self.assertEqual(parent.children, [])
                        self.assertIn("未知", parent.note)
                        self.assertIn("不判", parent.note)
                        cursor += 2 + len(payload)
                warnings = [d for d in r.diagnostics if d.code == UNKNOWN_TLV]
                self.assertEqual(len(warnings), 3)
                for diag, parent in zip(warnings, unknown_fields):
                    self.assertEqual(diag.severity, "warning")
                    self.assertEqual(diag.layer, "body")
                    self.assertEqual((diag.start, diag.end), (parent.offset, parent.offset + parent.length))
                self.assertTrue(all(d.severity != "error" for d in r.diagnostics))

    def test_known_tlv_with_wrong_length_is_partial_but_does_not_eat_followers(self):
        common_wrong = [
            (0x01, b"\x01\x02\x03"), (0x01, b""),
            (0x02, b"\x01"), (0x03, b"\x01\x02\x03"), (0x04, b"\x01\x02\x03"),
            (0x11, b"\x01\x02"), (0x11, b"\x01\x02\x03\x04"), (0x11, b"\x01" * 6),
            (0x12, b"\x01" * 5), (0x12, b"\x01" * 7),
            (0x13, b"\x01" * 6), (0x13, b"\x01" * 8),
            (0x25, b"\x01" * 3), (0x25, b"\x01" * 5),
            (0x2A, b"\x01"), (0x2A, b"\x01\x02\x03"),
            (0x2B, b"\x01" * 3), (0x2B, b"\x01" * 5),
            (0x30, b""), (0x30, b"\x01\x02"),
            (0x31, b""), (0x31, b"\x01\x02"),
        ]
        for version in ("2013", "2019"):
            cases = list(common_wrong)
            if version == "2019":
                cases += [(0x05, b"\x00" * 29), (0x05, b"\x00" * 31), (0x06, b"\x00"), (0x06, b"\x00" * 3)]
            for tag, payload in cases:
                with self.subTest(version=version, tag=hex(tag), length=len(payload)):
                    tail = tlv(tag, payload) + tlv(0x30, b"\x1E") + tlv(0x31, b"\x0C")
                    r = decode(version, 0x0200, loc_body(tlvs=tail))
                    self.assertEqual(r.status, BODY_PARTIAL)
                    expected = [SOURCE_ERRATUM, UNKNOWN_TLV] if version == "2013" else [UNKNOWN_TLV]
                    self.assertEqual(codes(r), expected)
                    self.assertNotIn(BODY_TRUNCATED, codes(r))
                    self.assertNotIn(BODY_TRAILING_BYTES, codes(r))
                    bad = r.fields[8]
                    raw = bytes([tag, len(payload)]) + payload
                    self.assertEqual(bad.offset, 28)
                    self.assertEqual(bad.length, len(raw))
                    self.assertEqual(bad.raw, raw)
                    self.assertEqual(bad.children, [])
                    self.assertEqual(bad.value, " ".join(f"{b:02X}" for b in payload))
                    self.assertIn("不符", bad.note)
                    self.assertIn("原始字节保留", bad.note)
                    # Followers are still parsed on their own declared boundaries.
                    good30 = r.fields[9]
                    good31 = r.fields[10]
                    self.assertEqual(good30.name, tlv_name(0x30, "无线通信网络信号强度"))
                    self.assertEqual(good30.offset, 28 + len(raw))
                    self.assertEqual(good30.children[0].value, 0x1E)
                    self.assertEqual(good31.name, tlv_name(0x31, "GNSS定位卫星数"))
                    self.assertEqual(good31.offset, good30.offset + 3)
                    self.assertEqual(good31.children[0].value, 0x0C)
                    err = r.diagnostics[-1]
                    self.assertEqual(err.code, UNKNOWN_TLV)
                    self.assertEqual(err.severity, "error")
                    self.assertEqual((err.start, err.end), (28, 28 + len(raw)))
                    self.assertIn("表27", err.message)

    def test_truncated_tlv_header_or_value_raises_body_truncated(self):
        cases = [
            (b"\x01", 28, 29, "2 字节"),
            (b"\x01\x04", 28, 30, "共需 6 字节"),
            (b"\x7F\x02\xAA", 28, 31, "0x7F"),
        ]
        for version in ("2013", "2019"):
            for tail, start, end, token in cases:
                with self.subTest(version=version, tail=tail.hex()):
                    r = decode(version, 0x0200, BASIC + tail)
                    self.assertEqual(r.status, BODY_PARTIAL)
                    expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                    self.assertEqual(codes(r), expected)
                    err = r.diagnostics[-1]
                    self.assertEqual(err.code, BODY_TRUNCATED)
                    self.assertEqual(err.severity, "error")
                    # BodyError.length is carried into Diagnostic.end by the
                    # shared decode_with wrapper, so end == remaining length.
                    self.assertEqual(err.start, start)
                    self.assertEqual(err.end, len(tail))
                    self.assertIn(token, err.message)
                    self.assertEqual(names(r.fields), BASIC_NAMES + ["错误后未继续解析的字节"])
                    raw_tail = r.fields[-1]
                    self.assertEqual(raw_tail.raw, tail)
                    self.assertEqual(raw_tail.offset, 28)
                    self.assertEqual(raw_tail.length, len(tail))
                    self.assertIn("错误后", raw_tail.name)

    def test_valid_tlv_then_truncated_tlv_keeps_earlier_children(self):
        tail = tlv(0x01, P_MILEAGE) + b"\x02\x02\x00"
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, BASIC + tail)
                self.assertEqual(r.status, BODY_PARTIAL)
                expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                self.assertEqual(codes(r), expected)
                self.assertEqual(len(r.fields), 8 + 2)
                good = r.fields[8]
                self.assertEqual(good.name, tlv_name(0x01, "里程"))
                self.assertEqual(good.offset, 28)
                self.assertEqual(good.children[0].value, 123456)
                raw_tail = r.fields[9]
                self.assertEqual(raw_tail.name, "错误后未继续解析的字节")
                self.assertEqual(raw_tail.offset, 34)
                self.assertEqual(raw_tail.raw, b"\x02\x02\x00")
                err = r.diagnostics[-1]
                self.assertEqual((err.start, err.end), (34, 3))
                self.assertIn("0x02", err.message)

    def test_valid_tlv_then_lone_byte_is_truncated_not_trailing(self):
        tail = tlv(0x30, b"\x1E") + b"\xAA"
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, BASIC + tail)
                self.assertEqual(r.status, BODY_PARTIAL)
                expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                self.assertEqual(codes(r), expected)
                self.assertNotIn(BODY_TRAILING_BYTES, codes(r))
                self.assertEqual(names(r.fields), BASIC_NAMES + [
                    tlv_name(0x30, "无线通信网络信号强度"), "错误后未继续解析的字节",
                ])
                self.assertEqual(r.fields[-1].raw, b"\xAA")
                self.assertEqual(r.fields[-1].offset, 31)
                err = r.diagnostics[-1]
                self.assertEqual((err.start, err.end), (31, 1))

    def test_zero_padded_unknown_tlv_is_complete_but_warned(self):
        # A trailing 0x00 0x00 is a structurally complete unknown TLV (len=0),
        # not "junk trailing bytes"; it is preserved raw and only warned.
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, BASIC + b"\x00\x00")
                self.assertEqual(r.status, BODY_FULL)
                expected = [SOURCE_ERRATUM, UNKNOWN_TLV] if version == "2013" else [UNKNOWN_TLV]
                self.assertEqual(codes(r), expected)
                parent = r.fields[8]
                self.assertEqual(parent.name, tlv_name(0x00, "未知"))
                self.assertEqual(parent.raw, b"\x00\x00")
                self.assertEqual(parent.children, [])
                self.assertEqual(r.diagnostics[-1].severity, "warning")


# ---------------------------------------------------------------------------
# 0x0200 every-byte truncation / trailing behaviour
# ---------------------------------------------------------------------------
class LocationReportTruncationTests(unittest.TestCase):
    def test_every_prefix_of_single_tlv_report(self):
        full = loc_body(tlvs=tlv(0x01, P_MILEAGE))   # 28 + 6 = 34 bytes
        self.assertEqual(len(full), 34)
        for version in ("2013", "2019"):
            for n in range(len(full) + 1):
                with self.subTest(version=version, n=n):
                    r = decode(version, 0x0200, full[:n])
                    self.assertNotIn(BODY_TRAILING_BYTES, codes(r))
                    if n < 28:
                        self.assertEqual(r.status, BODY_PARTIAL)
                        expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                        self.assertEqual(codes(r), expected)
                        self.assertTrue(any(d.severity == "error" for d in r.diagnostics))
                    elif n == 28:
                        self.assertEqual(r.status, BODY_FULL)
                        self.assertEqual(codes(r), [SOURCE_ERRATUM] if version == "2013" else [])
                        self.assertEqual(names(r.fields), BASIC_NAMES)
                    elif n < 34:
                        self.assertEqual(r.status, BODY_PARTIAL)
                        expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                        self.assertEqual(codes(r), expected)
                        self.assertEqual(names(r.fields), BASIC_NAMES + ["错误后未继续解析的字节"])
                        raw_tail = r.fields[-1]
                        self.assertEqual(raw_tail.raw, full[28:n])
                        self.assertEqual(raw_tail.offset, 28)
                        err = r.diagnostics[-1]
                        # end carries BodyError.length == number of tail bytes
                        self.assertEqual((err.start, err.end), (28, n - 28))
                    else:
                        self.assertEqual(r.status, BODY_FULL)
                        self.assertEqual(codes(r), [SOURCE_ERRATUM] if version == "2013" else [])
                        self.assertEqual(names(r.fields), BASIC_NAMES + [tlv_name(0x01, "里程")])
                        self.assertEqual(r.fields[8].children[0].value, 123456)

    def test_multiple_tlv_prefix_boundaries(self):
        # Two complete TLVs: truncating exactly at the first TLV boundary is a
        # valid shorter message (only fewer optional TLVs), not an error.
        t1 = tlv(0x30, b"\x1E")
        t2 = tlv(0x31, b"\x0C")
        full = loc_body(tlvs=t1 + t2)
        base = len(BASIC)
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, full[:base + len(t1)])
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(names(r.fields)[-1], tlv_name(0x30, "无线通信网络信号强度"))
                for cut in range(base + len(t1) + 1, base + len(t1) + len(t2)):
                    r = decode(version, 0x0200, full[:cut])
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertIn(BODY_TRUNCATED, codes(r))
                r = decode(version, 0x0200, full)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(names(r.fields)[-2:], [
                    tlv_name(0x30, "无线通信网络信号强度"),
                    tlv_name(0x31, "GNSS定位卫星数"),
                ])

    def test_0200_never_reports_generic_trailing_bytes(self):
        # Remaining bytes after the 28-byte basic part are always TLV territory:
        # either complete TLV(s), unknown TLV(s), or truncation, never "trailing".
        samples = [b"\x7F\x00", b"\xAA", b"\xAA\xBB\xCC", b"\x00", b"\x01\x00", b"\x30\x01\x1E"]
        for version in ("2013", "2019"):
            for tail in samples:
                with self.subTest(version=version, tail=tail.hex()):
                    r = decode(version, 0x0200, BASIC + tail)
                    self.assertNotIn(BODY_TRAILING_BYTES, codes(r))
                    self.assertNotIn("未归属的尾部字节", names(r.fields))
                    self.assertIn(r.status, (BODY_FULL, BODY_PARTIAL))


# ---------------------------------------------------------------------------
# Escape bytes (0x7E/0x7D) inside TLV values are ordinary payload for the
# schema decoder; framing escape/unescape is a separate layer.
# ---------------------------------------------------------------------------
class EscapeAndFramingTests(unittest.TestCase):
    @staticmethod
    def _escaped_body() -> bytes:
        # 7E and 7D are the 808 frame delimiter/escape bytes; inside a TLV value
        # they are plain data and must neither split TLVs nor alter raw/value.
        tail = (
            tlv(0x2B, bytes.fromhex("7E7D027D"))        # 模拟量 DWORD
            + tlv(0x30, b"\x7E")                         # 信号强度 BYTE
            + tlv(0x31, b"\x7D")                         # 卫星数 BYTE
            + tlv(0x7F, b"\x7E\x7D\x7E\x7D\x01\x02")    # unknown, raw only
            + tlv(0xE0, b"\x7D\x7E\x7D\x7E")            # 后续信息长度, raw only
        )
        return loc_body(tlvs=tail)

    def test_body_decoder_treats_7e_7d_as_ordinary_payload_bytes(self):
        body = self._escaped_body()
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, body)
                self.assertEqual(r.status, BODY_FULL)
                expected = ([SOURCE_ERRATUM, UNKNOWN_TLV] if version == "2013"
                            else [UNKNOWN_TLV])
                self.assertEqual(codes(r), expected)
                self.assertEqual(names(r.fields), BASIC_NAMES + [
                    tlv_name(0x2B, "模拟量"),
                    tlv_name(0x30, "无线通信网络信号强度"),
                    tlv_name(0x31, "GNSS定位卫星数"),
                    tlv_name(0x7F, "未知"),
                    tlv_name(0xE0, "后续信息长度"),
                ])
                analog, rssi, sats, unknown, e0 = r.fields[8:]
                # Declared lengths keep the TLV boundaries even when values
                # look like escape sequences or frame delimiters.
                self.assertEqual(analog.offset, 28)
                self.assertEqual(analog.raw, bytes([0x2B, 4]) + bytes.fromhex("7E7D027D"))
                self.assertEqual(analog.value, 0x7E7D027D)
                self.assertEqual(analog.children[0].value, 0x7E7D027D)
                self.assertEqual(analog.children[0].offset, 30)
                self.assertEqual(rssi.offset, 34)
                self.assertEqual(rssi.value, 0x7E)
                self.assertEqual(rssi.children[0].value, 0x7E)
                self.assertEqual(sats.offset, 37)
                self.assertEqual(sats.value, 0x7D)
                self.assertEqual(sats.children[0].value, 0x7D)
                self.assertEqual(unknown.offset, 40)
                self.assertEqual(unknown.raw, bytes([0x7F, 6]) + b"\x7E\x7D\x7E\x7D\x01\x02")
                self.assertEqual(unknown.value, "7E 7D 7E 7D 01 02")
                self.assertEqual(unknown.children, [])
                self.assertEqual(e0.offset, 48)
                self.assertEqual(e0.raw, bytes([0xE0, 4]) + b"\x7D\x7E\x7D\x7E")
                self.assertEqual(e0.value, "7D 7E 7D 7E")
                self.assertEqual(e0.children, [])
                self.assertEqual(e0.offset + e0.length, len(body))

    def test_full_escaped_frame_round_trips_to_identical_location_fields(self):
        body = self._escaped_body()
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                wire = frame808(0x0200, body, version=version)
                # The on-wire frame really needed escaping (0x7E -> 7D 02, 0x7D -> 7D 01).
                self.assertGreater(wire.count(b"\x7d"), 0)
                report = decode_sources(
                    [load_raw_bytes("synthetic-escape", wire)],
                    protocol="jt808", version="auto",
                )
                self.assertEqual(report.exit_code, 0,
                                 [d.message for d in report.diagnostics])
                self.assertEqual(len(report.frames), 1)
                frame = report.frames[0]
                self.assertEqual(frame.message_id, 0x0200)
                self.assertEqual(frame.integrity, INTEGRITY_PASS)
                self.assertEqual(frame.body_status, BODY_FULL)
                self.assertEqual(frame.message_name, "位置信息汇报")
                self.assertEqual([d for d in frame.errors()], [])
                # Engine fields = header fields + body fields; strip the header
                # (2013 old header: 4 decoded fields, 12 bytes; 2019 new
                # header: 5 decoded fields, 17 bytes) before comparing bodies.
                header_fields = 4 if version == "2013" else 5
                body_fields = frame.fields[header_fields:]
                # Unescaping is lossless: fields equal the direct body-level decode.
                direct = decode(version, 0x0200, body)
                self.assertEqual([f.name for f in body_fields], names(direct.fields))
                self.assertEqual([f.raw for f in body_fields], [f.raw for f in direct.fields])
                self.assertEqual([f.value for f in body_fields], [f.value for f in direct.fields])
                analog = body_fields[8]
                self.assertEqual(analog.value, 0x7E7D027D)
                self.assertEqual(analog.children[0].value, 0x7E7D027D)
                self.assertEqual(body_fields[11].value, "7E 7D 7E 7D 01 02")
                self.assertEqual(body_fields[12].value, "7D 7E 7D 7E")
                # Offsets are absolute within the frame: 2013 old header 12 B,
                # 2019 new header 17 B (no subpackage) + body offset.
                header_len = 12 if version == "2013" else 17
                self.assertEqual(analog.offset, header_len + 28)
                self.assertEqual(analog.children[0].offset, header_len + 30)
                self.assertEqual(body_fields[12].offset, header_len + 48)
                self.assertEqual(body_fields[12].offset + body_fields[12].length,
                                 header_len + len(body))
                self.assertIsNotNone(analog.wire_offset)


# ---------------------------------------------------------------------------
# 0x0201 position query response
# ---------------------------------------------------------------------------
class QueryResponseTests(unittest.TestCase):
    def test_0201_embeds_full_0200_body_with_tlvs(self):
        alarm_value = (1 << 0) | (1 << 15)
        inner = loc_body(
            alarm=alarm_value, status=(1 << 6) | (1 << 7) | (1 << 22),
            tlvs=tlv(0x01, P_MILEAGE) + tlv(0x30, b"\x1E"),
        )
        body = u16(0x1234) + inner
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0201, body)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, "位置信息查询应答")
                expected_codes = [SOURCE_ERRATUM] if version == "2013" else []
                self.assertEqual(codes(r), expected_codes)
                self.assertEqual(names(r.fields), ["应答流水号"] + BASIC_NAMES + [
                    tlv_name(0x01, "里程"),
                    tlv_name(0x30, "无线通信网络信号强度"),
                ])
                self.assertEqual(names(r.fields[:9]), ["应答流水号"] + BASIC_NAMES)
                self.assertEqual(r.fields[0].value, 0x1234)
                self.assertEqual(r.fields[0].raw, u16(0x1234))
                self.assertEqual(r.fields[0].offset, 0)
                self.assertEqual(r.fields[0].length, 2)
                # Basic offsets shift by the 2-byte serial prefix.
                self.assertEqual([f.offset for f in r.fields[1:9]],
                                 [o + 2 for o in BASIC_OFFSETS])
                self.assertEqual([f.length for f in r.fields[1:9]], BASIC_LENGTHS)
                self.assertEqual([f.value for f in r.fields[1:9]],
                                 [alarm_value, (1 << 6) | (1 << 7) | (1 << 22), LAT, LON,
                                  ALT, SPEED, DIRECTION, TIME_HEX])
                tlv1 = r.fields[9]
                self.assertEqual(tlv1.raw, tlv(0x01, P_MILEAGE))
                self.assertEqual(tlv1.offset, 30)
                self.assertEqual(tlv1.length, 6)
                self.assertEqual(tlv1.children[0].offset, 32)
                self.assertEqual(tlv1.children[0].value, 123456)
                tlv30 = r.fields[10]
                self.assertEqual(tlv30.raw, tlv(0x30, b"\x1E"))
                self.assertEqual(tlv30.offset, 36)
                self.assertEqual(tlv30.children[0].offset, 38)
                self.assertEqual(tlv30.children[0].value, 0x1E)
                if version == "2013":
                    self.assertEqual(r.diagnostics[0].start, 2)
                    self.assertEqual(field(r, "时间").offset, 24)
                # 嵌套位置体的版本语义与 0200 相同。
                status = field(r, "状态")
                self.assertEqual(status.offset, 6)
                if version == "2019":
                    self.assertIn("bit22 车辆行驶状态（行驶）", children_by_name(status))
                    self.assertIn("bit15 违规行驶报警", children_by_name(field(r, "报警标志")))
                else:
                    self.assertIn("bit22 保留（置位）", children_by_name(status))
                    alarm_kids = children_by_name(field(r, "报警标志"))
                    self.assertIn("bit0 紧急报警", alarm_kids)
                    self.assertIn("bit15 保留（置位）", alarm_kids)

    def test_0201_base_offset_applies_to_nested_fields_and_erratum(self):
        body = u16(0xABCD) + loc_body(tlvs=tlv(0x01, P_MILEAGE))
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0201, body, base_offset=17)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual([f.offset for f in r.fields[:9]],
                                 [17, 19, 23, 27, 31, 35, 37, 39, 41])
                self.assertEqual(r.fields[9].offset, 47)
                self.assertEqual(r.fields[9].children[0].offset, 49)
                if version == "2013":
                    self.assertEqual(codes(r), [SOURCE_ERRATUM])
                    self.assertEqual(r.diagnostics[0].start, 19)
                else:
                    self.assertEqual(r.diagnostics, [])

    def test_0201_truncation_at_every_stage(self):
        full = u16(0x1234) + BASIC + tlv(0x01, P_MILEAGE)   # 2 + 28 + 6 = 36
        self.assertEqual(len(full), 36)
        for version in ("2013", "2019"):
            for n in (0, 1):
                with self.subTest(version=version, n=n):
                    r = decode(version, 0x0201, full[:n])
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertEqual(codes(r), [BODY_TRUNCATED])
                    self.assertFalse(any(d.code == SOURCE_ERRATUM for d in r.diagnostics))
            for n in range(2, 30):
                with self.subTest(version=version, n=n):
                    r = decode(version, 0x0201, full[:n])
                    self.assertEqual(r.status, BODY_PARTIAL)
                    expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                    self.assertEqual(codes(r), expected)
                    self.assertEqual(r.diagnostics[0].code,
                                     SOURCE_ERRATUM if version == "2013" else BODY_TRUNCATED)
                    self.assertTrue(any(d.severity == "error" for d in r.diagnostics))
            with self.subTest(version=version, n=30):
                r = decode(version, 0x0201, full[:30])
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [SOURCE_ERRATUM] if version == "2013" else [])
                self.assertEqual(names(r.fields), ["应答流水号"] + BASIC_NAMES)
            for n in range(31, 36):
                with self.subTest(version=version, n=n):
                    r = decode(version, 0x0201, full[:n])
                    self.assertEqual(r.status, BODY_PARTIAL)
                    expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                    self.assertEqual(codes(r), expected)
                    self.assertEqual(names(r.fields), ["应答流水号"] + BASIC_NAMES + ["错误后未继续解析的字节"])
                    raw_tail = r.fields[-1]
                    self.assertEqual(raw_tail.raw, full[30:n])
                    self.assertEqual(raw_tail.offset, 30)
                    err = r.diagnostics[-1]
                    self.assertEqual((err.start, err.end), (30, n - 30))
            with self.subTest(version=version, n=36):
                r = decode(version, 0x0201, full)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(names(r.fields)[-1], tlv_name(0x01, "里程"))

    def test_0201_truncated_inside_time_keeps_erratum_and_reports_error(self):
        # 2-byte serial + 22 bytes basic fields + 5 of 6 time bytes = 29 bytes
        body = u16(0x1234) + BASIC[:27]
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0201, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                self.assertEqual(codes(r), expected)
                self.assertNotIn("时间", names(r.fields))
                err = r.diagnostics[-1]
                self.assertEqual(err.code, BODY_TRUNCATED)
                self.assertEqual(err.start, 24)   # serial 2 + basic 22
                self.assertEqual(err.end, 5)      # remaining length (shared wrapper)
                self.assertEqual(r.fields[-1].name, "错误后未继续解析的字节")
                self.assertEqual(r.fields[-1].raw, BASIC[22:27])
                self.assertEqual(r.fields[-1].offset, 24)

    def test_0201_trailing_lone_byte_is_truncated_tlv_not_generic_tail(self):
        full = u16(0x1234) + BASIC + tlv(0x01, P_MILEAGE)
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0201, full + b"\xAA")
                self.assertEqual(r.status, BODY_PARTIAL)
                expected = [SOURCE_ERRATUM, BODY_TRUNCATED] if version == "2013" else [BODY_TRUNCATED]
                self.assertEqual(codes(r), expected)
                self.assertEqual(r.fields[-1].name, "错误后未继续解析的字节")
                self.assertEqual(r.fields[-1].raw, b"\xAA")
                self.assertEqual(r.fields[-1].offset, 36)

    def test_0201_known_tlv_length_mismatch_propagates_error(self):
        body = u16(0x1234) + BASIC + tlv(0x01, b"\x01")
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0201, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                expected = [SOURCE_ERRATUM, UNKNOWN_TLV] if version == "2013" else [UNKNOWN_TLV]
                self.assertEqual(codes(r), expected)
                err = r.diagnostics[-1]
                self.assertEqual(err.severity, "error")
                self.assertEqual((err.start, err.end), (30, 33))
                tlv_field = r.fields[-1]
                self.assertEqual(tlv_field.offset, 30)
                self.assertEqual(tlv_field.raw, b"\x01\x01\x01")
                self.assertEqual(tlv_field.children, [])
                self.assertEqual(tlv_field.value, "01")


# ---------------------------------------------------------------------------
# 0x8201 empty body / 0x8202 conditional body / 0x8203 fixed 6 bytes
# ---------------------------------------------------------------------------
class QueryAndControlTests(unittest.TestCase):
    def test_8201_empty_body_full_both_versions(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8201, b"")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, "位置信息查询")
                self.assertEqual(r.fields, [])
                self.assertEqual(r.diagnostics, [])

    def test_8201_extra_bytes_are_trailing_partial(self):
        for version in ("2013", "2019"):
            for base in (0, 17):
                with self.subTest(version=version, base=base):
                    r = decode(version, 0x8201, b"\x00\x01", base_offset=base)
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                    tail = field(r, "未归属的尾部字节")
                    self.assertEqual(tail.raw, b"\x00\x01")
                    self.assertEqual(tail.offset, base)
                    self.assertEqual(tail.length, 2)
                    self.assertEqual(len(r.fields), 1)

    def test_8202_zero_interval_is_stop_and_only_two_bytes(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8202, u16(0))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, "临时位置跟踪控制")
                self.assertEqual(r.diagnostics, [])
                self.assertEqual(names(r.fields), ["时间间隔"])
                self.assertEqual(r.fields[0].value, 0)
                self.assertEqual(r.fields[0].raw, b"\x00\x00")
                self.assertEqual(r.fields[0].offset, 0)
                self.assertIn("停止跟踪", r.fields[0].note)

    def test_8202_zero_interval_with_following_bytes_is_trailing_partial(self):
        for version in ("2013", "2019"):
            for extra in (u32(3600), b"\x01", b"\x00\x00\x00\x00"):
                with self.subTest(version=version, extra=extra.hex()):
                    r = decode(version, 0x8202, u16(0) + extra)
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                    self.assertEqual(names(r.fields), ["时间间隔", "未归属的尾部字节"])
                    self.assertEqual(r.fields[0].value, 0)
                    tail = r.fields[1]
                    self.assertEqual(tail.raw, extra)
                    self.assertEqual(tail.offset, 2)
                    self.assertEqual(tail.length, len(extra))
                    self.assertIn("停止跟踪", r.fields[0].note)

    def test_8202_nonzero_interval_requires_validity_dword(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8202, u16(30) + u32(3600))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.diagnostics, [])
                self.assertEqual(names(r.fields), ["时间间隔", "位置跟踪有效期"])
                self.assertEqual([f.value for f in r.fields], [30, 3600])
                self.assertEqual([f.offset for f in r.fields], [0, 2])
                self.assertEqual([f.length for f in r.fields], [2, 4])
                self.assertEqual([f.raw for f in r.fields], [u16(30), u32(3600)])
                self.assertIn("秒", r.fields[0].note)
                self.assertIn("秒", r.fields[1].note)
                self.assertIn("有效期", r.fields[1].note)

    def test_8202_nonzero_interval_short_bodies_are_truncated(self):
        for version in ("2013", "2019"):
            for n in (0, 1):
                with self.subTest(version=version, n=n):
                    r = decode(version, 0x8202, u16(30)[:n])
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertEqual(codes(r), [BODY_TRUNCATED])
                    if n == 0:
                        self.assertEqual(r.fields, [])
                    else:
                        # decode_with appends the unconsumed byte as raw on error.
                        self.assertEqual(names(r.fields), ["错误后未继续解析的字节"])
                        self.assertEqual(r.fields[0].raw, b"\x00")
                        self.assertEqual(r.fields[0].offset, 0)
            for extra_len in (1, 2, 3):
                with self.subTest(version=version, extra_len=extra_len):
                    body = u16(30) + u32(3600)[:extra_len]
                    r = decode(version, 0x8202, body)
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertEqual(codes(r), [BODY_TRUNCATED])
                    self.assertEqual(names(r.fields), ["时间间隔", "错误后未继续解析的字节"])
                    self.assertEqual(r.fields[0].value, 30)
                    self.assertEqual(r.fields[1].raw, u32(3600)[:extra_len])
                    self.assertEqual(r.fields[1].offset, 2)
                    err = r.diagnostics[0]
                    self.assertEqual(err.code, BODY_TRUNCATED)
                    self.assertEqual(err.start, 2)
                    # Diagnostic.end receives BodyError.length == remaining bytes.
                    self.assertEqual(err.end, extra_len)

    def test_8202_nonzero_interval_with_validity_zero_is_accepted(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8202, u16(10) + u32(0))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.diagnostics, [])
                self.assertEqual([f.value for f in r.fields], [10, 0])

    def test_8202_extra_bytes_after_six_are_trailing_partial(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8202, u16(10) + u32(60) + b"\xFF")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                self.assertEqual(names(r.fields),
                                 ["时间间隔", "位置跟踪有效期", "未归属的尾部字节"])
                self.assertEqual([f.value for f in r.fields[:2]], [10, 60])
                self.assertEqual(r.fields[2].raw, b"\xFF")
                self.assertEqual(r.fields[2].offset, 6)

    def test_8202_base_offset_and_max_values(self):
        r = decode("2019", 0x8202, u16(0xFFFF) + u32(0xFFFFFFFF), base_offset=17)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual([f.offset for f in r.fields], [17, 19])
        self.assertEqual([f.value for f in r.fields], [0xFFFF, 0xFFFFFFFF])

    def test_8203_fixed_six_bytes_and_confirm_type_bits(self):
        confirm = ((1 << 0) | (1 << 3) | (1 << 20) | (1 << 21) | (1 << 22) |
                   (1 << 27) | (1 << 28))
        body = u16(0x1234) + u32(confirm)
        expected_names = [
            "bit0 确认紧急报警", "bit3 确认危险预警", "bit20 确认进出区域报警",
            "bit21 确认进出路线报警", "bit22 确认路段行驶时间不足/过长报警",
            "bit27 确认车辆非法点火报警", "bit28 确认车辆非法位移报警",
        ]
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8203, body)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, "人工确认报警消息")
                self.assertEqual(r.diagnostics, [])
                self.assertEqual(names(r.fields), ["报警消息流水号", "人工确认报警类型"])
                self.assertEqual([f.value for f in r.fields], [0x1234, confirm])
                self.assertEqual([f.raw for f in r.fields], [u16(0x1234), u32(confirm)])
                self.assertEqual([f.offset for f in r.fields], [0, 2])
                self.assertEqual([f.length for f in r.fields], [2, 4])
                type_field = r.fields[1]
                self.assertEqual(names(type_field.children), expected_names)
                self.assertEqual([c.value for c in type_field.children], [1] * 7)
                kids = children_by_name(type_field)
                self.assertEqual(kids["bit0 确认紧急报警"].offset, 5)      # 2 + 3
                self.assertEqual(kids["bit3 确认危险预警"].offset, 5)
                self.assertEqual(kids["bit20 确认进出区域报警"].offset, 3)  # 2 + 1
                self.assertEqual(kids["bit27 确认车辆非法点火报警"].offset, 2)
                self.assertIn("表36", type_field.note)

    def test_8203_zero_confirm_type_and_zero_serial_are_accepted(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8203, b"\x00\x00\x00\x00\x00\x00")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.diagnostics, [])
                self.assertEqual([f.value for f in r.fields], [0, 0])
                self.assertEqual(r.fields[0].note.count("所有消息"), 1)
                self.assertEqual(r.fields[1].children, [])

    def test_8203_reserved_and_all_bits(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8203, u16(1) + u32(0xFFFFFFFF))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.diagnostics, [])
                kids = children_by_name(r.fields[1])
                self.assertEqual(len(kids), 32)
                for bit in range(32):
                    self.assertTrue(any(n.startswith(f"bit{bit} ") for n in kids), f"bit{bit}")
                for bit in (1, 2, 4, 19, 23, 24, 25, 26, 29, 30, 31):
                    self.assertIn(f"bit{bit} 保留（置位）", kids)
                self.assertEqual(kids["bit0 确认紧急报警"].value, 1)
                self.assertTrue(all(c.value == 1 for c in kids.values()))
                self.assertTrue(all(2 <= c.offset <= 5 for c in kids.values()))

                reserved_only = decode(version, 0x8203, u16(1) + u32(1 << 1))
                self.assertEqual(reserved_only.status, BODY_FULL)
                self.assertEqual(reserved_only.diagnostics, [])
                self.assertEqual(names(reserved_only.fields[1].children), ["bit1 保留（置位）"])

    def test_8203_truncation_and_trailing(self):
        full = u16(0x1234) + u32(0x00000009)   # bits 0 and 3
        for version in ("2013", "2019"):
            for n in range(6):
                with self.subTest(version=version, n=n):
                    r = decode(version, 0x8203, full[:n])
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertEqual(codes(r), [BODY_TRUNCATED])
                    self.assertTrue(any(d.severity == "error" for d in r.diagnostics))
                for extra in (b"\xAA", u32(0)):
                    with self.subTest(version=version, extra=extra.hex()):
                        r = decode(version, 0x8203, full + extra)
                        self.assertEqual(r.status, BODY_PARTIAL)
                        self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                        self.assertEqual(names(r.fields),
                                         ["报警消息流水号", "人工确认报警类型", "未归属的尾部字节"])
                        self.assertEqual(r.fields[2].raw, extra)
                        self.assertEqual(r.fields[2].offset, 6)
                        self.assertEqual(r.fields[1].value, 0x00000009)

    def test_8203_base_offset(self):
        r = decode("2019", 0x8203, u16(7) + u32(0x00000009), base_offset=17)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual([f.offset for f in r.fields], [17, 19])
        kids = children_by_name(r.fields[1])
        self.assertEqual(kids["bit0 确认紧急报警"].offset, 22)  # 19 + 3
        self.assertEqual(kids["bit3 确认危险预警"].offset, 22)


# ---------------------------------------------------------------------------
# 0x0704 batch location upload
# ---------------------------------------------------------------------------
class BatchUploadTests(unittest.TestCase):
    @staticmethod
    def batch(count: int, loc_type: int, items: list[bytes]) -> bytes:
        return u16(count) + bytes([loc_type]) + b"".join(u16(len(b)) + b for b in items)

    def test_2019_multiple_items_with_nested_tlvs_and_offsets(self):
        item_a = loc_body(tlvs=tlv(0x30, b"\x1E") + tlv(0x01, u32(100)))
        item_b = loc_body(alarm=1, status=(1 << 22), lat=0, lon=0)
        body = self.batch(2, 0, [item_a, item_b])
        r = decode("2019", 0x0704, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.name, "定位数据批量上传")
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        self.assertEqual(r.diagnostics[0].severity, "warning")
        self.assertIn("表67", r.diagnostics[0].message)
        self.assertIn("连续布局", r.diagnostics[0].message)

        self.assertEqual(names(r.fields),
                         ["数据项个数", "位置数据类型", "位置汇报数据项[1]", "位置汇报数据项[2]"])
        self.assertEqual([f.value for f in r.fields[:2]], [2, 0])
        self.assertEqual([f.offset for f in r.fields[:2]], [0, 2])
        self.assertEqual([f.length for f in r.fields[:2]], [2, 1])
        self.assertIn(">0", r.fields[0].note)
        self.assertIn("正常位置批量汇报", r.fields[1].note)

        first, second = r.fields[2], r.fields[3]
        self.assertEqual(first.offset, 3)
        self.assertEqual(first.raw, u16(len(item_a)) + item_a)
        self.assertEqual(first.length, 2 + len(item_a))
        self.assertEqual(first.value, None)
        self.assertEqual(second.offset, 3 + 2 + len(item_a))
        self.assertEqual(second.raw, u16(len(item_b)) + item_b)
        self.assertEqual(second.length, 2 + len(item_b))

        # First item: length child + complete 0200 basic fields + both TLVs.
        self.assertEqual(names(first.children), [
            "位置汇报数据体长度", "报警标志", "状态", "纬度", "经度", "高程", "速度",
            "方向", "时间",
            tlv_name(0x30, "无线通信网络信号强度"), tlv_name(0x01, "里程"),
        ])
        self.assertEqual(len(first.children), 11)
        length_child = first.children[0]
        self.assertEqual(length_child.offset, 3)
        self.assertEqual(length_child.raw, u16(len(item_a)))
        self.assertEqual(length_child.value, len(item_a))
        self.assertIn("位置汇报数据体", length_child.note)
        # Body starts at 5; basic field offsets = 5 + [0,4,8,12,16,18,20,22].
        self.assertEqual([c.offset for c in first.children[1:9]],
                         [5 + o for o in BASIC_OFFSETS])
        self.assertEqual([c.value for c in first.children[1:9]],
                         [0, 0, LAT, LON, ALT, SPEED, DIRECTION, TIME_HEX])
        self.assertEqual(first.children[1].children, [])   # alarm 0
        status1 = first.children[2]
        self.assertEqual(names(status1.children),
                         ["bit8-9 载重状态（空车）", "bit22 车辆行驶状态（停止）"])
        self.assertIn("北纬 31.230400°", first.children[3].note)
        tlv_rssi = first.children[9]
        self.assertEqual(tlv_rssi.offset, 33)           # 5 + 28
        self.assertEqual(tlv_rssi.raw, tlv(0x30, b"\x1E"))
        self.assertEqual(tlv_rssi.children[0].offset, 35)
        self.assertEqual(tlv_rssi.children[0].value, 0x1E)
        tlv_mileage = first.children[10]
        self.assertEqual(tlv_mileage.offset, 36)
        self.assertEqual(tlv_mileage.children[0].offset, 38)
        self.assertEqual(tlv_mileage.children[0].value, 100)

        # Second item: length child + 8 basic fields, no TLV.
        self.assertEqual(names(second.children),
                         ["位置汇报数据体长度"] + BASIC_NAMES)
        self.assertEqual(len(second.children), 9)
        base = second.offset + 2
        self.assertEqual([c.offset for c in second.children[1:]],
                         [base + o for o in BASIC_OFFSETS])
        alarms = second.children[1]
        self.assertEqual(alarms.value, 1)
        self.assertEqual(names(alarms.children), ["bit0 紧急报警"])
        status2 = second.children[2]
        self.assertEqual(names(status2.children), [
            "bit8-9 载重状态（空车）", "bit22 车辆行驶状态（行驶）",
        ])
        self.assertEqual(second.children[3].value, 0)
        self.assertEqual(second.children[4].value, 0)
        self.assertIn("北纬 0.000000°", second.children[3].note)

    def test_2013_batch_uses_2013_nested_semantics_and_one_erratum(self):
        item_a = loc_body(alarm=(1 << 15), status=(1 << 22),
                          tlvs=tlv(0x30, b"\x1E"))
        item_b = loc_body()
        body = self.batch(2, 0, [item_a, item_b])
        r = decode("2013", 0x0704, body)
        self.assertEqual(r.status, BODY_FULL)
        # 顶层 0704 偏移笔误只发一次；嵌套位置体的时间勘误不逐项重复。
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        self.assertIn("表76", r.diagnostics[0].message)
        self.assertIn("表23", r.diagnostics[0].message)
        self.assertEqual(len(r.diagnostics), 1)
        first, second = r.fields[2], r.fields[3]
        self.assertEqual(first.offset, 3)
        self.assertEqual(second.offset, 3 + 2 + len(item_a))
        # 嵌套 2013 语义：bit15 是保留、bit22 是保留，不是 2019 的含义。
        alarm1 = first.children[1]
        self.assertEqual(names(alarm1.children), ["bit15 保留（置位）"])
        status1 = first.children[2]
        self.assertEqual(names(status1.children),
                         ["bit8-9 载重状态（空车）", "bit22 保留（置位）"])
        self.assertEqual(first.children[8].raw, bytes.fromhex(TIME_HEX))
        self.assertEqual(first.children[8].value, TIME_HEX)
        self.assertIn("笔误", first.children[8].note)
        # 嵌套 0x30 TLV 正常解码，偏移为绝对偏移。
        nested_tlv = first.children[-1]
        self.assertEqual(nested_tlv.offset, first.offset + 2 + 28)
        self.assertEqual(nested_tlv.children[0].offset, nested_tlv.offset + 2)
        self.assertEqual(nested_tlv.children[0].value, 0x1E)
        self.assertEqual(len(first.children), 10)   # length + 8 basic + one TLV
        self.assertEqual(names(second.children), ["位置汇报数据体长度"] + BASIC_NAMES)
        self.assertEqual(names(second.children[2].children), ["bit8-9 载重状态（空车）"])
        self.assertIn("北纬", second.children[3].note)

    def test_blind_zone_type_and_unknown_type(self):
        item = loc_body()
        r = decode("2019", 0x0704, self.batch(1, 1, [item]))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        self.assertEqual(r.fields[1].value, 1)
        self.assertIn("盲区补报", r.fields[1].note)
        self.assertEqual(len(r.fields[2].children), 9)

        r = decode("2019", 0x0704, self.batch(1, 2, [item]))
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM, UNKNOWN_ENUM])
        warn = r.diagnostics[-1]
        self.assertEqual(warn.severity, "warning")
        self.assertEqual((warn.start, warn.end), (2, 3))
        self.assertEqual(r.fields[1].value, 2)
        self.assertIn("未知取值 2", r.fields[1].note)
        self.assertEqual(len(r.fields[2].children), 9)

    def test_zero_count_is_warned_and_items_not_fabricated(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0704, u16(0) + b"\x00")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [SOURCE_ERRATUM, UNKNOWN_ENUM])
                self.assertEqual([f.value for f in r.fields], [0, 0])
                self.assertEqual(names(r.fields), ["数据项个数", "位置数据类型"])
                warn = r.diagnostics[-1]
                self.assertEqual(warn.severity, "warning")
                self.assertEqual((warn.start, warn.end), (0, 2))
                self.assertIn(">0", warn.message)
                self.assertIn(">0", r.fields[0].note)

                # Extra bytes after the 3-byte zero-count body are trailing.
                r2 = decode(version, 0x0704, u16(0) + b"\x00\xAA")
                self.assertEqual(r2.status, BODY_PARTIAL)
                self.assertEqual(codes(r2), [SOURCE_ERRATUM, UNKNOWN_ENUM, BODY_TRAILING_BYTES])
                self.assertEqual(names(r2.fields), ["数据项个数", "位置数据类型", "未归属的尾部字节"])
                self.assertEqual(r2.fields[2].raw, b"\xAA")
                self.assertEqual(r2.fields[2].offset, 3)

    def test_declared_count_exceeds_available_items(self):
        item = loc_body()
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                body = u16(2) + b"\x00" + u16(len(item)) + item
                r = decode(version, 0x0704, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [SOURCE_ERRATUM, BODY_TRUNCATED])
                self.assertEqual(names(r.fields), ["数据项个数", "位置数据类型", "位置汇报数据项[1]"])
                self.assertEqual(len(r.fields[2].children), 9)
                err = r.diagnostics[-1]
                self.assertEqual(err.code, BODY_TRUNCATED)
                self.assertEqual(err.severity, "error")
                self.assertIn("第 2 项", err.message)
                self.assertIn("条数不足", err.message)
                self.assertEqual(err.start, len(body))
                # BodyError.length (0 remaining bytes) is carried into end.
                self.assertEqual(err.end, 0)

                # One leftover byte where item 2's length WORD should start.
                r2 = decode(version, 0x0704, body + b"\xAA")
                self.assertEqual(r2.status, BODY_PARTIAL)
                self.assertEqual(codes(r2), [SOURCE_ERRATUM, BODY_TRUNCATED])
                self.assertEqual(names(r2.fields),
                                 ["数据项个数", "位置数据类型", "位置汇报数据项[1]",
                                  "错误后未继续解析的字节"])
                self.assertEqual(r2.fields[-1].raw, b"\xAA")
                self.assertEqual(r2.fields[-1].offset, len(body))
                err2 = r2.diagnostics[-1]
                self.assertEqual((err2.start, err2.end), (len(body), 1))

    def test_item_length_overrun_is_diagnosed_without_crossing_boundary(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                tail = b"\x01\x02\x03\x04\x05"
                body = u16(1) + b"\x00" + u16(40) + tail
                r = decode(version, 0x0704, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [SOURCE_ERRATUM, BODY_TRUNCATED])
                self.assertEqual(names(r.fields), [
                    "数据项个数", "位置数据类型", "错误后未继续解析的字节",
                ])
                raw_tail = r.fields[-1]
                self.assertEqual(raw_tail.raw, u16(40) + tail)
                self.assertEqual(raw_tail.offset, 3)
                self.assertEqual(raw_tail.length, 7)
                err = r.diagnostics[-1]
                self.assertEqual(err.code, BODY_TRUNCATED)
                self.assertEqual(err.severity, "error")
                self.assertEqual(err.start, 3)
                self.assertEqual(err.end, 7)   # BodyError.length == remaining bytes
                self.assertIn("n=40", err.message)
                self.assertIn("超出", err.message)
                self.assertIn("5", err.message)

    def test_item_zero_length_body_reports_nested_truncation(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                body = u16(1) + b"\x00" + u16(0)
                r = decode(version, 0x0704, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [SOURCE_ERRATUM, BODY_TRUNCATED])
                self.assertEqual(names(r.fields),
                                 ["数据项个数", "位置数据类型", "位置汇报数据项[1]"])
                item = r.fields[2]
                self.assertEqual(item.offset, 3)
                self.assertEqual(item.raw, b"\x00\x00")
                self.assertEqual(names(item.children), ["位置汇报数据体长度"])
                self.assertEqual(item.children[0].value, 0)
                err = r.diagnostics[-1]
                self.assertEqual(err.code, BODY_TRUNCATED)
                self.assertEqual(err.severity, "error")
                self.assertEqual((err.start, err.end), (5, 0))
                self.assertIn("报警标志", err.message)
                self.assertEqual(r.fields[-1].name, "位置汇报数据项[1]")

    def test_trailing_bytes_after_declared_items(self):
        item = loc_body(alarm=1)
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                body = u16(1) + b"\x00" + u16(len(item)) + item + b"\xAA\xBB"
                r = decode(version, 0x0704, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [SOURCE_ERRATUM, BODY_TRAILING_BYTES])
                self.assertEqual(names(r.fields), [
                    "数据项个数", "位置数据类型", "位置汇报数据项[1]", "未归属的尾部字节",
                ])
                self.assertEqual(len(r.fields[2].children), 9)
                tail = r.fields[3]
                self.assertEqual(tail.raw, b"\xAA\xBB")
                self.assertEqual(tail.offset, 3 + 2 + len(item))
                self.assertEqual(tail.length, 2)
                diag = r.diagnostics[-1]
                self.assertEqual(diag.code, BODY_TRAILING_BYTES)
                self.assertEqual(diag.severity, "warning")

    def test_batch_truncated_before_count_or_type(self):
        for version in ("2013", "2019"):
            for body in (b"", b"\x00", b"\x00\x01"):
                with self.subTest(version=version, body=body.hex()):
                    r = decode(version, 0x0704, body)
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertEqual(codes(r), [SOURCE_ERRATUM, BODY_TRUNCATED])
                    self.assertNotIn("未归属的尾部字节", names(r.fields))
                    if len(body) == 2:
                        self.assertEqual(names(r.fields), ["数据项个数"])
                        self.assertEqual(r.fields[0].value, 1)
                        self.assertEqual(r.diagnostics[-1].start, 2)
                        self.assertEqual(r.diagnostics[-1].end, 0)
                    if len(body) == 1:
                        self.assertEqual(names(r.fields), ["错误后未继续解析的字节"])
                        self.assertEqual(r.fields[0].raw, b"\x00")
                        self.assertEqual(r.fields[0].offset, 0)
                        self.assertEqual(r.diagnostics[-1].start, 0)
                        self.assertEqual(r.diagnostics[-1].end, 1)
                    if body == b"":
                        self.assertEqual(r.fields, [])
                        self.assertEqual(r.diagnostics[-1].start, 0)
                        self.assertEqual(r.diagnostics[-1].end, 0)

    def test_nested_known_tlv_mismatch_makes_batch_partial(self):
        item = loc_body(tlvs=tlv(0x01, b"\x01\x02"))
        body = self.batch(1, 0, [item])
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0704, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                expected = [SOURCE_ERRATUM, UNKNOWN_TLV] if version == "2013" else [SOURCE_ERRATUM, UNKNOWN_TLV]
                self.assertEqual(codes(r), expected)
                err = r.diagnostics[-1]
                self.assertEqual(err.code, UNKNOWN_TLV)
                self.assertEqual(err.severity, "error")
                # item starts at 3, body at 5, TLV at 33, value at 35.
                self.assertEqual((err.start, err.end), (33, 37))
                item_field = r.fields[2]
                self.assertEqual(len(item_field.children), 10)   # length + 8 basic + TLV
                bad = item_field.children[-1]
                self.assertEqual(bad.raw, b"\x01\x02\x01\x02")
                self.assertEqual(bad.offset, 33)
                self.assertEqual(bad.children, [])
                self.assertEqual(bad.value, "01 02")
                self.assertIn("原始字节保留", bad.note)

    def test_base_offset_applies_to_batch_and_nested_offsets(self):
        item = loc_body(tlvs=tlv(0x30, b"\x1E"))
        body = self.batch(1, 0, [item])
        r = decode("2019", 0x0704, body, base_offset=40)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual([f.offset for f in r.fields[:2]], [40, 42])
        self.assertEqual(r.fields[2].offset, 43)
        self.assertEqual(r.fields[2].children[0].offset, 43)
        self.assertEqual(r.fields[2].children[1].offset, 45)
        self.assertEqual(r.fields[2].children[-1].offset, 73)  # 45 + 28
        self.assertEqual(r.fields[2].children[-1].children[0].offset, 75)
        # count==0 warning offsets are absolute too.
        r0 = decode("2019", 0x0704, u16(0) + b"\x00", base_offset=40)
        warn = r0.diagnostics[-1]
        self.assertEqual(codes(r0), [SOURCE_ERRATUM, UNKNOWN_ENUM])
        self.assertEqual((warn.start, warn.end), (40, 42))


# ---------------------------------------------------------------------------
# 1078 hook: only under jt1078-signal profile; core never interprets overlaps
# ---------------------------------------------------------------------------
class Hook1078Tests(unittest.TestCase):
    @staticmethod
    def _fake(calls):
        def fake(tag, value, cursor, offset):
            calls.append((tag, bytes(value), offset, cursor.ctx.profile))
            if tag == 0x14:
                return [Field(name="视频相关报警(1078)", raw=bytes(value),
                              value=int.from_bytes(value, "big"), offset=offset,
                              note="1078 报批稿参考")]
            return None
        return fake

    def test_core_profile_never_calls_hook_or_interprets_overlap(self):
        body = loc_body(tlvs=tlv(0x14, b"\x00\x00\x00\x05") + tlv(0x18, b"\x00\x00\x00\x01"))
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                with patch("msgcheck.jt1078.signaling.decode_extra_tlv",
                           side_effect=self._fake([])) as mocked:
                    r = decode(version, 0x0200, body, profile="core")
                self.assertFalse(mocked.called)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [SOURCE_ERRATUM] if version == "2013" else [])
                for parent in r.fields[8:]:
                    self.assertEqual(parent.name, tlv_name(int(parent.raw[0]), "保留"))
                    self.assertEqual(parent.children, [])
                    self.assertNotIn("1078", parent.name)
                    self.assertNotIn("1078", parent.note)
                    self.assertIn("保留", parent.note)

    def test_jt1078_profile_without_hook_handling_falls_back_to_core(self):
        # Hook returns None for the overlap ID -> core sees a reserved TLV.
        with patch("msgcheck.jt1078.signaling.decode_extra_tlv",
                   return_value=None) as mocked:
            body = loc_body(tlvs=tlv(0x14, b"\x00\x00\x00\x05"))
            r = decode("2019", 0x0200, body, profile="jt1078-signal")
        self.assertTrue(mocked.called)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        parent = r.fields[8]
        self.assertEqual(parent.name, tlv_name(0x14, "保留"))
        self.assertEqual(parent.children, [])
        self.assertEqual(parent.value, "00 00 00 05")

        # A core-decoded ID (0x01) is also untouched when the hook says None.
        calls = []
        with patch("msgcheck.jt1078.signaling.decode_extra_tlv",
                   side_effect=self._fake(calls)):
            r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x01, P_MILEAGE)),
                       profile="jt1078-signal")
        self.assertEqual(calls, [(0x01, P_MILEAGE, 30, "jt1078-signal")])
        self.assertEqual(codes(r), [])
        parent = r.fields[8]
        self.assertEqual(parent.name, tlv_name(0x01, "里程"))
        self.assertEqual(parent.value, 123456)
        self.assertEqual(names(parent.children), ["里程"])
        self.assertEqual(parent.children[0].value, 123456)

    def test_jt1078_profile_hook_children_replace_core_interpretation(self):
        calls: list = []
        body = loc_body(
            tlvs=tlv(0x14, b"\x00\x00\x00\x05") + tlv(0x01, u32(10)) + tlv(0x7F, b"\xAA\xBB"))
        with patch("msgcheck.jt1078.signaling.decode_extra_tlv",
                   side_effect=self._fake(calls)):
            r = decode("2019", 0x0200, body, profile="jt1078-signal")
        self.assertEqual(calls, [
            (0x14, b"\x00\x00\x00\x05", 30, "jt1078-signal"),
            (0x01, u32(10), 36, "jt1078-signal"),
            (0x7F, b"\xAA\xBB", 42, "jt1078-signal"),
        ])
        self.assertEqual(r.status, BODY_FULL)
        # 0x7F still ends in the core unknown path (warning only, not broken).
        self.assertEqual(codes(r), [UNKNOWN_TLV])
        self.assertEqual(r.diagnostics[-1].severity, "warning")
        self.assertEqual(len(r.fields), 11)

        hook_tlv = r.fields[8]
        self.assertEqual(hook_tlv.name, "附加信息[0x14 1078扩展]")
        self.assertEqual(hook_tlv.offset, 28)
        self.assertEqual(hook_tlv.length, 6)
        self.assertEqual(hook_tlv.raw, b"\x14\x04\x00\x00\x00\x05")
        self.assertEqual(hook_tlv.value, 5)
        self.assertEqual(len(hook_tlv.children), 1)
        kid = hook_tlv.children[0]
        self.assertEqual(kid.name, "视频相关报警(1078)")
        self.assertEqual(kid.value, 5)
        self.assertEqual(kid.offset, 30)
        self.assertEqual(kid.raw, b"\x00\x00\x00\x05")
        self.assertIn("1078 报批稿扩展 TLV", hook_tlv.note)
        self.assertIn("视频相关报警(1078)", hook_tlv.note)
        # 钩子根 Field 的 note 也被父 TLV 采用/保留（子字段本身仍保留原文 note）。
        self.assertIn("1078 报批稿参考", hook_tlv.note)
        self.assertIn("1078 报批稿参考", kid.note)
        self.assertNotIn("保留", hook_tlv.name)
        self.assertNotIn("后续信息长度", hook_tlv.name)

        core_tlv = r.fields[9]
        self.assertEqual(core_tlv.name, tlv_name(0x01, "里程"))
        self.assertEqual(core_tlv.value, 10)
        self.assertEqual(core_tlv.children[0].value, 10)
        self.assertEqual(core_tlv.children[0].offset, 36)

        unknown = r.fields[10]
        self.assertEqual(unknown.name, tlv_name(0x7F, "未知"))
        self.assertEqual(unknown.children, [])

    def test_hook_can_also_handle_2013_core_reserved_range(self):
        calls: list = []
        with patch("msgcheck.jt1078.signaling.decode_extra_tlv",
                   side_effect=self._fake(calls)):
            r = decode("2013", 0x0200,
                       loc_body(tlvs=tlv(0x14, b"\x00\x00\x00\x07")),
                       profile="jt1078-signal")
        self.assertEqual(calls, [(0x14, b"\x00\x00\x00\x07", 30, "jt1078-signal")])
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        parent = r.fields[8]
        self.assertEqual(parent.name, "附加信息[0x14 1078扩展]")
        self.assertEqual(parent.value, 7)
        self.assertEqual(parent.children[0].value, 7)
        self.assertNotIn("保留", parent.name)

    def test_hook_returning_empty_list_is_treated_as_handled(self):
        with patch("msgcheck.jt1078.signaling.decode_extra_tlv", return_value=[]):
            r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x15, b"\x00\x00\x00\x01")),
                       profile="jt1078-signal")
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        parent = r.fields[8]
        self.assertEqual(parent.name, "附加信息[0x15 1078扩展]")
        self.assertEqual(parent.children, [])
        self.assertEqual(parent.value, "00 00 00 01")
        self.assertIn("无子字段", parent.note)
        self.assertIn("1078 报批稿", parent.note)

    def test_hook_returning_single_field_and_child_without_offset(self):
        def fake(tag, value, cursor, offset):
            return Field(name="视频信号丢失报警状态", value=0x80000001, note="1078 参考")
        with patch("msgcheck.jt1078.signaling.decode_extra_tlv", side_effect=fake):
            r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x14, b"\x80\x00\x00\x01")),
                       profile="jt1078-signal")
        parent = r.fields[8]
        self.assertEqual(parent.name, "附加信息[0x14 1078扩展]")
        self.assertEqual(parent.value, 0x80000001)
        self.assertEqual(len(parent.children), 1)
        self.assertEqual(parent.children[0].offset, 30)   # filled with value offset
        self.assertEqual(parent.children[0].raw, b"")

    def test_hook_exception_falls_back_to_core_with_warning(self):
        def boom(tag, value, cursor, offset):
            raise RuntimeError("synthetic hook failure")
        body = loc_body(tlvs=tlv(0x01, u32(10)) + tlv(0x14, b"\x00\x00\x00\x05"))
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                with patch("msgcheck.jt1078.signaling.decode_extra_tlv", side_effect=boom):
                    r = decode(version, 0x0200, body, profile="jt1078-signal")
                self.assertEqual(r.status, BODY_FULL)
                expected = [SOURCE_ERRATUM, OPAQUE_PAYLOAD, OPAQUE_PAYLOAD]
                if version == "2019":
                    expected = [OPAQUE_PAYLOAD, OPAQUE_PAYLOAD]
                self.assertEqual(codes(r), expected)
                for diag in r.diagnostics:
                    if diag.code == OPAQUE_PAYLOAD:
                        self.assertEqual(diag.severity, "warning")
                        self.assertIn("1078", diag.message)
                        self.assertIn("synthetic hook failure", diag.message)
                mileage = r.fields[8]
                self.assertEqual(mileage.name, tlv_name(0x01, "里程"))
                self.assertEqual(mileage.value, 10)
                self.assertEqual(mileage.children[0].value, 10)
                reserved = r.fields[9]
                self.assertEqual(reserved.name, tlv_name(0x14, "保留"))
                self.assertEqual(reserved.children, [])

    def test_hook_invalid_return_type_falls_back_to_core(self):
        for bad in ("not-a-field", [object()], 42):
            with self.subTest(bad=repr(bad)):
                with patch("msgcheck.jt1078.signaling.decode_extra_tlv", return_value=bad):
                    r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x01, u32(10))),
                               profile="jt1078-signal")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [OPAQUE_PAYLOAD])
                self.assertEqual(r.diagnostics[0].severity, "warning")
                parent = r.fields[8]
                self.assertEqual(parent.name, tlv_name(0x01, "里程"))
                self.assertEqual(parent.value, 10)
                self.assertEqual(parent.children[0].value, 10)

    def test_hook_inside_0704_nested_item_receives_absolute_offset(self):
        calls: list = []
        item = loc_body(tlvs=tlv(0x14, b"\x00\x00\x00\x07"))
        body = BatchUploadTests.batch(1, 0, [item])
        with patch("msgcheck.jt1078.signaling.decode_extra_tlv",
                   side_effect=self._fake(calls)):
            r = decode("2019", 0x0704, body, profile="jt1078-signal")
        # count@0..1, type@2, length@3..4, body@5.., TLV@33.., value@35..
        self.assertEqual(calls, [(0x14, b"\x00\x00\x00\x07", 35, "jt1078-signal")])
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        item_field = r.fields[2]
        nested_tlv = item_field.children[-1]
        self.assertEqual(nested_tlv.name, "附加信息[0x14 1078扩展]")
        self.assertEqual(nested_tlv.offset, 33)
        self.assertEqual(nested_tlv.value, 7)
        self.assertEqual(nested_tlv.children[0].offset, 35)
        self.assertEqual(nested_tlv.children[0].value, 7)

    def test_hook_inside_0201_uses_response_absolute_offset(self):
        calls: list = []
        body = u16(0x1234) + loc_body(tlvs=tlv(0x14, b"\x00\x00\x00\x09"))
        with patch("msgcheck.jt1078.signaling.decode_extra_tlv",
                   side_effect=self._fake(calls)):
            r = decode("2019", 0x0201, body, profile="jt1078-signal")
        # serial@0..1, location starts@2, TLV@30.., value@32..
        self.assertEqual(calls, [(0x14, b"\x00\x00\x00\x09", 32, "jt1078-signal")])
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        parent = r.fields[9]
        self.assertEqual(parent.name, "附加信息[0x14 1078扩展]")
        self.assertEqual(parent.offset, 30)
        self.assertEqual(parent.value, 9)
        self.assertEqual(parent.children[0].offset, 32)

    def test_real_signaling_module_currently_falls_back_for_core_ids(self):
        # Integration smoke with the real signaling module (no mock): core IDs
        # such as 0x01 must remain core-decoded under the 1078 profile whether
        # the hook is still a stub or has been filled in with 1078 extensions.
        r = decode("2019", 0x0200, loc_body(tlvs=tlv(0x01, P_MILEAGE) + tlv(0x30, b"\x1E")),
                   profile="jt1078-signal")
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        mileage, rssi = r.fields[8], r.fields[9]
        self.assertEqual(mileage.name, tlv_name(0x01, "里程"))
        self.assertEqual(mileage.value, 123456)
        self.assertEqual(mileage.children[0].value, 123456)
        self.assertEqual(rssi.name, tlv_name(0x30, "无线通信网络信号强度"))
        self.assertEqual(rssi.children[0].value, 0x1E)


# ---------------------------------------------------------------------------
# Real 1078 signalling module integration (no mock): only the 1078 profile
# delegates TLV interpretation; core keeps the overlap IDs reserved/raw.
# ---------------------------------------------------------------------------
class RealSignalingHookTests(unittest.TestCase):
    @staticmethod
    def _body() -> bytes:
        # Synthetic values: 0x45 -> video alarm bits 0/2/6; 0x80000001 ->
        # logical channels 1 and 32; 0x11 -> main storage 1 and 5; 0x18 is
        # the draft's 2-byte-vs-3-byte ambiguity (payload kept raw).
        return loc_body(tlvs=(
            tlv(0x14, u32(0x45))
            + tlv(0x15, u32(0x80000001))
            + tlv(0x16, u32(0x02))
            + tlv(0x17, u16(0x0011))
            + tlv(0x18, b"\x01\x02\x03")
            + tlv(0x01, u32(123))
            + tlv(0x7F, b"\xAA\xBB")
        ))

    def test_core_profile_with_real_module_keeps_video_ids_reserved_and_raw(self):
        r = decode("2019", 0x0200, self._body(), profile="core")
        self.assertEqual(r.status, BODY_FULL)
        # Only the truly unknown 0x7F warns; 0x14..0x18 are 2019 reserved IDs.
        self.assertEqual(codes(r), [UNKNOWN_TLV])
        self.assertEqual(len(r.fields), 15)
        for index, tag in enumerate((0x14, 0x15, 0x16, 0x17, 0x18)):
            with self.subTest(tag=hex(tag)):
                parent = r.fields[8 + index]
                self.assertEqual(parent.name, tlv_name(tag, "保留"))
                self.assertEqual(parent.children, [])
                self.assertNotIn("1078", parent.name + parent.note)
                self.assertNotIn("视频", parent.name + parent.note)
                self.assertIn("保留", parent.note)
        # 0x18 stays raw and does NOT get the 1078-only ambiguity warning.
        self.assertNotIn(PENDING_CONFIRMATION, codes(r))
        self.assertEqual(r.fields[12].value, "01 02 03")
        self.assertEqual(r.fields[13].name, tlv_name(0x01, "里程"))
        self.assertEqual(r.fields[13].value, 123)
        self.assertEqual(r.fields[14].name, tlv_name(0x7F, "未知"))

        r2013 = decode("2013", 0x0200, self._body(), profile="core")
        self.assertEqual(codes(r2013), [SOURCE_ERRATUM, UNKNOWN_TLV])
        for index, tag in enumerate((0x14, 0x15, 0x16, 0x17, 0x18)):
            parent = r2013.fields[8 + index]
            self.assertEqual(parent.name, tlv_name(tag, "保留"))
            self.assertEqual(parent.children, [])

    def test_real_hook_children_value_and_note_are_adopted_under_1078_profile(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0200, self._body(),
                           profile=JTT1078_PROFILE)
                self.assertEqual(r.status, BODY_FULL)
                expected = ([SOURCE_ERRATUM, PENDING_CONFIRMATION, UNKNOWN_TLV]
                            if version == "2013"
                            else [PENDING_CONFIRMATION, UNKNOWN_TLV])
                self.assertEqual(codes(r), expected)
                self.assertEqual(len(r.fields), 15)

                # 0x14 video-related alarms: root value adopted by the parent,
                # root note adopted into the parent note; root Field and bit
                # children stay intact below parent.children.
                p14 = r.fields[8]
                self.assertEqual(p14.name, "附加信息[0x14 1078扩展]")
                self.assertEqual(p14.offset, 28)
                self.assertEqual(p14.length, 6)
                self.assertEqual(p14.raw, tlv(0x14, u32(0x45)))
                self.assertEqual(p14.value, 0x45)
                self.assertEqual(names(p14.children), ["视频相关报警"])
                root14 = p14.children[0]
                self.assertEqual(root14.offset, 30)
                self.assertEqual(root14.raw, u32(0x45))
                self.assertEqual(root14.value, 0x45)
                self.assertEqual(names(root14.children), [
                    "bit0 视频信号丢失报警", "bit1 视频信号遮挡报警",
                    "bit2 存储单元故障报警", "bit3 其他视频设备故障报警",
                    "bit4 客车超员报警", "bit5 异常驾驶行为报警",
                    "bit6 特殊报警录像达到存储阈值报警",
                ])
                self.assertEqual([c.value for c in root14.children],
                                 [1, 0, 1, 0, 0, 0, 1])
                self.assertEqual({c.offset for c in root14.children}, {30})
                self.assertIn("表13", root14.note)
                self.assertIn("视频信号丢失报警", root14.note)
                self.assertIn("1078 解码说明", p14.note)
                self.assertIn("表13", p14.note)
                self.assertNotIn("保留", p14.name)

                # 0x15 / 0x16 video signal loss / occlusion state DWORDs.
                p15 = r.fields[9]
                self.assertEqual(p15.value, 0x80000001)
                self.assertEqual(names(p15.children), ["视频信号丢失报警状态"])
                root15 = p15.children[0]
                self.assertEqual(root15.offset, 36)
                self.assertEqual(root15.value, 0x80000001)
                self.assertEqual(names(root15.children), [
                    "第1逻辑通道视频信号丢失", "第32逻辑通道视频信号丢失",
                ])
                self.assertIn("bit0～bit31", root15.note)
                self.assertIn("第32逻辑通道", p15.note)

                p16 = r.fields[10]
                self.assertEqual(p16.value, 2)
                root16 = p16.children[0]
                self.assertEqual(root16.offset, 42)
                self.assertEqual(names(root16.children),
                                 ["第2逻辑通道视频信号遮挡"])
                self.assertIn("遮挡", root16.note)

                # 0x17 storage fault WORD: bit0 and bit4 set.
                p17 = r.fields[11]
                self.assertEqual(p17.value, 0x0011)
                root17 = p17.children[0]
                self.assertEqual(root17.offset, 48)
                self.assertEqual(names(root17.children),
                                 ["第1主存储器故障", "第5主存储器故障"])

                # 0x18 ambiguous draft length: hook preserves raw + warns;
                # parent has no adopted value (root.value is None) so it keeps
                # the raw hex, while the hook's ambiguity note is adopted.
                p18 = r.fields[12]
                self.assertEqual(p18.name, "附加信息[0x18 1078扩展]")
                self.assertEqual(p18.offset, 50)
                self.assertEqual(p18.length, 5)
                self.assertEqual(p18.raw, tlv(0x18, b"\x01\x02\x03"))
                self.assertEqual(p18.value, "01 02 03")
                self.assertEqual(names(p18.children), ["异常驾驶行为报警详细描述"])
                root18 = p18.children[0]
                self.assertEqual(root18.raw, b"\x01\x02\x03")
                self.assertEqual(root18.value, None)
                self.assertEqual(root18.offset, 52)
                for token in ("表12", "表14", "歧义"):
                    self.assertIn(token, root18.note)
                    self.assertIn(token, p18.note)
                pending = [d for d in r.diagnostics
                           if d.code == PENDING_CONFIRMATION]
                self.assertEqual(len(pending), 1)
                self.assertEqual(pending[0].severity, "warning")
                self.assertEqual((pending[0].start, pending[0].end), (52, 55))

                # Core IDs still use core semantics when the real hook returns None.
                self.assertEqual(r.fields[13].name, tlv_name(0x01, "里程"))
                self.assertEqual(r.fields[13].value, 123)
                self.assertEqual(r.fields[13].children[0].offset, 57)
                self.assertEqual(r.fields[13].children[0].value, 123)
                self.assertEqual(r.fields[14].name, tlv_name(0x7F, "未知"))
                self.assertEqual(r.fields[14].value, "AA BB")
                self.assertEqual(r.fields[14].children, [])

    def test_real_hook_in_0201_and_0704_gets_absolute_value_offsets(self):
        item = loc_body(tlvs=tlv(0x14, u32(0x05)))
        response = u16(0x1234) + item
        r = decode("2019", 0x0201, response, base_offset=12,
                   profile=JTT1078_PROFILE)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        tlv_response = r.fields[-1]
        self.assertEqual(tlv_response.name, "附加信息[0x14 1078扩展]")
        # base 12 + serial 2 + basic 28 -> TLV; value starts 2 bytes later.
        self.assertEqual(tlv_response.offset, 42)
        self.assertEqual(tlv_response.value, 5)
        self.assertEqual(tlv_response.children[0].offset, 44)
        self.assertEqual(tlv_response.children[0].value, 5)
        self.assertIn("表13", tlv_response.note)

        batch = u16(1) + b"\x00" + u16(len(item)) + item
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0704, batch, base_offset=20,
                           profile=JTT1078_PROFILE)
                self.assertEqual(r.status, BODY_FULL)
                # Batch-offset erratum only; the nested time erratum is not repeated.
                self.assertEqual(codes(r), [SOURCE_ERRATUM])
                item_field = r.fields[2]
                self.assertEqual(item_field.offset, 23)
                nested_tlv = item_field.children[-1]
                self.assertEqual(nested_tlv.name, "附加信息[0x14 1078扩展]")
                # base 20 + count/type 3 + item length 2 + basic 28 -> TLV.
                self.assertEqual(nested_tlv.offset, 53)
                self.assertEqual(nested_tlv.value, 5)
                self.assertEqual(nested_tlv.children[0].offset, 55)
                self.assertEqual(nested_tlv.children[0].value, 5)
                self.assertIn("表13", nested_tlv.note)


# ---------------------------------------------------------------------------
# Cross-cutting robustness / serialization
# ---------------------------------------------------------------------------
class RobustnessTests(unittest.TestCase):
    def test_deterministic_random_bodies_never_raise_and_only_use_canonical_codes(self):
        rng = random.Random(20261226)
        ids = [(v, m) for v in ("2013", "2019")
               for m in (0x0200, 0x0201, 0x0704, 0x8201, 0x8202, 0x8203)]
        for version, mid in ids:
            for _ in range(60):
                size = rng.randrange(0, 96)
                body = bytes(rng.randrange(256) for _ in range(size))
                if mid == 0x0200 and rng.random() < 0.7:
                    # Bias toward well-formed basic part + random TLV tail.
                    body = loc_body(alarm=rng.getrandbits(32),
                                    status=rng.getrandbits(32),
                                    tlvs=bytes(rng.randrange(256) for _ in range(rng.randrange(0, 40))))
                try:
                    r = decode(version, mid, body)
                except Exception as exc:  # pragma: no cover - failure path
                    self.fail(f"{version}/{hex(mid)} body={body.hex()} raised {type(exc).__name__}: {exc}")
                self.assertIn(r.status, (BODY_FULL, BODY_PARTIAL))
                for diag in r.diagnostics:
                    self.assertIn(diag.code, CODE_DESCRIPTIONS,
                                  f"non-canonical diagnostic {diag.code}")
                # JSON-serializable report fields (lists/strings/ints only).
                json.dumps([f.to_dict() for f in r.fields])

    def test_batch_random_items_never_raise(self):
        rng = random.Random(1704)
        for _ in range(80):
            count = rng.randrange(0, 5)
            chunks = []
            for _ in range(count):
                n = rng.choice([0, 1, 5, 28, 30, 34, rng.randrange(0, 45)])
                chunks.append(u16(n) + bytes(rng.randrange(256) for _ in range(n)))
            body = u16(count) + bytes([rng.randrange(0, 4)]) + b"".join(chunks)
            body += bytes(rng.randrange(256) for _ in range(rng.randrange(0, 4)))
            for version in ("2013", "2019"):
                try:
                    r = decode(version, 0x0704, body)
                except Exception as exc:  # pragma: no cover
                    self.fail(f"{version} 0704 body={body.hex()} raised {type(exc).__name__}: {exc}")
                self.assertIn(r.status, (BODY_FULL, BODY_PARTIAL))
                for diag in r.diagnostics:
                    self.assertIn(diag.code, CODE_DESCRIPTIONS)
                json.dumps([f.to_dict() for f in r.fields])

    def test_all_full_results_serialize_to_json(self):
        body = loc_body(
            alarm=(1 << 15) | (1 << 29), status=(1 << 2) | (1 << 6) | (1 << 22),
            tlvs=tlv(0x01, P_MILEAGE) + tlv(0x05, P_TIRE) + tlv(0x7F, b"\xAA"),
        )
        r = decode("2019", 0x0200, body)
        self.assertEqual(r.status, BODY_FULL)
        payload = json.loads(json.dumps([f.to_dict() for f in r.fields]))
        self.assertEqual(len(payload), 11)
        self.assertEqual(payload[0]["name"], "报警标志")
        self.assertEqual(len(payload[0]["children"]), 2)
        self.assertEqual(payload[1]["children"][-1]["name"], "bit22 车辆行驶状态（行驶）")
        self.assertEqual(payload[-2]["children"][0]["name"], "胎压")
        self.assertEqual(len(payload[-2]["children"][0]["value"]), 30)
        self.assertEqual(payload[-1]["name"], "附加信息[0x7F 未知]")
        self.assertNotIn("1078", json.dumps(payload, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
