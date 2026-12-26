"""Unit tests for the JT/T 808 0x8103 / 0x0104 parameter schemas.

All bodies are synthetic byte strings built independently in this file; no
real device, company or vehicle data is used.  The tests decode directly via
``decode_schema`` so they do not depend on the package registry wiring.
"""
from __future__ import annotations

import json
import struct
import unittest
from unittest.mock import patch

from msgcheck.diagnostics import (
    BODY_TRAILING_BYTES, BODY_TRUNCATED, INVALID_ENCODING, OPAQUE_PAYLOAD,
    UNKNOWN_ENUM, UNKNOWN_TLV,
)
from msgcheck.jt808.schemas._base import Schema, decode_schema
from msgcheck.jt808.schemas.params import (
    EXTENSION_PARAM_IDS_1078, PARAM_RESERVED, PARAM_SPECS,
    PARAM_VALUE_LENGTH_MISMATCH, SCHEMAS, coverage_counts, lookup_param_spec,
)
from msgcheck.readers import BodyCursor
from msgcheck.report import Field

MID_SET = 0x8103
MID_ACK = 0x0104
VERSIONS = ("2013", "2019")
HOOK_TARGET = "msgcheck.jt1078.signaling.decode_extra_parameter"


# --------------------------------------------------------------------------
# Independent body builders / assertion helpers
# --------------------------------------------------------------------------
def dword(value: int) -> bytes:
    return struct.pack(">I", value)


def word(value: int) -> bytes:
    return struct.pack(">H", value)


def item(pid: int, value: bytes) -> bytes:
    assert 0 <= pid <= 0xFFFFFFFF and 0 <= len(value) <= 255
    return struct.pack(">I", pid) + bytes([len(value)]) + value


def body8103(items: list[bytes], count: int | None = None) -> bytes:
    n = len(items) if count is None else count
    return bytes([n]) + b"".join(items)


def body0104(serial: int, items: list[bytes], count: int | None = None) -> bytes:
    n = len(items) if count is None else count
    return struct.pack(">H", serial) + bytes([n]) + b"".join(items)


def item_offsets(items: list[bytes], start: int) -> list[int]:
    out: list[int] = []
    pos = start
    for raw in items:
        out.append(pos)
        pos += len(raw)
    return out


def schema_for(version: str, message_id: int) -> Schema:
    matches = [s for s in SCHEMAS
               if s.version == version and s.message_id == message_id]
    if len(matches) != 1:
        raise AssertionError(f"expected one schema for {(version, message_id)}, got {matches}")
    return matches[0]


def decode(version: str, message_id: int, body: bytes, *, profile: str = "core",
           base_offset: int = 0):
    return decode_schema(schema_for(version, message_id), body, version=version,
                         profile=profile, base_offset=base_offset)


def items_of(result):
    return [f for f in result.fields if f.name.startswith("参数项[")]


def child(parent: Field, name: str) -> Field:
    for c in parent.children:
        if c.name == name:
            return c
    raise AssertionError(f"child {name!r} not in {[c.name for c in parent.children]}")


def diag_codes(result, severity: str | None = None) -> list[str]:
    return [d.code for d in result.diagnostics
            if severity is None or d.severity == severity]


def walk_offsets(tc: unittest.TestCase, fields, span_start: int, span_end: int):
    for f in fields:
        tc.assertIsNotNone(f.offset, f"offset missing on {f.name}")
        tc.assertEqual(f.length, len(f.raw), f"length != len(raw) on {f.name}")
        tc.assertGreaterEqual(f.offset, span_start, f"{f.name} starts before parent")
        tc.assertLessEqual(f.offset + f.length, span_end, f"{f.name} ends after parent")
        walk_offsets(tc, f.children, f.offset, f.offset + f.length)


def assert_layout(tc: unittest.TestCase, result, body: bytes, base: int = 0):
    """Top-level fields must tile the body exactly; children stay inside parents."""
    top = sorted(result.fields, key=lambda f: -1 if f.offset is None else f.offset)
    pos = base
    for f in top:
        tc.assertEqual(f.offset, pos, f"top-level gap/overlap at {f.name}")
        tc.assertEqual(f.length, len(f.raw), f"length mismatch on {f.name}")
        pos += f.length
    tc.assertEqual(pos, base + len(body), "top-level fields must cover the body")
    walk_offsets(tc, top, base, base + len(body))


def assert_no_errors(tc: unittest.TestCase, result):
    errors = [d for d in result.diagnostics if d.severity == "error"]
    tc.assertEqual(errors, [], f"unexpected errors: {[(d.code, d.message) for d in errors]}")


# --------------------------------------------------------------------------
# Expected type tables transcribed from the standards (independent of module)
# --------------------------------------------------------------------------
def expected_typed(version: str) -> dict[int, str]:
    expected: dict[int, str] = {}

    def add(kind: str, *pids: int):
        for pid in pids:
            assert pid not in expected, f"duplicate expected pid 0x{pid:04X}"
            expected[pid] = kind

    add("DWORD", *range(0x0001, 0x0008), 0x001B, 0x001C,
        0x0020, 0x0021, 0x0022, 0x0027, 0x0028, 0x0029,
        *range(0x002C, 0x0031), 0x0045, 0x0046, 0x0047,
        *range(0x0050, 0x005B), 0x0064, 0x0065, *range(0x0070, 0x0075),
        0x0080, 0x0093, 0x0095, 0x0100, 0x0102)
    add("DWORD", 0x002A, 0x002B)  # reserved but typed DWORD in both versions
    if version == "2013":
        add("DWORD", 0x0018, 0x0019)
        add("DWORD", 0x0023, 0x0024, 0x0025, 0x0026)  # 2013: reserved DWORD
    add("WORD", 0x0031, 0x005B, 0x005C, 0x005D, 0x005E,
        0x0081, 0x0082, 0x0101, 0x0103)
    add("BYTE", 0x0084, 0x0090, 0x0091, 0x0092, 0x0094)
    if version == "2019":
        add("BYTE[4]", 0x0032)
    add("BYTE[8]", *range(0x0110, 0x0200))
    add("STRING", 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016,
        0x0017, 0x001A, 0x001D, 0x0040, 0x0041, 0x0042, 0x0043, 0x0044,
        0x0048, 0x0049, 0x0083)
    if version == "2019":
        add("STRING", 0x0023, 0x0024, 0x0025, 0x0026)
    return expected


RESERVED_TYPED = {
    "2013": {0x0023, 0x0024, 0x0025, 0x0026, 0x002A, 0x002B},
    "2019": {0x002A, 0x002B},
}
UNTYPED_RESERVED_RANGES = {
    "2013": [(0x0008, 0x000F), (0x001E, 0x001F), (0x0032, 0x003F),
             (0x004A, 0x004F), (0x005F, 0x0063), (0x0066, 0x006F)],
    "2019": [(0x0008, 0x000F), (0x0018, 0x0019), (0x001E, 0x001F),
             (0x0033, 0x003F), (0x004A, 0x004F), (0x005F, 0x0063),
             (0x0066, 0x006F)],
}
UNDEFINED_ROW = range(0x0075, 0x0080)


def sample_value(spec) -> bytes:
    """Minimal valid value for a typed spec that should not emit warnings."""
    if spec.kind == "DWORD":
        return dword(0)
    if spec.kind == "WORD":
        if spec.pid == 0x005D:
            return b"\x0A\x14"  # accel raw 10 (1.0g), collision time raw 20
        if spec.pid == 0x005E:
            return word(30)
        return word(100)
    if spec.kind == "BYTE":
        if spec.pid == 0x0090:
            return b"\x01"
        if spec.pid == 0x0091:
            return b"\x01"
        if spec.pid == 0x0092:
            return b"\x00"
        if spec.pid == 0x0094:
            return b"\x00"
        return b"\x01"
    if spec.kind == "BYTE[4]":
        return bytes.fromhex("16320A1E")
    if spec.kind == "BYTE[8]":
        return bytes(8)
    if spec.kind == "STRING":
        return b"AB"
    raise AssertionError(f"no sample value for kind {spec.kind}")


# --------------------------------------------------------------------------
# Export / coverage metadata
# --------------------------------------------------------------------------
class SchemaExportTests(unittest.TestCase):
    def test_exports_exactly_four_schemas(self):
        self.assertEqual(len(SCHEMAS), 4)
        for s in SCHEMAS:
            self.assertIsInstance(s, Schema)
        keys = {(s.version, s.message_id) for s in SCHEMAS}
        self.assertEqual(keys, {
            ("2013", MID_SET), ("2019", MID_SET),
            ("2013", MID_ACK), ("2019", MID_ACK),
        })
        self.assertEqual(schema_for("2013", MID_SET).name, "设置终端参数")
        self.assertEqual(schema_for("2019", MID_SET).name, "设置终端参数")
        self.assertEqual(schema_for("2013", MID_ACK).name, "查询终端参数应答")
        self.assertEqual(schema_for("2019", MID_ACK).name, "查询终端参数应答")
        self.assertEqual(EXTENSION_PARAM_IDS_1078, frozenset({
            0x0075, 0x0076, 0x0077, 0x0079, 0x007A, 0x007B, 0x007C}))

    def test_coverage_counts_are_honest_and_consistent(self):
        c13 = coverage_counts("2013")
        c19 = coverage_counts("2019")
        self.assertEqual(c13, {
            "total_ids": 0x10000, "table_entries": 382,
            "typed_business": 320, "typed_reserved": 6,
            "reserved_untyped": 45, "undefined_row": 11,
            "custom_range": 4096, "other_unlisted": 61058,
        })
        self.assertEqual(c19, {
            "total_ids": 0x10000, "table_entries": 382,
            "typed_business": 323, "typed_reserved": 2,
            "reserved_untyped": 46, "undefined_row": 11,
            "custom_range": 4096, "other_unlisted": 61058,
        })
        for counts in (c13, c19):
            self.assertEqual(
                counts["typed_business"] + counts["typed_reserved"]
                + counts["reserved_untyped"] + counts["undefined_row"],
                counts["table_entries"])
            self.assertEqual(
                counts["table_entries"] + counts["custom_range"]
                + counts["other_unlisted"], counts["total_ids"])
            self.assertEqual(
                counts["typed_business"] + counts["typed_reserved"]
                + counts["reserved_untyped"] + counts["undefined_row"]
                + counts["custom_range"] + counts["other_unlisted"],
                counts["total_ids"])
        # 0x0000 is NOT listed by either table; it must not be silently
        # assigned DWORD or any other type.
        for version in VERSIONS:
            self.assertNotIn(0x0000, PARAM_SPECS[version])
            self.assertIsNone(lookup_param_spec(version, 0x0000))
        # 2013 has 2 extra typed business IDs (ports) and 4 extra typed
        # reserved IDs; 2019 adds 5 typed business IDs and loses those.
        self.assertEqual(c19["typed_business"] - c13["typed_business"], 3)
        self.assertEqual(c13["typed_reserved"] - c19["typed_reserved"], 4)


# --------------------------------------------------------------------------
# Normal decoding
# --------------------------------------------------------------------------
class NormalDecodeTests(unittest.TestCase):
    def test_8103_2013_mixed_parameters_full(self):
        base = 12
        raws = [
            item(0x0001, dword(60)),
            item(0x0010, b"test-apn"),
            item(0x0013, b"host.example"),
            item(0x0018, dword(8080)),
            item(0x0020, dword(2)),
            item(0x0031, word(500)),
            item(0x005D, b"\x0A\x14"),
            item(0x0084, b"\x02"),
            item(0x0110, bytes.fromhex("0000003C8A123456")),
        ]
        body = body8103(raws)
        r = decode("2013", MID_SET, body, base_offset=base)
        self.assertEqual((r.name, r.status), ("设置终端参数", "full"))
        self.assertEqual(r.diagnostics, [])
        self.assertEqual([f.name for f in r.fields],
                         ["参数总数"] + [f"参数项[{i}]" for i in range(1, len(raws) + 1)])
        self.assertEqual(r.fields[0].offset, base)
        self.assertEqual(r.fields[0].raw, b"\x09")
        self.assertEqual(r.fields[0].length, 1)
        self.assertEqual(r.fields[0].value, len(raws))

        offsets = item_offsets(raws, base + 1)
        expected_values = [
            60, "test-apn", "host.example", 8080, 2, 500, 0x0A14, 2,
            [0, 0, 0, 60, 0x8A, 0x12, 0x34, 0x56],
        ]
        parents = items_of(r)
        self.assertEqual(len(parents), len(raws))
        for i, (parent, raw, off, expected) in enumerate(
                zip(parents, raws, offsets, expected_values)):
            with self.subTest(item=i + 1):
                self.assertEqual(parent.offset, off)
                self.assertEqual(parent.length, len(raw))
                self.assertEqual(parent.raw, raw)
                self.assertEqual(parent.value, expected)
                self.assertEqual([c.name for c in parent.children],
                                 ["参数ID", "参数长度", "参数值"])
                id_f, len_f, val_f = parent.children
                self.assertEqual((id_f.offset, id_f.raw, id_f.value),
                                 (off, raw[:4], int.from_bytes(raw[:4], "big")))
                self.assertEqual((len_f.offset, len_f.raw, len_f.value),
                                 (off + 4, raw[4:5], len(raw) - 5))
                self.assertEqual((val_f.offset, val_f.raw, val_f.value),
                                 (off + 5, raw[5:], expected))
                self.assertEqual(parent.value, val_f.value)
        assert_layout(self, r, body, base)

        by_pid = {}
        for parent in parents:
            by_pid[child(parent, "参数ID").value] = parent
        # 0013 is plain IP/domain in 2013: no port/multi-address semantics.
        note13 = child(by_pid[0x0013], "参数值").note
        self.assertIn("IP 或域名", note13)
        for word_ in ("端口", "冒号", "分号"):
            self.assertNotIn(word_, note13)
            self.assertNotIn(word_, by_pid[0x0013].note)
        # 0018 is a DWORD port in 2013.
        self.assertEqual(by_pid[0x0018].value, 8080)
        self.assertIn("TCP 端口", child(by_pid[0x0018], "参数值").note)
        # 0x0020 enum gloss.
        self.assertIn("定时和定距汇报", by_pid[0x0020].note)
        # 0x0031 is WORD.
        self.assertEqual(child(by_pid[0x0031], "参数值").note.split("；")[0], "WORD")
        # 0x005D: raw[0]=0x0A is acceleration (1.0g), raw[1]=0x14 is time
        # raw value 20 -> 20 * 4ms = 80ms in 2013.
        self.assertEqual(by_pid[0x005D].value, 0x0A14)
        val5d = child(by_pid[0x005D], "参数值")
        self.assertIn("4ms", by_pid[0x005D].note)
        self.assertIn("80 ms", by_pid[0x005D].note)
        time_child = child(val5d, "碰撞时间(ms)")
        accel_child = child(val5d, "碰撞加速度(g)")
        self.assertEqual((time_child.value, time_child.raw, time_child.offset),
                         (80, b"\x14", val5d.offset + 1))
        self.assertEqual((accel_child.value, accel_child.raw, accel_child.offset),
                         (1.0, b"\x0A", val5d.offset))
        # 0x0084 cites the 2013 reference.
        note84 = child(by_pid[0x0084], "参数值").note
        self.assertIn("JT/T 415-2006", note84)
        self.assertIn("5.4.12", note84)
        self.assertEqual(by_pid[0x0084].value, 2)
        # 0x0110 BYTE[8] bit fields, big-endian: raw[4]=0x8A -> CAN2, standard
        # frame, raw data; lower 29 bits of raw[4:8].
        val110 = child(by_pid[0x0110], "参数值")
        self.assertEqual(val110.value, [0, 0, 0, 60, 0x8A, 0x12, 0x34, 0x56])
        self.assertEqual(child(val110, "采集时间间隔(ms)").value, 60)
        self.assertEqual(child(val110, "CAN通道号").value, "CAN2")
        self.assertEqual(child(val110, "帧类型").value, "标准帧")
        self.assertEqual(child(val110, "数据采集方式").value, "原始数据")
        self.assertEqual(child(val110, "CAN总线ID").value, 168965206)
        self.assertEqual(child(val110, "CAN总线ID").raw, bytes.fromhex("8A123456"))
        # Serialization-friendly values.
        json.dumps([f.to_dict() for f in r.fields])

    def test_8103_2019_mixed_parameters_full(self):
        base = 17
        raws = [
            item(0x0001, dword(30)),
            item(0x0013, b"host.example:7000;backup.example:7001"),
            item(0x0017, b"srv-a:7000;srv-b:7001"),
            item(0x0018, bytes.fromhex("00001F90")),
            item(0x0019, b"\x00\x50"),
            item(0x0023, b"slave-apn"),
            item(0x0024, b""),
            item(0x0026, b"192.0.2.2:7000;192.0.2.3:7001"),
            item(0x0032, bytes.fromhex("16320A1E")),
            item(0x005D, b"\x0A\x14"),
            item(0x0084, b"\x00"),
            item(0x0080, dword(1234)),
            item(0x0090, b"\x05"),
            item(0x0091, b"\x01"),
            item(0x0092, b"\x02"),
            item(0x0094, b"\x0B"),
        ]
        body = body8103(raws)
        r = decode("2019", MID_SET, body, base_offset=base)
        self.assertEqual((r.name, r.status), ("设置终端参数", "full"))
        assert_no_errors(self, r)
        offsets = item_offsets(raws, base + 1)
        # Only the two reserved-without-type IDs emit warnings.
        self.assertEqual(diag_codes(r), [UNKNOWN_TLV, UNKNOWN_TLV])
        self.assertEqual([(d.severity, d.start, d.end) for d in r.diagnostics],
                         [("warning", offsets[3] + 5, offsets[3] + 9),
                          ("warning", offsets[4] + 5, offsets[4] + 7)])
        self.assertIn("0x0018", r.diagnostics[0].message)
        self.assertIn("0x0019", r.diagnostics[1].message)
        for d in r.diagnostics:
            self.assertIn("类型未收录", d.message)
            self.assertIn("保留", d.message)

        parents = items_of(r)
        self.assertEqual(len(parents), len(raws))
        for parent, raw, off in zip(parents, raws, offsets):
            self.assertEqual(parent.offset, off)
            self.assertEqual(parent.length, len(raw))
            self.assertEqual(parent.raw, raw)
            self.assertEqual(parent.children[0].offset, off)
            self.assertEqual(parent.children[1].offset, off + 4)
            self.assertEqual(parent.children[2].offset, off + 5)
        by_pid = {child(p, "参数ID").value: p for p in parents}

        # 0013 / 0017 / 0026: 2019 addresses may carry ports and multiple
        # servers, delimited by colon and semicolon.
        for pid, value in (
            (0x0013, "host.example:7000;backup.example:7001"),
            (0x0017, "srv-a:7000;srv-b:7001"),
            (0x0026, "192.0.2.2:7000;192.0.2.3:7001"),
        ):
            parent = by_pid[pid]
            self.assertEqual(parent.value, value)
            self.assertEqual(child(parent, "参数值").value, value)
            for note in (parent.note, child(parent, "参数值").note):
                self.assertIn("冒号", note)
                self.assertIn("分号", note)
                self.assertIn("端口", note)
        # 0018 / 0019: reserved with no type in 2019 -> raw, never guessed.
        for pid, raw_val in ((0x0018, b"\x00\x00\x1F\x90"), (0x0019, b"\x00\x50")):
            parent = by_pid[pid]
            self.assertEqual(parent.value, " ".join(f"{b:02X}" for b in raw_val))
            self.assertEqual(child(parent, "参数值").value, parent.value)
            self.assertEqual(child(parent, "参数值").raw, raw_val)
            self.assertEqual(child(parent, "参数值").children, [])
            self.assertIn("保留", child(parent, "参数ID").note)
            self.assertIn("类型未收录", parent.note)
        # 0023-0026 are STRING in 2019.
        self.assertEqual(by_pid[0x0023].value, "slave-apn")
        self.assertEqual(child(by_pid[0x0023], "参数值").note.split("；")[0], "STRING")
        self.assertIn("相同配置", by_pid[0x0023].note)
        self.assertEqual(by_pid[0x0024].value, "")
        self.assertEqual(child(by_pid[0x0024], "参数值").raw, b"")
        self.assertEqual(child(by_pid[0x0024], "参数长度").value, 0)
        self.assertEqual(by_pid[0x0026].value, "192.0.2.2:7000;192.0.2.3:7001")
        # No 2013-style reserved warnings for 0023-0026 in 2019.
        reserved_starts = {d.start for d in r.diagnostics}
        self.assertNotIn(offsets[5] + 5, reserved_starts)
        self.assertNotIn(offsets[6] + 5, reserved_starts)
        self.assertNotIn(offsets[7] + 5, reserved_starts)
        # 0032 BYTE[4] violation-driving time range.
        parent32 = by_pid[0x0032]
        val32 = child(parent32, "参数值")
        self.assertEqual(parent32.value, [22, 50, 10, 30])
        self.assertEqual(val32.value, [22, 50, 10, 30])
        self.assertEqual([c.name for c in val32.children],
                         ["开始小时", "开始分钟", "结束小时", "结束分钟"])
        self.assertEqual([c.value for c in val32.children], [22, 50, 10, 30])
        self.assertEqual([c.raw for c in val32.children],
                         [b"\x16", b"\x32", b"\x0A", b"\x1E"])
        self.assertEqual([c.offset for c in val32.children],
                         [val32.offset + i for i in range(4)])
        self.assertIn("开始 22:50", parent32.note)
        self.assertIn("结束 10:30", parent32.note)
        # 005D: raw[1]=0x14 -> 20 ms in 2019; raw[0]=0x0A -> 1.0 g.
        parent5d = by_pid[0x005D]
        self.assertEqual(parent5d.value, 0x0A14)
        self.assertIn("20 ms", parent5d.note)
        self.assertIn("毫秒", parent5d.note)
        self.assertNotIn("4ms", parent5d.note)
        val5d = child(parent5d, "参数值")
        self.assertEqual(child(val5d, "碰撞时间(ms)").value, 20)
        self.assertEqual(child(val5d, "碰撞加速度(g)").value, 1.0)
        # 0084 cites JT/T 697.7-2014, unregistered vehicles fill 0.
        note84 = child(by_pid[0x0084], "参数值").note
        self.assertIn("JT/T 697.7", note84)
        self.assertIn("2014", note84)
        self.assertIn("未上牌", note84)
        self.assertNotIn("415", note84)
        # Readability glosses.
        self.assertIn("123.4 km", by_pid[0x0080].note)
        self.assertIn("启用 GPS、GLONASS", by_pid[0x0090].note)
        self.assertIn("禁用 北斗、Galileo", by_pid[0x0090].note)
        self.assertIn("9600", by_pid[0x0091].note)
        self.assertIn("2000ms", by_pid[0x0092].note)
        self.assertIn("按累计时间上传", by_pid[0x0094].note)
        assert_layout(self, r, body, base)

    def test_0104_ack_both_versions(self):
        # 2013 ack: WORD serial + BYTE count + 3 items at base 12.
        base13 = 12
        raws13 = [
            item(0x0001, dword(60)),
            item(0x0018, dword(8080)),
            item(0x0040, b"12345678901"),
        ]
        body13 = body0104(0x1234, raws13)
        r13 = decode("2013", MID_ACK, body13, base_offset=base13)
        self.assertEqual((r13.name, r13.status), ("查询终端参数应答", "full"))
        self.assertEqual(r13.diagnostics, [])
        self.assertEqual([f.name for f in r13.fields],
                         ["应答流水号", "应答参数个数", "参数项[1]", "参数项[2]", "参数项[3]"])
        serial13, count13 = r13.fields[0], r13.fields[1]
        self.assertEqual((serial13.offset, serial13.length, serial13.raw, serial13.value),
                         (base13, 2, b"\x12\x34", 0x1234))
        self.assertEqual((count13.offset, count13.length, count13.raw, count13.value),
                         (base13 + 2, 1, b"\x03", 3))
        offsets13 = item_offsets(raws13, base13 + 3)
        self.assertEqual([p.offset for p in items_of(r13)], offsets13)
        self.assertEqual([p.value for p in items_of(r13)], [60, 8080, "12345678901"])
        self.assertIn("TCP 端口", items_of(r13)[1].note)
        assert_layout(self, r13, body13, base13)

        # 2019 ack: serial 0xABCD, count 3, 0032 typed, 0023 STRING,
        # 0018 reserved-without-type.  Base offset 17 (new header length).
        base19 = 17
        raws19 = [
            item(0x0032, bytes.fromhex("16320A1E")),
            item(0x0023, b"slave-apn"),
            item(0x0018, bytes.fromhex("00001F90")),
        ]
        body19 = body0104(0xABCD, raws19)
        r19 = decode("2019", MID_ACK, body19, base_offset=base19)
        self.assertEqual((r19.name, r19.status), ("查询终端参数应答", "full"))
        self.assertEqual(diag_codes(r19), [UNKNOWN_TLV])
        assert_no_errors(self, r19)
        self.assertEqual(r19.fields[0].value, 0xABCD)
        self.assertEqual(r19.fields[0].raw, b"\xAB\xCD")
        self.assertEqual(r19.fields[0].length, 2)
        self.assertEqual(r19.fields[1].value, 3)
        self.assertEqual(r19.fields[1].offset, base19 + 2)
        offsets19 = item_offsets(raws19, base19 + 3)
        self.assertEqual([p.offset for p in items_of(r19)], offsets19)
        self.assertEqual([p.value for p in items_of(r19)],
                         [[22, 50, 10, 30], "slave-apn", "00 00 1F 90"])
        self.assertEqual(r19.diagnostics[0].start, offsets19[2] + 5)
        self.assertEqual(r19.diagnostics[0].end, offsets19[2] + 9)
        assert_layout(self, r19, body19, base19)

    def test_multiple_values_use_repeated_items_not_list_values(self):
        # 2013 8103: two 0x002C DWORDs and three 0x0048 STRINGs, same IDs.
        base = 12
        raws = [
            item(0x002C, dword(100)),
            item(0x002C, dword(200)),
            item(0x0048, b"listen-a"),
            item(0x0048, b"listen-b"),
            item(0x0048, b"listen-c"),
        ]
        body = body8103(raws)
        r = decode("2013", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "full")
        self.assertEqual(r.diagnostics, [])
        parents = items_of(r)
        self.assertEqual(len(parents), 5)
        self.assertEqual([child(p, "参数ID").value for p in parents],
                         [0x002C, 0x002C, 0x0048, 0x0048, 0x0048])
        self.assertEqual([p.value for p in parents],
                         [100, 200, "listen-a", "listen-b", "listen-c"])
        for parent, expected in zip(parents, [100, 200, "listen-a", "listen-b", "listen-c"]):
            self.assertNotIsInstance(expected, list)
            self.assertEqual(child(parent, "参数值").value, expected)
            self.assertEqual(parent.value, expected)
        self.assertEqual([p.raw for p in parents], raws)
        assert_layout(self, r, body, base)

        # 2019 0104: repeated 0x0001 DWORD remains two separate items.
        base19 = 17
        raws19 = [item(0x0001, dword(5)), item(0x0001, dword(6))]
        body19 = body0104(9, raws19)
        r19 = decode("2019", MID_ACK, body19, base_offset=base19)
        self.assertEqual(r19.status, "full")
        self.assertEqual(r19.diagnostics, [])
        parents19 = items_of(r19)
        self.assertEqual(len(parents19), 2)
        self.assertEqual([child(p, "参数ID").value for p in parents19], [1, 1])
        self.assertEqual([p.value for p in parents19], [5, 6])
        self.assertEqual([child(p, "参数值").value for p in parents19], [5, 6])
        self.assertEqual([p.raw for p in parents19], raws19)
        assert_layout(self, r19, body19, base19)

    def test_empty_parameter_lists(self):
        for version in VERSIONS:
            base = 17 if version == "2019" else 12
            with self.subTest(version=version, message="0x8103"):
                r = decode(version, MID_SET, b"\x00", base_offset=base)
                self.assertEqual(r.status, "full")
                self.assertEqual(r.diagnostics, [])
                self.assertEqual([f.name for f in r.fields], ["参数总数"])
                f = r.fields[0]
                self.assertEqual((f.offset, f.length, f.raw, f.value),
                                 (base, 1, b"\x00", 0))
                assert_layout(self, r, b"\x00", base)
            with self.subTest(version=version, message="0x0104"):
                body = body0104(0x1234, [])
                r = decode(version, MID_ACK, body, base_offset=base)
                self.assertEqual(r.status, "full")
                self.assertEqual(r.diagnostics, [])
                self.assertEqual([f.name for f in r.fields], ["应答流水号", "应答参数个数"])
                self.assertEqual([f.value for f in r.fields], [0x1234, 0])
                self.assertEqual([(f.offset, f.length) for f in r.fields],
                                 [(base, 2), (base + 2, 1)])
                self.assertEqual(items_of(r), [])
                assert_layout(self, r, body, base)


# --------------------------------------------------------------------------
# Table coverage: every typed, reserved and undefined row
# --------------------------------------------------------------------------
class TableCoverageTests(unittest.TestCase):
    def test_every_typed_id_matches_the_transcribed_table_and_decodes(self):
        for version in VERSIONS:
            expected = expected_typed(version)
            table = PARAM_SPECS[version]
            actual_typed = {pid: spec.kind for pid, spec in table.items()
                            if spec.kind != "OPAQUE"}
            with self.subTest(version=version, check="table"):
                self.assertEqual(actual_typed, expected)
                self.assertEqual(len(expected),
                                 326 if version == "2013" else 325)
                for pid, spec in table.items():
                    if spec.kind != "OPAQUE":
                        self.assertEqual(spec.reserved, pid in RESERVED_TYPED[version],
                                         f"reserved flag mismatch for 0x{pid:04X}")
                        self.assertTrue(spec.label, f"typed 0x{pid:04X} lacks a label")
            for pid, kind in sorted(expected.items()):
                spec = table[pid]
                raw = sample_value(spec)
                body = body8103([item(pid, raw)])
                r = decode(version, MID_SET, body)
                with self.subTest(version=version, pid=f"0x{pid:04X}"):
                    self.assertEqual(r.status, "full")
                    self.assertEqual(diag_codes(r, "error"), [])
                    if pid in RESERVED_TYPED[version]:
                        self.assertEqual(diag_codes(r), [PARAM_RESERVED])
                    else:
                        self.assertEqual(r.diagnostics, [])
                    parent = items_of(r)[0]
                    self.assertEqual(len(parent.children), 3)
                    val = child(parent, "参数值")
                    self.assertEqual(parent.value, val.value)
                    self.assertEqual(parent.raw, item(pid, raw))
                    self.assertEqual(val.raw, raw)
                    if kind in ("DWORD", "WORD", "BYTE"):
                        self.assertIsInstance(val.value, int)
                    elif kind in ("BYTE[4]", "BYTE[8]"):
                        self.assertIsInstance(val.value, list)
                    elif kind == "STRING":
                        self.assertIsInstance(val.value, str)
                    assert_layout(self, r, body)

    def test_untyped_rows_are_exactly_as_documented(self):
        for version in VERSIONS:
            table = PARAM_SPECS[version]
            opaque_pids = {pid for pid, s in table.items() if s.kind == "OPAQUE"}
            expected_reserved = set()
            for start, end in UNTYPED_RESERVED_RANGES[version]:
                expected_reserved.update(range(start, end + 1))
            expected_undefined = set(UNDEFINED_ROW)
            with self.subTest(version=version):
                self.assertEqual(opaque_pids, expected_reserved | expected_undefined)
                self.assertEqual(coverage_counts(version)["reserved_untyped"],
                                 len(expected_reserved))
                self.assertEqual(coverage_counts(version)["undefined_row"],
                                 len(expected_undefined))
                for pid in expected_reserved:
                    self.assertEqual(table[pid].semantic, "reserved_raw")
                    self.assertTrue(table[pid].reserved)
                for pid in expected_undefined:
                    self.assertEqual(table[pid].semantic, "undefined_row")
                # 0x001E/0x001F are 保留 with NO data type in both versions;
                # they must never be decoded as BYTE.
                for pid in (0x001E, 0x001F):
                    self.assertEqual(table[pid].kind, "OPAQUE")
                # 0x0018/0x0019 are reserved only in 2019.
                self.assertEqual(table[0x0018].kind, "DWORD" if version == "2013" else "OPAQUE")
                self.assertEqual(table[0x0019].kind, "DWORD" if version == "2013" else "OPAQUE")
                # 0x0032 is reserved-without-type in 2013, BYTE[4] in 2019.
                self.assertEqual(table[0x0032].kind, "BYTE[4]" if version == "2019" else "OPAQUE")
                # 0x0023-0x0026 are reserved DWORD in 2013, STRING in 2019.
                for pid in range(0x0023, 0x0027):
                    self.assertEqual(table[pid].kind, "STRING" if version == "2019" else "DWORD")
                    self.assertEqual(table[pid].reserved, version == "2013")

    def test_reserved_and_undefined_rows_are_preserved_raw_with_warning(self):
        # One representative per untested kind of reservation, both versions.
        for version in VERSIONS:
            base = 17 if version == "2019" else 12
            raws = [
                item(0x0008, b"\x01\x02\x03"),   # reserved, no type
                item(0x001E, b"\x09"),           # reserved, no type (both)
                item(0x004A, b"\xAA\xBB"),       # reserved, no type
                item(0x005F, b"\x00"),           # reserved, no type
                item(0x0066, b"\x01\x02\x03\x04"),  # reserved, no type
                item(0x0075, b"\x01\x02\x03\x04"),  # blank/dash row
                item(0x0078, b"\x05\x06"),       # blank/dash row, not a 1078 ID
                item(0x007F, b""),               # blank/dash row
            ]
            if version == "2019":
                raws.append(item(0x0018, b"\x00\x00\x1F\x90"))  # reserved in 2019
                raws.append(item(0x0033, b"\x07"))               # reserved in 2019
            body = body8103(raws)
            r = decode(version, MID_SET, body, base_offset=base)
            with self.subTest(version=version):
                self.assertEqual(r.status, "full", "reserved/unknown IDs are not frame damage")
                self.assertEqual(diag_codes(r, "error"), [])
                self.assertEqual(diag_codes(r), [UNKNOWN_TLV] * len(raws))
                for parent, raw in zip(items_of(r), raws):
                    self.assertEqual(parent.raw, raw)
                    self.assertEqual(parent.value, " ".join(f"{b:02X}" for b in raw[5:]))
                    self.assertEqual(child(parent, "参数值").value, parent.value)
                    self.assertEqual(child(parent, "参数值").children, [])
                    self.assertIn("类型未收录", parent.note)
                    self.assertIn("原始", parent.note)
                for d in r.diagnostics:
                    self.assertEqual(d.severity, "warning")
                    self.assertIn("类型未收录", d.message)
                    self.assertIn("不计为帧损坏", d.message)
                # 0x0075 is flagged as the undefined row, not as a 1078 value.
                p75 = items_of(r)[5]
                self.assertIn("未定义", p75.note)
                self.assertIn("未定义", child(p75, "参数ID").note)
                assert_layout(self, r, body, base)

    def test_vendor_defined_range_f000_ffff_and_neighbour_not_custom(self):
        for version in VERSIONS:
            label = "用户自定义" if version == "2013" else "厂商自定义"
            base = 17 if version == "2019" else 12
            raws = [
                item(0xF000, b"\xDE\xAD"),
                item(0xF123, b""),
                item(0xFFFF, b"\xBE\xEF"),
                item(0xE000, b"\x01"),   # just below F000: unlisted, not custom
            ]
            body = body8103(raws)
            r = decode(version, MID_SET, body, base_offset=base)
            with self.subTest(version=version):
                self.assertEqual(r.status, "full")
                self.assertEqual(diag_codes(r, "error"), [])
                parents = items_of(r)
                self.assertEqual([p.value for p in parents[:3]], ["DE AD", "", "BE EF"])
                self.assertEqual([p.value for p in parents[3:]], ["01"])
                for parent in parents[:3]:
                    self.assertIn("自定义", parent.note)
                    self.assertIn(label, parent.note)
                    self.assertIn("原始字节", parent.note)
                    self.assertEqual(child(parent, "参数值").value, parent.value)
                self.assertEqual([d.code for d in r.diagnostics[:3]],
                                 [OPAQUE_PAYLOAD, OPAQUE_PAYLOAD, OPAQUE_PAYLOAD])
                for d in r.diagnostics[:3]:
                    self.assertEqual(d.severity, "warning")
                    self.assertIn(label, d.message)
                    self.assertIn("0xF000–0xFFFF", d.message)
                # 0xE000 is outside the custom range: ordinary unknown ID.
                self.assertEqual(r.diagnostics[3].code, UNKNOWN_TLV)
                self.assertIn("类型未收录", r.diagnostics[3].message)
                self.assertNotIn("自定义", parents[3].note)
                self.assertEqual([d.start for d in r.diagnostics],
                                 [item_offsets(raws, base + 1)[i] + 5 for i in range(4)])
                assert_layout(self, r, body, base)


# --------------------------------------------------------------------------
# Unknown IDs and known-ID value length mismatch
# --------------------------------------------------------------------------
class UnknownAndMismatchTests(unittest.TestCase):
    def test_unknown_ids_are_skipped_by_tlv_length_and_do_not_damage_frame(self):
        for version in VERSIONS:
            base = 17 if version == "2019" else 12
            raws = [
                item(0x0000, dword(60)),          # not in either table
                item(0x0085, b"\x01"),            # gap after 0x0084
                item(0x00FF, b""),                # gap before 0x0100
                item(0x0104, b"\x12\x34"),        # gap 0x0104-0x010F
                item(0xE000, b"\x01\x02\x03"),    # not vendor range
                item(0x0001, dword(60)),          # cursor must still be aligned
            ]
            body = body8103(raws)
            r = decode(version, MID_SET, body, base_offset=base)
            offsets = item_offsets(raws, base + 1)
            with self.subTest(version=version):
                self.assertEqual(r.status, "full",
                                 "unknown parameter IDs must not be treated as frame damage")
                self.assertEqual(diag_codes(r, "error"), [])
                self.assertEqual(diag_codes(r), [UNKNOWN_TLV] * 5)
                self.assertEqual([d.start for d in r.diagnostics],
                                 [offsets[i] + 5 for i in range(5)])
                parents = items_of(r)
                self.assertEqual(len(parents), 6)
                # 0x0000: raw value preserved, NOT silently decoded as DWORD.
                p0 = parents[0]
                self.assertEqual(p0.value, "00 00 00 3C")
                self.assertNotIsInstance(p0.value, int)
                self.assertEqual(child(p0, "参数值").value, "00 00 00 3C")
                self.assertEqual(child(p0, "参数值").raw, dword(60))
                self.assertEqual(child(p0, "参数值").children, [])
                self.assertIn("类型未收录", child(p0, "参数ID").note)
                self.assertIn("0x0000", child(p0, "参数ID").note)
                self.assertIn("未收录", p0.note)
                # Empty unknown value is still a valid TLV (len 0).
                self.assertEqual(parents[2].value, "")
                self.assertEqual(child(parents[2], "参数值").raw, b"")
                self.assertEqual(parents[2].length, 5)
                # Known ID after the unknowns decoded correctly.
                self.assertEqual(parents[5].value, 60)
                self.assertEqual(child(parents[5], "参数值").note.split("；")[0], "DWORD")
                for d in r.diagnostics:
                    self.assertEqual(d.severity, "warning")
                    self.assertIn("类型未收录", d.message)
                    self.assertIn("不计为帧损坏", d.message)
                assert_layout(self, r, body, base)

        # The same skip logic applies to 0x0104 parameter items.
        base = 12
        raws = [item(0x0085, b"\xAB\xCD"), item(0x0001, dword(7))]
        body = body0104(0x0001, raws)
        r = decode("2013", MID_ACK, body, base_offset=base)
        self.assertEqual(r.status, "full")
        self.assertEqual(diag_codes(r), [UNKNOWN_TLV])
        self.assertEqual([p.value for p in items_of(r)], ["AB CD", 7])
        self.assertEqual(r.diagnostics[0].start, base + 3 + 5)
        assert_layout(self, r, body, base)

    def test_known_dword_word_byte_length_mismatch_fails_item_but_continues(self):
        # 0x0001 DWORD arrives with len=2; the next item must still decode.
        base = 12
        raws = [item(0x0001, b"\x00\x3C"), item(0x0002, dword(30))]
        body = body8103(raws)
        r = decode("2013", MID_SET, body, base_offset=base)
        offsets = item_offsets(raws, base + 1)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        d = r.diagnostics[0]
        self.assertEqual((d.severity, d.start, d.end),
                         ("error", offsets[0] + 5, offsets[0] + 7))
        self.assertIn("0x0001", d.message)
        self.assertIn("DWORD", d.message)
        self.assertIn("2 字节", d.message)
        parents = items_of(r)
        self.assertEqual(len(parents), 2)
        p1, p2 = parents
        self.assertEqual(p1.raw, raws[0])
        self.assertEqual(p1.length, 7)
        self.assertEqual(p1.value, "00 3C")
        self.assertNotIsInstance(p1.value, int)
        self.assertIn("长度不符", p1.note)
        self.assertIn("解释失败", p1.note)
        val1 = child(p1, "参数值")
        self.assertEqual((val1.name, val1.value, val1.raw, val1.offset),
                         ("参数值", "00 3C", b"\x00\x3C", offsets[0] + 5))
        self.assertEqual(val1.children, [])
        self.assertIn("长度不符", val1.note)
        # The following item is unaffected and fully decoded.
        self.assertEqual(p2.offset, offsets[1])
        self.assertEqual(p2.value, 30)
        self.assertIsInstance(p2.value, int)
        self.assertEqual(child(p2, "参数值").value, 30)
        self.assertEqual(p2.note, "TCP 消息应答超时时间；单位：秒(s)")
        assert_layout(self, r, body, base)

        # DWORD with a longer value (len=5): failed, raw preserved, no overrun.
        raw_long = b"\x00\x00\x00\x3C\xFF"
        raws = [item(0x0001, raw_long), item(0x0003, dword(3))]
        body = body8103(raws)
        r = decode("2019", MID_SET, body, base_offset=17)
        offsets = item_offsets(raws, 18)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        self.assertEqual((r.diagnostics[0].start, r.diagnostics[0].end),
                         (offsets[0] + 5, offsets[0] + 10))
        p1, p2 = items_of(r)
        self.assertEqual(p1.length, 10)
        self.assertEqual(p1.value, "00 00 00 3C FF")
        self.assertEqual(child(p1, "参数值").value, "00 00 00 3C FF")
        self.assertEqual(child(p1, "参数值").raw, raw_long)
        self.assertEqual(p2.value, 3)
        assert_layout(self, r, body, 17)

        # WORD (0x0031) with len=3 and BYTE (0x0084) with len=2.
        cases = [
            ("2013", 0x0031, b"\x00\x01\x02", "WORD", 6),
            ("2019", 0x0084, b"\x01\x02", "BYTE", 6),
        ]
        for version, pid, value, kind, _ in cases:
            base = 17 if version == "2019" else 12
            raw = item(pid, value)
            body = body8103([raw])
            r = decode(version, MID_SET, body, base_offset=base)
            with self.subTest(version=version, pid=hex(pid)):
                self.assertEqual(r.status, "partial")
                self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
                d = r.diagnostics[0]
                self.assertEqual((d.start, d.end), (base + 6, base + 6 + len(value)))
                self.assertIn(kind, d.message)
                parent = items_of(r)[0]
                self.assertEqual(parent.raw, raw)
                self.assertEqual(parent.value, " ".join(f"{b:02X}" for b in value))
                val = child(parent, "参数值")
                self.assertEqual(val.raw, value)
                self.assertEqual(val.value, parent.value)
                self.assertEqual(val.children, [])
                self.assertIn("长度不符", parent.note)
                self.assertIn("WORD" if kind == "WORD" else "BYTE", val.note)
                assert_layout(self, r, body, base)

        # Typed reserved DWORD with wrong length: both warnings/errors appear.
        raw = item(0x002A, b"\x00\x01")
        body = body8103([raw])
        r = decode("2013", MID_SET, body, base_offset=12)
        self.assertEqual(r.status, "partial")
        self.assertEqual(sorted(diag_codes(r)), sorted([PARAM_RESERVED, PARAM_VALUE_LENGTH_MISMATCH]))
        self.assertEqual(diag_codes(r, "error"), [PARAM_VALUE_LENGTH_MISMATCH])
        parent = items_of(r)[0]
        self.assertEqual(parent.value, "00 01")
        assert_layout(self, r, body, 12)

    def test_fixed_array_and_special_mismatches_partially_decode_within_bounds(self):
        # ---- 2019 0x0032 BYTE[4] shorter (2 bytes) -> first two slots only.
        raw = item(0x0032, bytes.fromhex("1632"))
        body = body8103([raw])
        r = decode("2019", MID_SET, body, base_offset=17)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        d = r.diagnostics[0]
        self.assertEqual((d.start, d.end), (17 + 1 + 5, 17 + 1 + 5 + 2))
        parent = items_of(r)[0]
        self.assertEqual(parent.raw, raw)
        self.assertEqual(parent.value, [22, 50])
        val = child(parent, "参数值")
        self.assertEqual(val.value, [22, 50])
        self.assertEqual(val.raw, bytes.fromhex("1632"))
        self.assertEqual([c.name for c in val.children], ["开始小时", "开始分钟"])
        self.assertEqual([c.value for c in val.children], [22, 50])
        self.assertEqual([c.offset for c in val.children], [val.offset, val.offset + 1])
        self.assertIn("长度不符", parent.note)
        self.assertIn("BYTE[4]", parent.note)
        assert_layout(self, r, body, 17)

        # ---- 2019 0x0032 longer (5 bytes) -> first four slots, 5th ignored.
        raw = item(0x0032, bytes.fromhex("16320A1EFF"))
        body = body8103([raw])
        r = decode("2019", MID_SET, body, base_offset=17)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        self.assertEqual((r.diagnostics[0].start, r.diagnostics[0].end),
                         (17 + 6, 17 + 6 + 5))
        parent = items_of(r)[0]
        self.assertEqual(parent.raw, raw)
        self.assertEqual(parent.length, 10)
        self.assertEqual(parent.value, [22, 50, 10, 30, 255])
        val = child(parent, "参数值")
        self.assertEqual([c.name for c in val.children],
                         ["开始小时", "开始分钟", "结束小时", "结束分钟"])
        self.assertEqual([c.value for c in val.children], [22, 50, 10, 30])
        self.assertEqual([c.offset for c in val.children],
                         [val.offset + i for i in range(4)])
        self.assertEqual(len(val.raw), 5)
        self.assertIn("仅解释前 4 字节", r.diagnostics[0].message)
        assert_layout(self, r, body, 17)

        # ---- 2019 0x0110 BYTE[8] with 5 bytes: interval + three bit labels,
        # no CAN ID because bits 28-0 are not fully present.
        raw = item(0x0110, bytes.fromhex("0000003C8A"))
        body = body8103([raw])
        r = decode("2019", MID_SET, body, base_offset=17)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        parent = items_of(r)[0]
        self.assertEqual(parent.value, [0, 0, 0, 60, 0x8A])
        val = child(parent, "参数值")
        self.assertEqual([c.name for c in val.children],
                         ["采集时间间隔(ms)", "CAN通道号", "帧类型", "数据采集方式"])
        self.assertEqual([c.value for c in val.children],
                         [60, "CAN2", "标准帧", "原始数据"])
        self.assertEqual([c.offset for c in val.children],
                         [val.offset, val.offset + 4, val.offset + 4, val.offset + 4])
        self.assertEqual((r.diagnostics[0].start, r.diagnostics[0].end),
                         (17 + 6, 17 + 6 + 5))
        self.assertIn("BYTE[8]", r.diagnostics[0].message)
        assert_layout(self, r, body, 17)

        # ---- 2019 0x0110 BYTE[8] with 10 bytes: decode first 8, ignore 2.
        raw = item(0x0110, bytes.fromhex("0000003C8A123456FFFF"))
        body = body8103([raw])
        r = decode("2019", MID_SET, body, base_offset=17)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        parent = items_of(r)[0]
        self.assertEqual(parent.length, 15)
        self.assertEqual(parent.value, [0, 0, 0, 60, 0x8A, 0x12, 0x34, 0x56, 0xFF, 0xFF])
        val = child(parent, "参数值")
        self.assertEqual([c.name for c in val.children],
                         ["采集时间间隔(ms)", "CAN通道号", "帧类型", "数据采集方式", "CAN总线ID"])
        self.assertEqual(child(val, "CAN总线ID").value, 168965206)
        self.assertEqual(child(val, "CAN总线ID").raw, bytes.fromhex("8A123456"))
        self.assertIn("其余 2 字节保留不解释", r.diagnostics[0].message)
        assert_layout(self, r, body, 17)

        # ---- 2013 0x005D WORD with only the first wire byte (accel high byte).
        raw = item(0x005D, b"\x14")  # raw accel 20 -> 2.0g; time byte missing
        body = body8103([raw])
        r = decode("2013", MID_SET, body, base_offset=12)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        parent = items_of(r)[0]
        self.assertEqual(parent.value, "14")
        val = child(parent, "参数值")
        self.assertEqual([c.name for c in val.children], ["碰撞加速度(g)"])
        self.assertEqual(child(val, "碰撞加速度(g)").value, 2.0)
        self.assertEqual(child(val, "碰撞加速度(g)").raw, b"\x14")
        self.assertEqual(child(val, "碰撞加速度(g)").offset, val.offset)
        self.assertIn("b7–b0 碰撞时间缺失", r.diagnostics[0].message)
        assert_layout(self, r, body, 12)

        # ---- 2013 0x005D WORD with 3 bytes: first 2 decoded, extra ignored.
        raw = item(0x005D, b"\x0A\x14\xFF")
        body = body8103([raw])
        r = decode("2013", MID_SET, body, base_offset=12)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        parent = items_of(r)[0]
        self.assertEqual(parent.value, "0A 14 FF")
        self.assertEqual(parent.length, 8)
        val = child(parent, "参数值")
        self.assertEqual([c.name for c in val.children], ["碰撞时间(ms)", "碰撞加速度(g)"])
        self.assertEqual(child(val, "碰撞时间(ms)").value, 80)
        self.assertEqual(child(val, "碰撞时间(ms)").raw, b"\x14")
        self.assertEqual(child(val, "碰撞时间(ms)").offset, val.offset + 1)
        self.assertEqual(child(val, "碰撞加速度(g)").value, 1.0)
        self.assertEqual(child(val, "碰撞加速度(g)").raw, b"\x0A")
        self.assertEqual(child(val, "碰撞加速度(g)").offset, val.offset)
        self.assertIn("其余 1 字节保留不解释", r.diagnostics[0].message)
        assert_layout(self, r, body, 12)

        # ---- 2019 0x0064 DWORD bit field with 3 bytes: no bit decoding.
        raw = item(0x0064, b"\x01\x02\x03")
        body = body8103([raw])
        r = decode("2019", MID_SET, body, base_offset=17)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [PARAM_VALUE_LENGTH_MISMATCH])
        parent = items_of(r)[0]
        self.assertEqual(parent.value, "01 02 03")
        val = child(parent, "参数值")
        self.assertEqual(val.children, [])
        self.assertIn("不按位域解释", r.diagnostics[0].message)
        self.assertIn("解释失败", parent.note)
        assert_layout(self, r, body, 17)

    def test_2019_0032_clock_values_out_of_range_warn_but_stay_full(self):
        raw = item(0x0032, bytes.fromhex("193B0C00"))  # 25:59 - 12:00
        body = body8103([raw])
        r = decode("2019", MID_SET, body, base_offset=17)
        self.assertEqual(r.status, "full")
        self.assertEqual(diag_codes(r), [UNKNOWN_ENUM])
        d = r.diagnostics[0]
        self.assertEqual((d.severity, d.start, d.end),
                         ("warning", 17 + 6, 17 + 7))
        self.assertIn("开始小时", d.message)
        self.assertIn("25", d.message)
        parent = items_of(r)[0]
        self.assertEqual(parent.value, [25, 59, 12, 0])
        self.assertEqual([c.value for c in child(parent, "参数值").children],
                         [25, 59, 12, 0])
        self.assertIn("开始 25:59", parent.note)
        assert_layout(self, r, body, 17)

    def test_gbk_strings_decode_and_invalid_gbk_fails_only_that_item(self):
        # Valid GBK Chinese text, trailing NUL trimming and zero length.
        plate = "测A12345".encode("gbk")
        base = 12
        raws = [
            item(0x0083, plate),
            item(0x0011, b"user\x00\x00"),
            item(0x0012, b""),
            item(0x0001, dword(60)),
        ]
        body = body8103(raws)
        r = decode("2013", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "full")
        self.assertEqual(r.diagnostics, [])
        parents = items_of(r)
        self.assertEqual(parents[0].value, "测A12345")
        self.assertEqual(child(parents[0], "参数值").raw, plate)
        self.assertEqual(parents[1].value, "user")
        self.assertEqual(child(parents[1], "参数值").raw, b"user\x00\x00")
        self.assertEqual(parents[2].value, "")
        self.assertEqual(child(parents[2], "参数值").raw, b"")
        self.assertEqual(parents[3].value, 60)
        self.assertEqual([c.name for c in parents[2].children],
                         ["参数ID", "参数长度", "参数值"])
        assert_layout(self, r, body, base)

        # Invalid GBK: error on the value, raw kept, next item still decoded.
        base = 17
        raw_bad = item(0x0010, b"\xFF\xFF")
        raw_ok = item(0x0001, dword(60))
        body = body8103([raw_bad, raw_ok])
        r = decode("2019", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [INVALID_ENCODING])
        d = r.diagnostics[0]
        self.assertEqual((d.severity, d.start), ("error", base + 1 + 5))
        self.assertIsNone(d.end)
        parents = items_of(r)
        self.assertEqual(len(parents), 2)
        p1, p2 = parents
        self.assertEqual(p1.value, "FF FF")
        self.assertIn("GBK", p1.note)
        self.assertIn("解码失败", p1.note)
        val = p1.children[2]
        self.assertEqual(val.name, "参数值（解码失败，保留原始字节）")
        self.assertEqual((val.offset, val.raw, val.value, val.children),
                         (base + 6, b"\xFF\xFF", "FF FF", []))
        self.assertEqual([c.name for c in p1.children],
                         ["参数ID", "参数长度", "参数值（解码失败，保留原始字节）"])
        self.assertEqual(p2.value, 60)
        self.assertEqual(p2.note, "终端心跳发送间隔；单位：秒(s)")
        self.assertNotIn(PARAM_VALUE_LENGTH_MISMATCH, diag_codes(r))
        assert_layout(self, r, body, base)


# --------------------------------------------------------------------------
# Version differences and readable semantics
# --------------------------------------------------------------------------
class VersionDifferenceTests(unittest.TestCase):
    def _single(self, version: str, pid: int, value: bytes, base: int | None = None):
        base = base if base is not None else (17 if version == "2019" else 12)
        raw = item(pid, value)
        body = body8103([raw])
        r = decode(version, MID_SET, body, base_offset=base)
        return r, items_of(r)[0], raw, body, base

    def test_2019_type_changes(self):
        # ---- 0x0018 / 0x0019: DWORD ports in 2013, reserved untyped in 2019.
        for pid, value, number in ((0x0018, b"\x00\x00\x1F\x90", 8080),
                                   (0x0019, b"\x00\x00\x00\x50", 80)):
            r13, p13, _, _, _ = self._single("2013", pid, value)
            self.assertEqual(r13.status, "full")
            self.assertEqual(r13.diagnostics, [])
            self.assertEqual(p13.value, number)
            self.assertIsInstance(p13.value, int)
            self.assertIn("端口", p13.note)
            r19, p19, _, _, _ = self._single("2019", pid, value)
            self.assertEqual(r19.status, "full")
            self.assertEqual(diag_codes(r19), [UNKNOWN_TLV])
            self.assertEqual(p19.value, " ".join(f"{b:02X}" for b in value))
            self.assertNotIsInstance(p19.value, int)
            self.assertEqual(child(p19, "参数值").children, [])
            self.assertIn("保留", child(p19, "参数ID").note)
            self.assertIn("类型未收录", p19.note)

        # ---- 0x001E / 0x001F: reserved without a type in BOTH versions.
        for pid in (0x001E, 0x001F):
            for version in VERSIONS:
                r, p, _, _, _ = self._single(version, pid, b"\x01")
                self.assertEqual(r.status, "full")
                self.assertEqual(diag_codes(r), [UNKNOWN_TLV])
                self.assertEqual(p.value, "01")
                self.assertNotIsInstance(p.value, int)
                self.assertIn("未列数据类型", child(p, "参数ID").note)
                self.assertIn("类型未收录", r.diagnostics[0].message)

        # ---- 0x0023-0x0026: DWORD reserved in 2013, STRING servers in 2019.
        for pid, text in ((0x0023, b"apn1"), (0x0024, b"user"),
                          (0x0025, b"pass"), (0x0026, b"srv1")):
            r13, p13, _, _, _ = self._single("2013", pid, text)
            self.assertEqual(r13.status, "full")
            self.assertEqual(diag_codes(r13), [PARAM_RESERVED])
            self.assertEqual(p13.value, int.from_bytes(text, "big"))
            self.assertIsInstance(p13.value, int)
            self.assertIn("保留", p13.note)
            self.assertIn("不赋予业务语义", p13.note)
            r19, p19, _, _, _ = self._single("2019", pid, text)
            self.assertEqual(r19.status, "full")
            self.assertEqual(r19.diagnostics, [])
            self.assertEqual(p19.value, text.decode("ascii"))
            self.assertIsInstance(p19.value, str)
            self.assertEqual(child(p19, "参数值").note.split("；")[0], "STRING")
            self.assertNotIn("保留", child(p19, "参数ID").note)
        r19, p19, _, _, _ = self._single("2019", 0x0026, b"srv1")
        self.assertIn("冒号", p19.note)
        self.assertIn("分号", p19.note)
        r13, p13, _, _, _ = self._single("2013", 0x0026, b"srv1")
        for word_ in ("冒号", "分号", "端口"):
            self.assertNotIn(word_, p13.note)

        # ---- 0x0032: reserved-without-type in 2013, BYTE[4] time range in 2019.
        time_bytes = bytes.fromhex("16320A1E")
        r13, p13, _, _, _ = self._single("2013", 0x0032, time_bytes)
        self.assertEqual(r13.status, "full")
        self.assertEqual(diag_codes(r13), [UNKNOWN_TLV])
        self.assertEqual(p13.value, "16 32 0A 1E")
        self.assertEqual(child(p13, "参数值").children, [])
        self.assertIn("保留", child(p13, "参数ID").note)
        r19, p19, _, _, _ = self._single("2019", 0x0032, time_bytes)
        self.assertEqual(r19.status, "full")
        self.assertEqual(r19.diagnostics, [])
        self.assertEqual(p19.value, [22, 50, 10, 30])
        self.assertEqual([c.value for c in child(p19, "参数值").children],
                         [22, 50, 10, 30])
        self.assertIn("违规行驶时段范围", p19.note)

        # ---- 0x0084: BYTE in both, but the referenced colour table changed.
        for version, expected, forbidden in (
            ("2013", ("JT/T 415-2006", "5.4.12"), ("697.7", "未上牌")),
            ("2019", ("JT/T 697.7", "2014", "未上牌"), ("415",)),
        ):
            r, p, _, _, _ = self._single(version, 0x0084, b"\x02")
            self.assertEqual(r.status, "full")
            self.assertEqual(r.diagnostics, [])
            self.assertEqual(p.value, 2)
            self.assertIsInstance(p.value, int)
            note = child(p, "参数值").note
            for token in expected:
                self.assertIn(token, note)
            for token in forbidden:
                self.assertNotIn(token, note)

    def test_0013_0017_address_semantics_per_version(self):
        for pid in (0x0013, 0x0017):
            addr = b"host.example:7000;backup.example:7001"
            r13, p13, _, _, _ = self._single("2013", pid, addr)
            self.assertEqual(r13.status, "full")
            self.assertEqual(p13.value, addr.decode("ascii"))
            for token in ("端口", "冒号", "分号", "多个服务器"):
                self.assertNotIn(token, p13.note)
                self.assertNotIn(token, child(p13, "参数值").note)
            r19, p19, _, _, _ = self._single("2019", pid, addr)
            self.assertEqual(r19.status, "full")
            self.assertEqual(r19.diagnostics, [])
            self.assertEqual(p19.value, addr.decode("ascii"))
            for token in ("端口", "冒号", "分号", "多个服务器"):
                self.assertIn(token, p19.note)
                self.assertIn(token, child(p19, "参数值").note)

    def test_005d_collision_time_unit_changed_from_4ms_to_ms(self):
        # Same wire bytes: raw[0]=0x0A -> acceleration 1.0g in both;
        # raw[1]=0x14 -> 20 units: 80ms in 2013 (20 * 4ms), 20ms in 2019.
        wire = b"\x0A\x14"
        r13, p13, _, _, _ = self._single("2013", 0x005D, wire)
        self.assertEqual(r13.status, "full")
        self.assertEqual(r13.diagnostics, [])
        self.assertEqual(p13.value, 0x0A14)
        self.assertEqual(child(p13, "参数值").value, 0x0A14)
        val13 = child(p13, "参数值")
        self.assertEqual(child(val13, "碰撞时间(ms)").value, 80)
        self.assertEqual(child(val13, "碰撞时间(ms)").raw, b"\x14")
        self.assertEqual(child(val13, "碰撞时间(ms)").offset, val13.offset + 1)
        self.assertEqual(child(val13, "碰撞加速度(g)").value, 1.0)
        self.assertEqual(child(val13, "碰撞加速度(g)").raw, b"\x0A")
        self.assertEqual(child(val13, "碰撞加速度(g)").offset, val13.offset)
        self.assertIn("4ms", p13.note)
        self.assertIn("80 ms", p13.note)
        self.assertIn("2013", p13.note)

        r19, p19, _, _, _ = self._single("2019", 0x005D, wire)
        self.assertEqual(r19.status, "full")
        self.assertEqual(r19.diagnostics, [])
        self.assertEqual(p19.value, 0x0A14)
        val19 = child(p19, "参数值")
        self.assertEqual(child(val19, "碰撞时间(ms)").value, 20)
        self.assertEqual(child(val19, "碰撞时间(ms)").raw, b"\x14")
        self.assertEqual(child(val19, "碰撞时间(ms)").offset, val19.offset + 1)
        self.assertEqual(child(val19, "碰撞加速度(g)").value, 1.0)
        self.assertIn("20 ms", p19.note)
        self.assertIn("毫秒", p19.note)
        self.assertIn("2019", p19.note)
        self.assertNotIn("4ms", p19.note)

    def test_005d_acceleration_out_of_range_warns_and_keeps_value(self):
        wire = b"\x50\x14"  # raw[0]=80 > 79; raw[1]=20
        for version, expected_time in (("2013", 80), ("2019", 20)):
            r, p, raw, body, base = self._single(version, 0x005D, wire)
            with self.subTest(version=version):
                self.assertEqual(r.status, "full")
                self.assertEqual(diag_codes(r), [UNKNOWN_ENUM])
                d = r.diagnostics[0]
                self.assertEqual((d.severity, d.start, d.end),
                                 ("warning", base + 1 + 5, base + 1 + 6))
                self.assertIn("80", d.message)
                self.assertIn("0–79", d.message)
                self.assertEqual(p.value, 0x5014)
                val = child(p, "参数值")
                self.assertEqual(child(val, "碰撞加速度(g)").value, 8.0)
                self.assertEqual(child(val, "碰撞时间(ms)").value, expected_time)
                assert_layout(self, r, body, base)

    def test_005e_rollover_angle_is_word_with_degree_child(self):
        for version, detail_token in (("2013", "单位 1 度"), ("2019", "单位度(°)")):
            r, p, _, body, base = self._single(version, 0x005E, word(37))
            with self.subTest(version=version):
                self.assertEqual(r.status, "full")
                self.assertEqual(r.diagnostics, [])
                self.assertEqual(p.value, 37)
                self.assertIsInstance(p.value, int)
                val = child(p, "参数值")
                self.assertEqual(val.note.split("；")[0], "WORD")
                self.assertEqual(val.children[0].name, "侧翻角度(°)")
                self.assertEqual(val.children[0].value, 37)
                self.assertEqual(val.children[0].raw, word(37))
                self.assertEqual(val.children[0].offset, val.offset)
                self.assertIn(detail_token, val.note)
                self.assertIn("37°", p.note)
                assert_layout(self, r, body, base)


# --------------------------------------------------------------------------
# Readable semantic glosses / bit fields
# --------------------------------------------------------------------------
class SemanticGlossTests(unittest.TestCase):
    def test_dword_word_byte_glosses_and_choices(self):
        base = 17
        raws = [
            item(0x0080, dword(1234)),
            item(0x005B, word(123)),
            item(0x0046, dword(0xFFFFFFFF)),
            item(0x0047, dword(0)),
            item(0x0046, dword(300)),
            item(0x0091, b"\x05"),
            item(0x0092, b"\x01"),
            item(0x0094, b"\x0D"),
            item(0x0090, b"\x0A"),
        ]
        body = body8103(raws)
        r = decode("2019", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "full")
        self.assertEqual(r.diagnostics, [])
        parents = items_of(r)
        p80, p5b, p46max, p47zero, p46plain, p91, p92, p94, p90 = parents
        self.assertEqual(p80.value, 1234)
        self.assertIn("123.4 km", p80.note)
        self.assertIn("1/10 km", child(p80, "参数值").note)
        self.assertEqual(p5b.value, 123)
        self.assertIn("12.3 km/h", p5b.note)
        self.assertEqual(p46max.value, 0xFFFFFFFF)
        self.assertIn("不限制", p46max.note)
        self.assertEqual(p47zero.value, 0)
        self.assertIn("不允许通话", p47zero.note)
        self.assertEqual(p46plain.value, 300)
        self.assertNotIn("不在定义集合", p46plain.note)
        self.assertIn("单位：秒(s)", p46plain.note)
        self.assertEqual(p91.value, 5)
        self.assertIn("GNSS 波特率", p91.note)
        self.assertIn("115200", p91.note)
        self.assertEqual(p92.value, 1)
        self.assertIn("1000ms（默认）", p92.note)
        self.assertEqual(p94.value, 0x0D)
        self.assertIn("按累计条数上传", p94.note)
        self.assertEqual(p90.value, 0x0A)
        self.assertIn("启用 北斗、Galileo", p90.note)
        self.assertIn("禁用 GPS、GLONASS", p90.note)
        assert_layout(self, r, body, base)

    def test_enum_warnings_keep_raw_values_and_body_full(self):
        base = 17
        raws = [
            item(0x0020, dword(3)),
            item(0x0091, b"\x06"),
            item(0x0092, b"\x09"),
            item(0x0094, b"\x33"),
            item(0x0090, b"\xF1"),
        ]
        body = body8103(raws)
        r = decode("2019", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "full")
        self.assertEqual(diag_codes(r, "error"), [])
        self.assertEqual(diag_codes(r), [UNKNOWN_ENUM] * 5)
        offsets = item_offsets(raws, base + 1)
        self.assertEqual([(d.start, d.end) for d in r.diagnostics],
                         [(offsets[0] + 5, offsets[0] + 9),
                          (offsets[1] + 5, offsets[1] + 6),
                          (offsets[2] + 5, offsets[2] + 6),
                          (offsets[3] + 5, offsets[3] + 6),
                          (offsets[4] + 5, offsets[4] + 6)])
        parents = items_of(r)
        self.assertEqual([p.value for p in parents], [3, 6, 9, 0x33, 0xF1])
        for parent in parents:
            self.assertEqual(parent.value, child(parent, "参数值").value)
        self.assertIn("不在定义集合", parents[0].note)
        self.assertIn("不在定义集合", parents[1].note)
        self.assertIn("不在定义集合", parents[2].note)
        self.assertIn("不在定义集合", parents[3].note)
        self.assertIn("高位 0xF0 未定义", parents[4].note)
        self.assertIn("保留原值", r.diagnostics[0].message)
        self.assertIn("保留原值", r.diagnostics[4].message)
        assert_layout(self, r, body, base)

    def test_bitfield_photo_controls_0x0064_0x0065(self):
        # 0x0064: ch1 switch on, ch2 storage=upload, unit=minute, interval 5.
        v64 = 1 | (1 << 9) | (1 << 16) | (5 << 17)
        # 0x0065: ch3 switch on, ch4 storage=upload, unit=metre, interval 7.
        v65 = (1 << 2) | (1 << 11) | (7 << 17)
        base = 17
        raws = [item(0x0064, dword(v64)), item(0x0065, dword(v65))]
        body = body8103(raws)
        r = decode("2019", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "full")
        self.assertEqual(r.diagnostics, [])
        parents = items_of(r)
        p64, p65 = parents
        self.assertEqual(p64.offset, base + 1)
        self.assertEqual(p65.offset, base + 1 + 9)
        self.assertEqual(p64.value, v64)
        self.assertEqual(p65.value, v65)
        self.assertEqual(p64.note, "定时拍照控制；定时时间间隔 5 分")
        self.assertEqual(p65.note, "定距拍照控制；定距距离间隔 7 米")
        val64 = child(p64, "参数值")
        val65 = child(p65, "参数值")
        self.assertEqual(len(val64.children), 12)
        self.assertEqual(len(val65.children), 12)
        for c in val64.children + val65.children:
            self.assertEqual(c.raw, b"")
            self.assertEqual(c.length, 0)
        for c in val64.children:
            self.assertEqual(c.offset, val64.offset)
        for c in val65.children:
            self.assertEqual(c.offset, val65.offset)
        # 0x0064 expectations.
        self.assertEqual(child(val64, "摄像通道1定时拍照开关").value, "允许")
        self.assertEqual(child(val64, "摄像通道2定时拍照开关").value, "不允许")
        self.assertEqual(child(val64, "摄像通道5定时拍照开关").value, "不允许")
        self.assertEqual(child(val64, "摄像通道1定时拍照存储").value, "存储")
        self.assertEqual(child(val64, "摄像通道2定时拍照存储").value, "上传")
        self.assertEqual(child(val64, "摄像通道5定时拍照存储").value, "存储")
        self.assertEqual(child(val64, "定时时间单位").value, "分")
        self.assertEqual(child(val64, "定时时间间隔").value, 5)
        self.assertIn("bit0", child(val64, "摄像通道1定时拍照开关").note)
        self.assertIn("bit9", child(val64, "摄像通道2定时拍照存储").note)
        self.assertIn("bit16", child(val64, "定时时间单位").note)
        self.assertIn("bit17–bit31", child(val64, "定时时间间隔").note)
        self.assertIn("2019 表 14", val64.note)
        # 0x0065 expectations.
        self.assertEqual(child(val65, "摄像通道3定距拍照开关").value, "允许")
        self.assertEqual(child(val65, "摄像通道4定距拍照开关").value, "不允许")
        self.assertEqual(child(val65, "摄像通道4定距拍照存储").value, "上传")
        self.assertEqual(child(val65, "摄像通道1定距拍照存储").value, "存储")
        self.assertEqual(child(val65, "定距距离单位").value, "米")
        self.assertEqual(child(val65, "定距距离间隔").value, 7)
        self.assertIn("bit2", child(val65, "摄像通道3定距拍照开关").note)
        self.assertIn("bit11", child(val65, "摄像通道4定距拍照存储").note)
        self.assertIn("2019 表 15", val65.note)
        self.assertIn("小于 100 米", child(val65, "定距距离单位").note)
        assert_layout(self, r, body, base)

        # 2013 uses the same bit layout but cites 表 13 / 表 14.
        base = 12
        body13 = body8103([item(0x0064, dword(v64)), item(0x0065, dword(v65))])
        r13 = decode("2013", MID_SET, body13, base_offset=base)
        self.assertEqual(r13.status, "full")
        self.assertEqual(r13.diagnostics, [])
        p64_13, p65_13 = items_of(r13)
        self.assertEqual(p64_13.note, "定时拍照控制；定时时间间隔 5 分")
        self.assertEqual(p65_13.note, "定距拍照控制；定距距离间隔 7 米")
        self.assertIn("2013 表 13", child(p64_13, "参数值").note)
        self.assertIn("2013 表 14", child(p65_13, "参数值").note)
        self.assertEqual(child(child(p64_13, "参数值"), "摄像通道2定时拍照存储").value, "上传")
        self.assertEqual(child(child(p65_13, "参数值"), "定距距离单位").value, "米")
        assert_layout(self, r13, body13, base)


# --------------------------------------------------------------------------
# Truncation / declared-count boundaries
# --------------------------------------------------------------------------
class TruncationAndCountTests(unittest.TestCase):
    def test_empty_body_of_both_message_types_is_partial_error(self):
        for version in VERSIONS:
            base = 17 if version == "2019" else 12
            for mid, missing in ((MID_SET, "参数总数"), (MID_ACK, "应答流水号")):
                r = decode(version, mid, b"", base_offset=base)
                with self.subTest(version=version, mid=hex(mid)):
                    self.assertEqual(r.status, "partial")
                    self.assertEqual(r.fields, [])
                    self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
                    d = r.diagnostics[0]
                    self.assertEqual(d.severity, "error")
                    self.assertEqual(d.start, base)
                    self.assertIn(missing, d.message)
                    assert_layout(self, r, b"", base)

    def test_0104_short_header_is_truncated_without_losing_bytes(self):
        base = 17
        # One byte cannot even hold the WORD serial.
        r = decode("2019", MID_ACK, b"\x12", base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
        self.assertEqual(r.fields[0].name, "错误后未继续解析的字节")
        self.assertEqual(r.fields[0].raw, b"\x12")
        self.assertEqual(r.fields[0].offset, base)
        assert_layout(self, r, b"\x12", base)

        # Serial present, count byte missing.
        body = b"\x12\x34"
        r = decode("2019", MID_ACK, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
        self.assertIn("应答参数个数", r.diagnostics[0].message)
        self.assertEqual(r.diagnostics[0].start, base + 2)
        self.assertEqual([f.name for f in r.fields], ["应答流水号"])
        self.assertEqual(r.fields[0].value, 0x1234)
        assert_layout(self, r, body, base)

    def test_8103_declared_count_larger_than_available_items(self):
        base = 12
        raw = item(0x0001, dword(60))
        # count=3 but only one complete item, no trailing bytes.
        body = body8103([raw], count=3)
        r = decode("2013", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
        d = r.diagnostics[0]
        self.assertEqual(d.severity, "error")
        self.assertEqual(d.start, base + len(body))
        self.assertIn("参数总数为 3", d.message)
        self.assertIn("实际仅解析 1 项", d.message)
        self.assertIn("第 2 项", d.message)
        self.assertEqual([f.name for f in r.fields], ["参数总数", "参数项[1]"])
        self.assertEqual(r.fields[1].value, 60)
        assert_layout(self, r, body, base)

        # Same for 0x0104: count=2, one item, no trailing bytes.
        base = 17
        raw = item(0x0008, b"\x01")  # unknown ID but a valid complete item
        body = body0104(0x0002, [raw], count=2)
        r = decode("2019", MID_ACK, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertIn(BODY_TRUNCATED, diag_codes(r))
        self.assertIn(UNKNOWN_TLV, diag_codes(r))  # the one item itself was unknown
        self.assertEqual(r.diagnostics[0].code, UNKNOWN_TLV)
        self.assertEqual(r.diagnostics[1].code, BODY_TRUNCATED)
        self.assertIn("应答参数个数为 2", r.diagnostics[1].message)
        self.assertIn("实际仅解析 1 项", r.diagnostics[1].message)
        self.assertEqual([f.name for f in r.fields],
                         ["应答流水号", "应答参数个数", "参数项[1]"])
        assert_layout(self, r, body, base)

    def test_8103_truncated_item_header_cases(self):
        for version in VERSIONS:
            base = 17 if version == "2019" else 12
            # remaining 1..3 bytes: cannot even read the 4-byte ID.
            for tail in (b"\xAA", b"\x00\x01", b"\x00\x01\x02"):
                body = bytes([1]) + tail
                r = decode(version, MID_SET, body, base_offset=base)
                with self.subTest(version=version, case=f"tail{len(tail)}"):
                    self.assertEqual(r.status, "partial")
                    self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
                    d = r.diagnostics[0]
                    self.assertEqual((d.start, d.end), (base + 1, base + 1 + len(tail)))
                    self.assertIn("仅剩", d.message)
                    self.assertIn("至少 5 字节", d.message)
                    self.assertEqual([f.name for f in r.fields],
                                     ["参数总数", "参数项[1]（截断：参数头不完整）"])
                    parent = r.fields[1]
                    self.assertEqual((parent.offset, parent.length, parent.raw),
                                     (base + 1, len(tail), tail))
                    self.assertEqual(len(parent.children), 1)
                    self.assertEqual(parent.children[0].name, "参数ID（不完整）")
                    self.assertEqual(parent.children[0].raw, tail)
                    self.assertEqual(parent.children[0].value,
                                     " ".join(f"{b:02X}" for b in tail))
                    self.assertEqual(parent.children[0].offset, base + 1)
                    assert_layout(self, r, body, base)

            # remaining exactly 4 bytes: full ID, but the length byte is missing.
            tail = b"\x00\x00\x00\x01"
            body = bytes([1]) + tail
            r = decode(version, MID_SET, body, base_offset=base)
            with self.subTest(version=version, case="tail4"):
                self.assertEqual(r.status, "partial")
                self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
                d = r.diagnostics[0]
                self.assertEqual((d.start, d.end), (base + 1, base + 5))
                parent = r.fields[1]
                self.assertEqual(parent.name, "参数项[1]（截断：参数头不完整）")
                self.assertEqual((parent.offset, parent.length, parent.raw),
                                 (base + 1, 4, tail))
                self.assertEqual([c.name for c in parent.children],
                                 ["参数ID", "参数长度（不完整）"])
                id_f, len_f = parent.children
                self.assertEqual((id_f.offset, id_f.raw, id_f.value), (base + 1, tail, 1))
                self.assertEqual((len_f.offset, len_f.raw, len_f.value),
                                 (base + 5, b"", None))
                self.assertEqual(len_f.length, 0)
                self.assertIn("缺少参数长度字节", len_f.note)
                assert_layout(self, r, body, base)

    def test_truncated_value_preserves_item_and_continues_from_previous_item(self):
        # 2013 8103: item1 complete; item2 (0x0010) declares len 5 but only
        # "AP" is present.  The partial item must be a parent Field whose raw
        # bytes cover the remainder; nothing is read past the body.
        base = 12
        first = item(0x0001, dword(60))
        second = struct.pack(">I", 0x0010) + bytes([5]) + b"AP"
        body = body8103([first, second], count=2)
        r = decode("2013", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
        d = r.diagnostics[0]
        second_off = base + 1 + len(first)
        self.assertEqual(d.severity, "error")
        self.assertEqual((d.start, d.end), (second_off + 5, second_off + 7))
        self.assertIn("0x0010", d.message)
        self.assertIn("声明值长度 5 字节", d.message)
        self.assertIn("仅剩 2 字节", d.message)
        self.assertEqual([f.name for f in r.fields],
                         ["参数总数", "参数项[1]", "参数项[2]（截断：值不完整）"])
        p1, p2 = r.fields[1], r.fields[2]
        self.assertEqual(p1.value, 60)
        self.assertEqual((p2.offset, p2.length, p2.raw), (second_off, len(second), second))
        self.assertEqual(p2.value, " ".join(f"{b:02X}" for b in second))
        self.assertEqual([c.name for c in p2.children],
                         ["参数ID", "参数长度", "参数值（不完整）"])
        id_f, len_f, val_f = p2.children
        self.assertEqual((id_f.offset, id_f.raw, id_f.value), (second_off, second[:4], 0x0010))
        self.assertEqual((len_f.offset, len_f.raw, len_f.value), (second_off + 4, b"\x05", 5))
        self.assertEqual((val_f.offset, val_f.raw, val_f.value),
                         (second_off + 5, b"AP", "41 50"))
        self.assertIn("声明 5 字节，实际仅收到 2 字节", val_f.note)
        assert_layout(self, r, body, base)

        # 2019 0104: serial + count=2; item1 complete; item2 ID 0x0002 len 4
        # with only one value byte.  The serial/count fields and item1 survive.
        base = 17
        first = item(0x0032, bytes.fromhex("16320A1E"))
        second = struct.pack(">I", 0x0002) + bytes([4]) + b"\xAA"
        body = body0104(0x0007, [first, second], count=2)
        r = decode("2019", MID_ACK, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
        second_off = base + 3 + len(first)
        d = r.diagnostics[0]
        self.assertEqual((d.start, d.end), (second_off + 5, second_off + 6))
        self.assertIn("0x0002", d.message)
        self.assertEqual([f.name for f in r.fields],
                         ["应答流水号", "应答参数个数", "参数项[1]", "参数项[2]（截断：值不完整）"])
        self.assertEqual(r.fields[2].value, [22, 50, 10, 30])
        p2 = r.fields[3]
        self.assertEqual((p2.offset, p2.length, p2.raw), (second_off, len(second), second))
        self.assertEqual([c.name for c in p2.children],
                         ["参数ID", "参数长度", "参数值（不完整）"])
        self.assertEqual(p2.children[2].raw, b"\xAA")
        self.assertEqual(p2.children[2].value, "AA")
        self.assertEqual(p2.children[2].offset, second_off + 5)
        assert_layout(self, r, body, base)

        # Value entirely missing: header (ID + len=4) present, zero value bytes.
        base = 12
        raw = struct.pack(">I", 0x0001) + bytes([4])
        body = body8103([raw], count=1)
        r = decode("2013", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRUNCATED])
        d = r.diagnostics[0]
        self.assertEqual((d.start, d.end), (base + 6, base + 6))
        self.assertIn("仅剩 0 字节", d.message)
        parent = r.fields[1]
        self.assertEqual((parent.offset, parent.length, parent.raw), (base + 1, 5, raw))
        val_f = parent.children[2]
        self.assertEqual((val_f.name, val_f.offset, val_f.raw, val_f.value),
                         ("参数值（不完整）", base + 6, b"", ""))
        self.assertEqual(val_f.length, 0)
        assert_layout(self, r, body, base)

    def test_declared_count_smaller_than_items_leaves_trailing_raw_partial(self):
        # 2019 8103 declares 1 but two complete items follow.
        base = 17
        first = item(0x0001, dword(60))
        extra = item(0x0010, b"extra")
        body = body8103([first, extra], count=1)
        r = decode("2019", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRAILING_BYTES])
        self.assertEqual(diag_codes(r, "error"), [])
        d = r.diagnostics[0]
        self.assertEqual(d.severity, "warning")
        self.assertEqual(d.start, base + 1 + len(first))
        self.assertEqual([f.name for f in r.fields],
                         ["参数总数", "参数项[1]", "未归属的尾部字节"])
        tail = r.fields[2]
        self.assertEqual((tail.offset, tail.length, tail.raw, tail.value),
                         (base + 1 + len(first), len(extra), extra, None))
        self.assertEqual([p.value for p in items_of(r)], [60])
        self.assertIn("10 字节", d.message)
        assert_layout(self, r, body, base)

        # 2013 0104 declares 0 parameters but a complete item follows.
        base = 12
        extra = item(0x0001, dword(5))
        body = body0104(0x0009, [extra], count=0)
        r = decode("2013", MID_ACK, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRAILING_BYTES])
        self.assertEqual(diag_codes(r, "error"), [])
        self.assertEqual([f.name for f in r.fields],
                         ["应答流水号", "应答参数个数", "未归属的尾部字节"])
        self.assertEqual([f.value for f in r.fields[:2]], [9, 0])
        tail = r.fields[2]
        self.assertEqual((tail.offset, tail.length, tail.raw, tail.value),
                         (base + 3, len(extra), extra, None))
        self.assertEqual(r.diagnostics[0].start, base + 3)
        self.assertEqual(items_of(r), [])
        assert_layout(self, r, body, base)

        # 2013 8103 count=2 with three complete items: only first two decoded.
        base = 12
        raws = [item(0x0001, dword(1)), item(0x0002, dword(2)), item(0x0003, dword(3))]
        body = body8103(raws, count=2)
        r = decode("2013", MID_SET, body, base_offset=base)
        self.assertEqual(r.status, "partial")
        self.assertEqual(diag_codes(r), [BODY_TRAILING_BYTES])
        self.assertEqual([p.value for p in items_of(r)], [1, 2])
        tail = r.fields[-1]
        self.assertEqual((tail.name, tail.raw, tail.offset),
                         ("未归属的尾部字节", raws[2], base + 1 + len(raws[0]) + len(raws[1])))
        assert_layout(self, r, body, base)


# --------------------------------------------------------------------------
# 1078 extension hook: only in jt1078-signal profile, only the seven IDs
# --------------------------------------------------------------------------
class Hook1078Tests(unittest.TestCase):
    def _signal_item(self, version: str, pid: int, value: bytes, fake, *, base: int = 5):
        raw = item(pid, value)
        body = body8103([raw])
        with patch(HOOK_TARGET, fake):
            r = decode(version, MID_SET, body, profile="jt1078-signal", base_offset=base)
        return r, body, raw

    def test_hook_returns_field_for_each_extension_id_under_signal_profile(self):
        self.assertEqual(EXTENSION_PARAM_IDS_1078, frozenset({
            0x0075, 0x0076, 0x0077, 0x0079, 0x007A, 0x007B, 0x007C}))
        for version in VERSIONS:
            for pid in sorted(EXTENSION_PARAM_IDS_1078):
                calls: list[tuple] = []
                returned: list[Field] = []

                def fake(param_id, value, cursor, offset):
                    calls.append((param_id, value, cursor, offset))
                    f = Field(name="1078扩展项", raw=b"\xDE\xAD",
                              value={"decoded": True, "tag": param_id},
                              offset=None, note="参考解码")
                    returned.append(f)
                    return f

                value = bytes.fromhex("01020304")
                base = 5
                r, body, raw = self._signal_item(version, pid, value, fake, base=base)
                with self.subTest(version=version, pid=f"0x{pid:04X}"):
                    item_off = base + 1
                    val_off = item_off + 5
                    # Hook called exactly once, with value bytes, live cursor
                    # and the value's frame offset.
                    self.assertEqual(len(calls), 1)
                    got_pid, got_val, got_cursor, got_offset = calls[0]
                    self.assertEqual(got_pid, pid)
                    self.assertEqual(got_val, value)
                    self.assertIsInstance(got_cursor, BodyCursor)
                    self.assertEqual(got_cursor.ctx.profile, "jt1078-signal")
                    self.assertEqual(got_offset, val_off)
                    # No generic "type unlisted" warning on successful hook.
                    self.assertEqual(r.status, "full")
                    self.assertEqual(r.diagnostics, [])
                    self.assertEqual(len(r.fields), 2)
                    parent = r.fields[1]
                    self.assertEqual(parent.name, "参数项[1]")
                    # Parent keeps the ORIGINAL raw bytes and length, not the
                    # hook Field's raw (b"\xDE\xAD", 2 bytes).
                    self.assertEqual(parent.raw, raw)
                    self.assertEqual(parent.length, len(raw))
                    self.assertEqual(parent.length, 9)
                    self.assertEqual(parent.raw, struct.pack(">I", pid) + b"\x04" + value)
                    # Hook Field adopted as the third child / value explanation.
                    self.assertEqual([c.name for c in parent.children],
                                     ["参数ID", "参数长度", "1078扩展项"])
                    self.assertIs(parent.children[2], returned[0])
                    hook_child = parent.children[2]
                    self.assertEqual(hook_child.raw, b"\xDE\xAD")
                    self.assertEqual(hook_child.length, 2)
                    self.assertEqual(hook_child.value, {"decoded": True, "tag": pid})
                    self.assertEqual(hook_child.note, "参考解码")
                    self.assertEqual(hook_child.offset, val_off)
                    self.assertEqual(parent.value, {"decoded": True, "tag": pid})
                    self.assertIn("1078", parent.note)
                    self.assertIn("参考", parent.note)
                    self.assertIn("原始 TLV 字节与长度不变", parent.note)
                    self.assertEqual(parent.children[0].value, pid)
                    self.assertEqual(parent.children[0].note, f"0x{pid:04X} 1078 报批稿扩展参数（参考）")
                    self.assertEqual(parent.children[1].value, 4)
                    assert_layout(self, r, body, base)

    def test_core_profile_never_calls_hook_and_never_interprets_1078_ids(self):
        for version in VERSIONS:
            base = 12 if version == "2013" else 17
            for pid in sorted(EXTENSION_PARAM_IDS_1078):
                calls: list[tuple] = []

                def fake(*args):
                    calls.append(args)
                    return Field(name="不应出现", raw=b"", value="不应出现", offset=0)

                value = bytes.fromhex("01020304")
                raw = item(pid, value)
                body = body8103([raw])
                with patch(HOOK_TARGET, fake):
                    r = decode(version, MID_SET, body, profile="core", base_offset=base)
                with self.subTest(version=version, pid=f"0x{pid:04X}"):
                    self.assertEqual(calls, [], "core profile must never call the 1078 hook")
                    self.assertEqual(r.status, "full")
                    self.assertEqual(diag_codes(r), [UNKNOWN_TLV])
                    self.assertEqual(diag_codes(r, "error"), [])
                    parent = items_of(r)[0]
                    self.assertEqual(parent.raw, raw)
                    self.assertEqual(parent.value, "01 02 03 04")
                    self.assertNotIsInstance(parent.value, (dict, list))
                    self.assertEqual([c.name for c in parent.children],
                                     ["参数ID", "参数长度", "参数值"])
                    self.assertNotIn("1078", parent.note)
                    self.assertNotIn("不应出现", json.dumps([f.to_dict() for f in r.fields]))
                    self.assertIn("类型未收录", parent.note)
                    self.assertIn("类型未收录", r.diagnostics[0].message)
                    self.assertIn("不计为帧损坏", r.diagnostics[0].message)
                    assert_layout(self, r, body, base)

    def test_hook_only_for_the_seven_ids_not_whole_0075_row(self):
        calls: list[tuple] = []

        def fake(*args):
            calls.append(args)
            return Field(name="1078扩展项", raw=b"", value="decoded", offset=0)

        base = 17
        # 0x0078 and 0x007D-0x007F share the blank row but are not 1078 IDs;
        # 0x0010 / 0x0001 are ordinary parameters.
        raws = [item(0x0078, b"\x01\x02"), item(0x007D, b"\x03"),
                item(0x007F, dword(9)), item(0x0010, b"apn"),
                item(0x0001, dword(60))]
        body = body8103(raws)
        with patch(HOOK_TARGET, fake):
            r = decode("2019", MID_SET, body, profile="jt1078-signal", base_offset=base)
        self.assertEqual(calls, [])
        self.assertEqual(r.status, "full")
        self.assertEqual(diag_codes(r), [UNKNOWN_TLV, UNKNOWN_TLV, UNKNOWN_TLV])
        parents = items_of(r)
        self.assertEqual([p.value for p in parents], ["01 02", "03", "00 00 00 09", "apn", 60])
        for parent in parents[:3]:
            self.assertEqual([c.name for c in parent.children],
                             ["参数ID", "参数长度", "参数值"])
            self.assertNotIn("1078", parent.note)
            self.assertIn("类型未收录", parent.note)
        self.assertEqual(child(parents[3], "参数值").note.split("；")[0], "STRING")
        self.assertEqual(child(parents[4], "参数值").note.split("；")[0], "DWORD")
        assert_layout(self, r, body, base)

    def test_hook_none_falls_back_to_generic_raw_preservation(self):
        for version in VERSIONS:
            base = 12 if version == "2013" else 17
            calls: list[tuple] = []

            def fake(param_id, value, cursor, offset):
                calls.append((param_id, value, cursor, offset))
                return None

            value = bytes.fromhex("AABBCC")
            r, body, raw = self._signal_item(version, 0x0079, value, fake, base=base)
            with self.subTest(version=version):
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0], 0x0079)
                self.assertEqual(calls[0][1], value)
                self.assertEqual(calls[0][3], base + 1 + 5)
                self.assertEqual(r.status, "full")
                self.assertEqual(diag_codes(r), [UNKNOWN_TLV])
                self.assertEqual(diag_codes(r, "error"), [])
                parent = items_of(r)[0]
                self.assertEqual(parent.raw, raw)
                self.assertEqual(parent.length, 8)
                self.assertEqual(parent.value, "AA BB CC")
                self.assertEqual([c.name for c in parent.children],
                                 ["参数ID", "参数长度", "参数值"])
                self.assertEqual(parent.children[2].value, "AA BB CC")
                self.assertEqual(parent.children[2].raw, value)
                self.assertNotIn("1078", parent.note)
                self.assertIn("类型未收录", parent.note)
                self.assertIn("不计为帧损坏", r.diagnostics[0].message)
                assert_layout(self, r, body, base)

    def test_hook_exception_or_non_field_return_falls_back_gracefully(self):
        def boom(*args):
            raise RuntimeError("synthetic hook failure")

        for version in VERSIONS:
            base = 12 if version == "2013" else 17
            value = b"\x01\x02"
            r, body, raw = self._signal_item(version, 0x007A, value, boom, base=base)
            with self.subTest(version=version, case="exception"):
                self.assertEqual(r.status, "full")
                self.assertEqual(diag_codes(r, "error"), [])
                codes = diag_codes(r)
                self.assertIn(OPAQUE_PAYLOAD, codes)
                self.assertIn(UNKNOWN_TLV, codes)
                d = r.diagnostics[0]
                self.assertEqual((d.code, d.severity, d.start, d.end),
                                 (OPAQUE_PAYLOAD, "warning", base + 6, base + 8))
                self.assertIn("RuntimeError", d.message)
                self.assertIn("回退为通用原始值", d.message)
                parent = items_of(r)[0]
                self.assertEqual(parent.raw, raw)
                self.assertEqual(parent.value, "01 02")
                self.assertEqual([c.name for c in parent.children],
                                 ["参数ID", "参数长度", "参数值"])
                assert_layout(self, r, body, base)

        # A non-Field return is rejected the same way.
        r, body, raw = self._signal_item("2019", 0x007B, b"\x01", lambda *a: {"bad": True}, base=17)
        self.assertEqual(r.status, "full")
        self.assertEqual(diag_codes(r, "error"), [])
        self.assertIn(OPAQUE_PAYLOAD, diag_codes(r))
        self.assertIn("非 Field", r.diagnostics[0].message)
        parent = items_of(r)[0]
        self.assertEqual(parent.value, "01")
        self.assertEqual([c.name for c in parent.children],
                         ["参数ID", "参数长度", "参数值"])
        assert_layout(self, r, body, 17)


if __name__ == "__main__":
    unittest.main()
