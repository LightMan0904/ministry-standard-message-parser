"""Body-schema tests for msgcheck.jt808.schemas.control.

Run from the project root:

    python -B -m unittest tests.test_schemas_control -v

All bodies are synthetic byte strings built in this file from the reference
tables; no real terminal data, company names or external files are used.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

if __package__ in (None, ""):  # allow direct execution with python -B tests/...
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from msgcheck.diagnostics import (
    BODY_FIELD_TOO_LONG, BODY_TRAILING_BYTES, BODY_TRUNCATED,
    CODE_DESCRIPTIONS, INVALID_ENCODING, OPAQUE_PAYLOAD, PENDING_CONFIRMATION,
    SOURCE_ERRATUM, UNKNOWN_ENUM,
)
from msgcheck.engine import DIRECTORY_ONLY_2019, decode_body_for
from msgcheck.jt808.schemas import REGISTRY, get_schema, register_many
from msgcheck.jt808.schemas._base import decode_schema
from msgcheck.jt808.schemas.control import (
    SCHEMAS, schema_map,
)
from msgcheck.readers import DecodeContext, decode_with
from msgcheck.report import BODY_FULL, BODY_PARTIAL

EXPECTED_2013 = {
    0x8300, 0x8400, 0x8401, 0x8500, 0x0500,
    0x8301, 0x0301, 0x8302, 0x0302, 0x8303, 0x0303, 0x8304,
}
EXPECTED_2019 = {0x8300, 0x8400, 0x8401, 0x8500, 0x0500}
OLD_EVENT_IDS = {0x8301, 0x0301, 0x8302, 0x0302, 0x8303, 0x0303, 0x8304}
SCHEMA_BY_KEY = schema_map()


def setUpModule():
    # The registry is wired by the package integrator.  Register only missing
    # keys so this file works both before and after package-level wiring and
    # never becomes a duplicate-registration error.
    pending = [item for item in SCHEMAS
               if (item.version, item.message_id) not in REGISTRY]
    register_many(pending)


def gbk(text: str) -> bytes:
    return text.encode("gbk")


def decode(version: str, message_id: int, body: bytes, *, base_offset: int = 0):
    return decode_schema(
        SCHEMA_BY_KEY[(version, message_id)], body, version=version,
        message_id=message_id, base_offset=base_offset,
    )


def names(result):
    return [f.name for f in result.fields]


def field(result, name: str):
    matches = [f for f in result.fields if f.name == name]
    if len(matches) != 1:
        raise AssertionError(
            f"expected exactly one field {name!r}, got {names(result)}"
        )
    return matches[0]


def errors(result):
    return [d for d in result.diagnostics if d.severity == "error"]


def warnings(result):
    return [d for d in result.diagnostics if d.severity == "warning"]


def diags_with(result, code: str):
    return [d for d in result.diagnostics if d.code == code]


def assert_partition(test: unittest.TestCase, result, body: bytes,
                     base_offset: int = 0):
    """Fields must be contiguous, non-overlapping, and cover every body byte."""
    joined = b"".join(f.raw for f in result.fields)
    test.assertEqual(joined, body, "字段 raw 必须按顺序完整覆盖消息体")
    pos = base_offset
    for f in result.fields:
        test.assertEqual(f.offset, pos, f"{f.name} 的绝对偏移")
        test.assertEqual(f.length, len(f.raw), f"{f.name} 的长度")
        pos += len(f.raw)
    test.assertEqual(pos, base_offset + len(body), "字段跨度总和")


def build_8401(setting: int, contacts):
    out = bytearray([setting, len(contacts)])
    for flag, phone, contact in contacts:
        phone_b = phone if isinstance(phone, bytes) else phone.encode("ascii")
        contact_b = contact if isinstance(contact, bytes) else gbk(contact)
        out += bytes([flag, len(phone_b)]) + phone_b
        out += bytes([len(contact_b)]) + contact_b
    return bytes(out)


def build_8500_2019(items):
    out = bytearray(len(items).to_bytes(2, "big"))
    for control_id, params in items:
        out += control_id.to_bytes(2, "big") + params
    return bytes(out)


def build_8301(setting: int, items):
    out = bytearray([setting, len(items)])
    for event_id, content in items:
        content_b = content if isinstance(content, bytes) else gbk(content)
        out += bytes([event_id, len(content_b)]) + content_b
    return bytes(out)


def build_8302(flag: int, question, answers):
    question_b = question if isinstance(question, bytes) else gbk(question)
    out = bytearray([flag, len(question_b)]) + question_b
    for answer_id, content in answers:
        content_b = content if isinstance(content, bytes) else gbk(content)
        out.append(answer_id)
        out += len(content_b).to_bytes(2, "big") + content_b
    return bytes(out)


def build_8303(setting: int, items):
    out = bytearray([setting, len(items)])
    for info_type, info_name in items:
        name_b = info_name if isinstance(info_name, bytes) else gbk(info_name)
        out.append(info_type)
        out += len(name_b).to_bytes(2, "big") + name_b
    return bytes(out)


def location_body(extra: bytes = b"") -> bytes:
    """Synthetic 0x0200-shaped body: 28 basic bytes plus optional TLV tail."""
    basic = (
        b"\x00\x00\x00\x01"          # alarm DWORD
        + b"\x00\x00\x00\x02"        # status DWORD
        + b"\x01\x02\x03\x04"        # latitude DWORD
        + b"\x05\x06\x07\x08"        # longitude DWORD
        + b"\x00\x10"                # altitude WORD
        + b"\x00\x20"                # speed WORD
        + b"\x01\x2C"                # direction WORD
        + b"\x26\x12\x26\x14\x35\x00"  # time BCD[6]
    )
    assert len(basic) == 28
    return basic + extra


# ==========================================================================
# Inventory & registration
# ==========================================================================

class RegistrationTests(unittest.TestCase):
    def test_exact_inventory_per_version(self):
        self.assertEqual(len(SCHEMAS), 17)
        self.assertEqual(len(SCHEMA_BY_KEY), 17)
        self.assertEqual({s.message_id for s in SCHEMAS if s.version == "2013"},
                         EXPECTED_2013)
        self.assertEqual({s.message_id for s in SCHEMAS if s.version == "2019"},
                         EXPECTED_2019)
        for item in SCHEMAS:
            self.assertIn(item.version, ("2013", "2019"))
            self.assertTrue(item.name)
            self.assertTrue(callable(item.decoder))
            self.assertIs(get_schema(item.version, item.message_id), item)
            self.assertIs(REGISTRY[(item.version, item.message_id)], item)

    def test_2019_old_event_ids_not_registered_and_engine_returns_none(self):
        self.assertEqual(set(DIRECTORY_ONLY_2019), OLD_EVENT_IDS)
        for message_id in sorted(OLD_EVENT_IDS):
            self.assertNotIn(("2019", message_id), SCHEMA_BY_KEY)
            self.assertIsNone(get_schema("2019", message_id))
            self.assertIn(("2013", message_id), SCHEMA_BY_KEY)
            self.assertIsNone(decode_body_for(
                message_id=message_id, schema_version="2019", body=b"\x00\x01\x02",
            ))
        # All seven have a 2013 decoder; minimum valid bodies below.
        valid_2013 = {
            0x8301: b"\x00",
            0x0301: b"\x07",
            0x8302: b"\x00\x00\x01\x00\x00",  # flag, qlen 0, one empty answer
            0x0302: b"\x00\x01\x02",
            0x8303: b"\x00\x00",
            0x0303: b"\x00\x00",
            0x8304: b"\x01\x00\x00",
        }
        for message_id, body in valid_2013.items():
            result = decode_body_for(
                message_id=message_id, schema_version="2013", body=body,
            )
            self.assertIsNotNone(result)
            self.assertEqual(result.status, BODY_FULL, f"0x{message_id:04X}")
            self.assertEqual(result.name, SCHEMA_BY_KEY[("2013", message_id)].name)

    def test_decode_with_direct_context_and_offsets(self):
        obj = SCHEMA_BY_KEY[("2013", 0x0302)]
        ctx = DecodeContext(version="2013", message_id=0x0302, base_offset=64)
        result = decode_with(obj.decoder, b"\x12\x34\x07", ctx, obj.name)
        self.assertEqual(result.name, "提问应答")
        self.assertEqual(result.status, BODY_FULL)
        self.assertEqual([f.offset for f in result.fields], [64, 66])
        self.assertEqual([f.value for f in result.fields], [0x1234, 7])
        assert_partition(self, result, b"\x12\x34\x07", base_offset=64)

    def test_overlong_code_is_canonical_and_re_reported_by_control(self):
        from msgcheck.jt808.schemas import control
        self.assertIn(BODY_FIELD_TOO_LONG, CODE_DESCRIPTIONS)
        self.assertEqual(control.BODY_FIELD_TOO_LONG, BODY_FIELD_TOO_LONG)


# ==========================================================================
# 0x8300 文本信息下发
# ==========================================================================

class Text8300Tests(unittest.TestCase):
    def test_2013_valid_flags_and_gbk(self):
        text = "注意行车安全，请减速慢行。"
        raw = gbk(text)
        body = bytes([0x2D]) + raw  # bit0 紧急, bit2 显示, bit3 TTS, bit5 CAN
        r = decode("2013", 0x8300, body)
        self.assertEqual((r.status, r.name), (BODY_FULL, "文本信息下发"))
        self.assertEqual(names(r), ["标志", "文本信息"])
        flag = field(r, "标志")
        self.assertEqual((flag.value, flag.raw, flag.offset), (0x2D, b"\x2D", 0))
        for piece in ("bit0=1：紧急", "bit2=1：终端显示器显示",
                      "bit3=1：终端 TTS 播读", "bit4=0：广告屏不显示",
                      "bit5=1：CAN 故障码信息"):
            self.assertIn(piece, flag.note)
        text_field = field(r, "文本信息")
        self.assertEqual((text_field.value, text_field.raw, text_field.offset),
                         (text, raw, 1))
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

    def test_2013_neutral_flags_and_base_offset(self):
        body = b"\x00" + gbk("测试文本")
        r = decode("2013", 0x8300, body, base_offset=24)
        self.assertEqual(r.status, BODY_FULL)
        self.assertIn("bit0=0：非紧急", field(r, "标志").note)
        self.assertIn("bit5=0：中心导航信息", field(r, "标志").note)
        self.assertEqual([f.offset for f in r.fields], [24, 25])
        self.assertEqual(field(r, "文本信息").value, "测试文本")
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body, base_offset=24)

    def test_2013_reserved_bits_warn_but_keep_value(self):
        body = bytes([0x42]) + b"abc"  # bit1 and bit6 reserved are set
        r = decode("2013", 0x8300, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(field(r, "标志").value, 0x42)
        self.assertEqual(field(r, "文本信息").value, "abc")
        self.assertEqual(len(warnings(r)), 1)
        self.assertEqual(errors(r), [])
        warning = warnings(r)[0]
        self.assertEqual(warning.code, UNKNOWN_ENUM)
        self.assertIn("bit1", warning.message)
        self.assertIn("bit6-7", warning.message)
        self.assertIn("bit1=保留（置1）", field(r, "标志").note)
        assert_partition(self, r, body)

    def test_2013_truncated_at_flag_or_missing_text(self):
        for body, expected in ((b"", []), (b"\x00", ["标志"])):
            r = decode("2013", 0x8300, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), expected)
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
            assert_partition(self, r, body)

    def test_2013_exact_1024_byte_text_is_full(self):
        text = "安" * 512
        raw = gbk(text)
        self.assertEqual(len(raw), 1024)
        body = b"\x00" + raw
        r = decode("2013", 0x8300, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(field(r, "文本信息").raw, raw)
        self.assertEqual(field(r, "文本信息").value, text)
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

    def test_2013_overlong_text_is_kept_whole_and_flagged_as_error(self):
        text = "安" * 512 + "A"
        raw = gbk(text)
        self.assertEqual(len(raw), 1025)
        body = b"\x00" + raw
        r = decode("2013", 0x8300, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        text_field = field(r, "文本信息")
        self.assertEqual(text_field.raw, raw)       # not truncated to 1024
        self.assertEqual(text_field.value, text)
        self.assertIn("1025", text_field.note)
        self.assertIn("1024", text_field.note)
        self.assertEqual([d.code for d in errors(r)], [BODY_FIELD_TOO_LONG])
        e = errors(r)[0]
        self.assertEqual((e.start, e.end), (1, 1026))
        self.assertIn("1024", e.message)
        assert_partition(self, r, body)

    def test_2013_invalid_gbk_is_reported_by_reader_and_raw_kept(self):
        body = b"\x00\xff\xff"
        r = decode("2013", 0x8300, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(len(r.fields), 2)
        self.assertIn("解码失败", r.fields[1].name)
        self.assertEqual(r.fields[1].raw, b"\xff\xff")
        self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
        self.assertEqual(warnings(r), [])
        assert_partition(self, r, body)

    def test_2019_valid_layout_differs_from_2013_on_same_bytes(self):
        text = "服务通知：请检查车辆状态"
        # raw&3 = 10 紧急; bit2 display; bit5 CAN; text type 1 = 通知
        body = bytes([0x26, 0x01]) + gbk(text)
        r = decode("2019", 0x8300, body)
        self.assertEqual((r.status, r.name), (BODY_FULL, "文本信息下发"))
        self.assertEqual(names(r), ["标志", "文本类型", "文本信息"])
        self.assertEqual([f.offset for f in r.fields], [0, 1, 2])
        self.assertEqual(field(r, "标志").value, 0x26)
        for piece in ("bit0-1=10：紧急", "bit2=1：终端显示器显示",
                      "bit5=1：CAN 故障码信息"):
            self.assertIn(piece, field(r, "标志").note)
        self.assertEqual(field(r, "文本类型").value, 1)
        self.assertIn("1：通知", field(r, "文本类型").note)
        self.assertEqual(field(r, "文本信息").value, text)
        self.assertEqual(field(r, "文本信息").raw, gbk(text))
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

        # Same bytes under 2013: byte 1 (0x01) is not a separate field; the
        # text starts there.  The 2013 flag 0x26 has reserved bit1 set.
        r13 = decode("2013", 0x8300, body)
        self.assertEqual(names(r13), ["标志", "文本信息"])
        self.assertEqual(field(r13, "文本信息").offset, 1)
        self.assertEqual(field(r13, "文本信息").value, "\x01" + text)
        self.assertEqual([d.code for d in warnings(r13)], [UNKNOWN_ENUM])
        assert_partition(self, r13, body)

    def test_2019_flag_table38_all_two_bit_kinds(self):
        for kind, label in ((0b01, "bit0-1=01：服务"),
                            (0b10, "bit0-1=10：紧急"),
                            (0b11, "bit0-1=11：通知")):
            body = bytes([kind, 0x02]) + b"X"
            r = decode("2019", 0x8300, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertIn(label, field(r, "标志").note)
            self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)
        # Defined secondary bits on top of 01 服务: display, TTS, CAN.
        body = bytes([0x2D, 0x02]) + b"Y"
        r = decode("2019", 0x8300, body)
        self.assertEqual(r.diagnostics, [])
        for piece in ("bit0-1=01：服务", "bit2=1：终端显示器显示",
                      "bit3=1：终端 TTS 播读", "bit4=0：未使用",
                      "bit5=1：CAN 故障码信息"):
            self.assertIn(piece, field(r, "标志").note)
        assert_partition(self, r, body)

    def test_2019_undefined_flag_bits_warn_but_keep_value(self):
        cases = (
            (0x00, "bit0-1=00：原文未定义", "bit0-1=00"),
            (0x15, "bit4=1：原文未定义（表38 为 —）", "bit4"),
            (0x41, "bit6-7=保留（置1）", "bit6-7"),
            (0x8B, "bit6-7=保留（置1）", "bit6-7"),  # kind 11 通知 + bit7
        )
        for flag, note_piece, issue in cases:
            body = bytes([flag, 0x02]) + b"Z"
            r = decode("2019", 0x8300, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(field(r, "标志").value, flag)
            self.assertIn(note_piece, field(r, "标志").note)
            self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
            self.assertIn(issue, warnings(r)[0].message)
            self.assertEqual(field(r, "文本信息").value, "Z")
            assert_partition(self, r, body)

    def test_2019_text_type_enum(self):
        for text_type, label in ((1, "1：通知"), (2, "2：服务")):
            body = bytes([0x01, text_type]) + b"X"
            r = decode("2019", 0x8300, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(field(r, "文本类型").value, text_type)
            self.assertIn(label, field(r, "文本类型").note)
            self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)
        for text_type in (0, 3, 255):
            body = bytes([0x01, text_type]) + b"X"
            r = decode("2019", 0x8300, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(field(r, "文本类型").value, text_type)
            self.assertIn("未知文本类型", field(r, "文本类型").note)
            self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
            self.assertIn("文本类型", warnings(r)[0].message)
            assert_partition(self, r, body)

    def test_2019_truncated_at_each_fixed_field_or_missing_text(self):
        for body, expected in ((b"", []), (b"\x00", ["标志"]),
                               (b"\x00\x01", ["标志", "文本类型"])):
            r = decode("2019", 0x8300, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), expected)
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
            assert_partition(self, r, body)

    def test_2019_text_length_boundary_and_overlong(self):
        raw = gbk("安" * 512)
        self.assertEqual(len(raw), 1024)
        exact = bytes([0x01, 0x02]) + raw
        r = decode("2019", 0x8300, exact)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.diagnostics, [])
        self.assertEqual(field(r, "文本信息").raw, raw)
        assert_partition(self, r, exact)

        raw2 = gbk("安" * 512 + "B")
        self.assertEqual(len(raw2), 1025)
        over = bytes([0x01, 0x02]) + raw2
        r = decode("2019", 0x8300, over)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(field(r, "文本信息").raw, raw2)
        self.assertEqual(field(r, "文本信息").value, "安" * 512 + "B")
        self.assertEqual([d.code for d in errors(r)], [BODY_FIELD_TOO_LONG])
        self.assertEqual((errors(r)[0].start, errors(r)[0].end), (2, 1027))
        assert_partition(self, r, over)


# ==========================================================================
# 0x8400 电话回拨 (both versions)
# ==========================================================================

class PhoneCallback8400Tests(unittest.TestCase):
    def test_both_versions_valid_flags_and_20_byte_limit(self):
        for version in ("2013", "2019"):
            for flag, label in ((0, "0：普通通话"), (1, "1：监听")):
                phone = "1234567890"
                body = bytes([flag]) + phone.encode("ascii")
                r = decode(version, 0x8400, body)
                self.assertEqual((r.status, r.name), (BODY_FULL, "电话回拨"))
                self.assertEqual(names(r), ["标志", "电话号码"])
                self.assertEqual(field(r, "标志").value, flag)
                self.assertIn(label, field(r, "标志").note)
                self.assertEqual(field(r, "电话号码").value, phone)
                self.assertEqual(field(r, "电话号码").offset, 1)
                self.assertEqual(r.diagnostics, [])
                assert_partition(self, r, body)
            phone20 = "12345678901234567890"
            body = b"\x00" + phone20.encode("ascii")
            self.assertEqual(len(body), 21)
            r = decode(version, 0x8400, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(len(field(r, "电话号码").raw), 20)
            self.assertEqual(field(r, "电话号码").value, phone20)
            self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)

    def test_both_versions_unknown_flag_is_warning_only(self):
        for version in ("2013", "2019"):
            body = b"\x02abc"
            r = decode(version, 0x8400, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(field(r, "标志").value, 2)
            self.assertIn("未知标志", field(r, "标志").note)
            self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
            self.assertEqual(errors(r), [])
            self.assertEqual(field(r, "电话号码").value, "abc")
            assert_partition(self, r, body)

    def test_both_versions_truncated(self):
        for version in ("2013", "2019"):
            r = decode(version, 0x8400, b"")
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), [])
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
            assert_partition(self, r, b"")
            body = b"\x00"
            r = decode(version, 0x8400, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), ["标志"])
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
            assert_partition(self, r, body)

    def test_both_versions_overlong_phone_kept_whole_as_error(self):
        phone21 = "123456789012345678901"
        body = b"\x00" + phone21.encode("ascii")
        for version in ("2013", "2019"):
            r = decode(version, 0x8400, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            pf = field(r, "电话号码")
            self.assertEqual(len(pf.raw), 21)
            self.assertEqual(pf.value, phone21)
            self.assertEqual([d.code for d in errors(r)], [BODY_FIELD_TOO_LONG])
            self.assertEqual((errors(r)[0].start, errors(r)[0].end), (1, 22))
            self.assertIn("20", errors(r)[0].message)
            self.assertIn("21", errors(r)[0].message)
            self.assertIn("未截断", pf.note)
            assert_partition(self, r, body)

    def test_both_versions_invalid_gbk_phone_is_strict_reader_error(self):
        body = b"\x00\xff"
        for version in ("2013", "2019"):
            r = decode(version, 0x8400, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            pf = r.fields[1]
            self.assertIn("解码失败", pf.name)
            self.assertEqual(pf.raw, b"\xff")
            self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
            assert_partition(self, r, body)


# ==========================================================================
# 0x8401 设置电话本 (both versions)
# ==========================================================================

class Phonebook8401Tests(unittest.TestCase):
    def test_both_versions_valid_multi_contact(self):
        contacts = [
            (1, "10010", "值班室"),
            (2, "12345678901234567890", "联系人甲"),
            (3, "0", ""),
        ]
        expected_names = ["设置类型", "联系人总数"]
        for index in (1, 2, 3):
            p = f"联系人项[{index}]"
            expected_names += [f"{p} 标志", f"{p} 号码长度", f"{p} 电话号码",
                               f"{p} 联系人长度", f"{p} 联系人"]
        body = build_8401(2, contacts)
        for version in ("2013", "2019"):
            r = decode(version, 0x8401, body)
            self.assertEqual((r.status, r.name), (BODY_FULL, "设置电话本"))
            self.assertEqual(names(r), expected_names)
            self.assertEqual(field(r, "设置类型").value, 2)
            self.assertIn("2：追加电话本", field(r, "设置类型").note)
            self.assertEqual(field(r, "联系人总数").value, 3)
            for index, (flag, phone, contact) in enumerate(contacts, 1):
                p = f"联系人项[{index}]"
                self.assertEqual(field(r, f"{p} 标志").value, flag)
                self.assertIn({1: "呼入", 2: "呼出", 3: "呼入/呼出"}[flag],
                              field(r, f"{p} 标志").note)
                self.assertEqual(field(r, f"{p} 号码长度").value, len(phone))
                self.assertEqual(field(r, f"{p} 电话号码").value, phone)
                self.assertEqual(field(r, f"{p} 联系人长度").value,
                                 len(gbk(contact)))
                self.assertEqual(field(r, f"{p} 联系人").value, contact)
            self.assertEqual(errors(r), [])
            self.assertEqual(warnings(r), [])
            if version == "2019":
                # Non-fatal erratum note for table 41's "n" wording.
                self.assertEqual([d.code for d in r.diagnostics],
                                 [SOURCE_ERRATUM])
                self.assertEqual(r.diagnostics[0].severity, "info")
            else:
                self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)

    def test_both_versions_minimal_delete_all(self):
        for version in ("2013", "2019"):
            body = b"\x00\x00"
            r = decode(version, 0x8401, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(names(r), ["设置类型", "联系人总数"])
            self.assertEqual([f.value for f in r.fields], [0, 0])
            self.assertIn("删除终端上所有存储的联系人",
                          field(r, "设置类型").note)
            self.assertEqual(errors(r), [])
            self.assertEqual(warnings(r), [])
            assert_partition(self, r, body)

    def test_both_versions_zero_length_phone_and_contact_are_allowed(self):
        body = build_8401(1, [(1, "", "")])
        self.assertEqual(len(body), 5)
        for version in ("2013", "2019"):
            r = decode(version, 0x8401, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(field(r, "联系人项[1] 号码长度").value, 0)
            self.assertEqual(field(r, "联系人项[1] 电话号码").raw, b"")
            self.assertEqual(field(r, "联系人项[1] 电话号码").value, "")
            self.assertEqual(field(r, "联系人项[1] 联系人长度").value, 0)
            self.assertEqual(field(r, "联系人项[1] 联系人").raw, b"")
            self.assertEqual(field(r, "联系人项[1] 联系人").value, "")
            self.assertEqual(errors(r), [])
            self.assertEqual(warnings(r), [])
            assert_partition(self, r, body)

    def test_both_versions_max_byte_lengths_255(self):
        phone = b"1" * 255
        contact_name = "联" * 127 + "A"
        name_bytes = gbk(contact_name)
        self.assertEqual(len(name_bytes), 255)
        body = (bytes([1, 1, 1, 255]) + phone + bytes([255]) + name_bytes)
        self.assertEqual(len(body), 515)
        for version in ("2013", "2019"):
            r = decode(version, 0x8401, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(len(field(r, "联系人项[1] 电话号码").raw), 255)
            self.assertEqual(field(r, "联系人项[1] 电话号码").value,
                             "1" * 255)
            self.assertEqual(field(r, "联系人项[1] 联系人长度").value, 255)
            self.assertEqual(len(field(r, "联系人项[1] 联系人").raw), 255)
            self.assertEqual(field(r, "联系人项[1] 联系人").value, contact_name)
            self.assertEqual(errors(r), [])
            self.assertEqual(warnings(r), [])
            assert_partition(self, r, body)

    def test_both_versions_unknown_enums_warn_and_continue(self):
        body = build_8401(9, [(0, "100", "甲"), (4, "200", "乙"),
                              (1, "300", "丙")])
        for version in ("2013", "2019"):
            r = decode(version, 0x8401, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(field(r, "设置类型").value, 9)
            self.assertIn("未知设置类型", field(r, "设置类型").note)
            self.assertEqual(field(r, "联系人项[1] 标志").value, 0)
            self.assertEqual(field(r, "联系人项[2] 标志").value, 4)
            self.assertIn("未知联系人标志", field(r, "联系人项[1] 标志").note)
            self.assertEqual(field(r, "联系人项[3] 标志").value, 1)
            self.assertIn("1：呼入", field(r, "联系人项[3] 标志").note)
            self.assertEqual(len(warnings(r)), 3)
            self.assertTrue(all(d.code == UNKNOWN_ENUM for d in warnings(r)))
            self.assertEqual(errors(r), [])
            # All three contacts were still parsed after the warnings.
            self.assertEqual(field(r, "联系人项[3] 联系人").value, "丙")
            self.assertEqual(field(r, "联系人总数").value, 3)
            assert_partition(self, r, body)

    def test_both_versions_unexpected_trailing_bytes(self):
        body = b"\x00\x00\xff\x01"
        for version in ("2013", "2019"):
            r = decode(version, 0x8401, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), ["设置类型", "联系人总数",
                                        "未归属的尾部字节"])
            self.assertEqual(r.fields[-1].raw, b"\xff\x01")
            self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
            self.assertEqual(errors(r), [])
            assert_partition(self, r, body)

    def test_both_versions_truncation_at_every_stage(self):
        cases = [
            b"",                          # setting type missing
            b"\x00",                      # total missing
            b"\x01\x01",                  # item flag missing
            b"\x01\x01\x01",              # phone length missing
            b"\x01\x01\x01\x03ab",        # phone declared 3, only 2 bytes
            b"\x01\x01\x01\x00",          # phone len 0, contact length missing
            b"\x01\x01\x01\x02ab\x03xy",  # contact declared 3, only 2 bytes
            # first item complete (flag 1, phone abc, empty contact), second missing
            b"\x01\x02" + bytes([1, 3]) + b"abc" + bytes([0]),
        ]
        for version in ("2013", "2019"):
            for body in cases:
                r = decode(version, 0x8401, body)
                self.assertEqual(r.status, BODY_PARTIAL, body.hex())
                self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED],
                                 body.hex())
                assert_partition(self, r, body)

    def test_both_versions_invalid_gbk_contact_keeps_raw_and_continues(self):
        item1 = bytes([1, 3]) + b"100" + bytes([2]) + b"\xff\xfe"
        item2 = bytes([2, 3]) + b"200" + bytes([4]) + gbk("值班")
        body = bytes([1, 2]) + item1 + item2
        for version in ("2013", "2019"):
            r = decode(version, 0x8401, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            failed = field(r, "联系人项[1] 联系人（解码失败，保留原始字节）")
            self.assertEqual(failed.raw, b"\xff\xfe")
            self.assertEqual(field(r, "联系人项[2] 联系人").value, "值班")
            self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
            assert_partition(self, r, body)

    def test_both_versions_invalid_gbk_phone_keeps_raw(self):
        contact = gbk("甲")
        body = (bytes([2, 1, 1, 2]) + b"\xff\xff"
                + bytes([len(contact)]) + contact)
        for version in ("2013", "2019"):
            r = decode(version, 0x8401, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            failed = field(r, "联系人项[1] 电话号码（解码失败，保留原始字节）")
            self.assertEqual(failed.raw, b"\xff\xff")
            self.assertEqual(field(r, "联系人项[1] 联系人").value, "甲")
            self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
            assert_partition(self, r, body)


# ==========================================================================
# 0x8500 车辆控制
# ==========================================================================

class Control8500_2013Tests(unittest.TestCase):
    def test_valid_unlock_and_lock(self):
        for raw, label in ((0, "bit0=0：车门解锁"), (1, "bit0=1：车门加锁")):
            body = bytes([raw])
            r = decode("2013", 0x8500, body)
            self.assertEqual((r.status, r.name), (BODY_FULL, "车辆控制"))
            self.assertEqual(names(r), ["控制标志"])
            self.assertEqual(field(r, "控制标志").value, raw)
            self.assertIn(label, field(r, "控制标志").note)
            self.assertIn("bit1-7=0（保留）", field(r, "控制标志").note)
            self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)

    def test_reserved_bits_warn_but_keep_raw(self):
        for raw in (0x02, 0x80, 0xFF):
            body = bytes([raw])
            r = decode("2013", 0x8500, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(field(r, "控制标志").value, raw)
            self.assertIn("保留位非零", field(r, "控制标志").note)
            self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
            self.assertEqual(errors(r), [])
            self.assertIn("车门加锁" if raw & 1 else "车门解锁",
                          field(r, "控制标志").note)
            assert_partition(self, r, body)

    def test_truncated_and_extra_bytes(self):
        r = decode("2013", 0x8500, b"")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), [])
        self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
        assert_partition(self, r, b"")

        body = b"\x01\x00"
        r = decode("2013", 0x8500, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["控制标志", "未归属的尾部字节"])
        self.assertEqual(r.fields[-1].raw, b"\x00")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        self.assertEqual(errors(r), [])
        assert_partition(self, r, body)


class Control8500_2019Tests(unittest.TestCase):
    def test_multi_control_items_full(self):
        items = [(0x0001, b"\x00"), (0x0001, b"\x01"), (0x0001, b"\x00")]
        body = build_8500_2019(items)  # 2 + 3*(2+1) = 11 bytes
        r = decode("2019", 0x8500, body)
        self.assertEqual((r.status, r.name), (BODY_FULL, "车辆控制"))
        self.assertEqual(names(r), [
            "控制类型数量",
            "控制类型[1] 控制类型 ID", "控制类型[1] 控制参数",
            "控制类型[2] 控制类型 ID", "控制类型[2] 控制参数",
            "控制类型[3] 控制类型 ID", "控制类型[3] 控制参数",
        ])
        self.assertEqual([f.value for f in r.fields], [3, 1, 0, 1, 1, 1, 0])
        self.assertIn("0x0001：车门", field(r, "控制类型[1] 控制类型 ID").note)
        self.assertIn("0：车门锁闭", field(r, "控制类型[1] 控制参数").note)
        self.assertIn("1：车门开启", field(r, "控制类型[2] 控制参数").note)
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

    def test_zero_control_types_full(self):
        body = b"\x00\x00"
        r = decode("2019", 0x8500, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(names(r), ["控制类型数量"])
        self.assertEqual(field(r, "控制类型数量").value, 0)
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

    def test_unknown_door_parameter_warns_and_next_item_still_decoded(self):
        body = build_8500_2019([(0x0001, b"\x02"), (0x0001, b"\x01")])
        r = decode("2019", 0x8500, body)
        self.assertEqual(r.status, BODY_FULL)
        p1 = field(r, "控制类型[1] 控制参数")
        self.assertEqual((p1.value, p1.raw), (2, b"\x02"))
        self.assertIn("未知车门参数", p1.note)
        self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
        self.assertEqual(errors(r), [])
        p2 = field(r, "控制类型[2] 控制参数")
        self.assertEqual((p2.value, p2.offset), (1, 7))
        self.assertIn("1：车门开启", p2.note)
        assert_partition(self, r, body)

    def test_truncated_at_count_id_or_parameter(self):
        cases = [
            b"",                              # count missing
            b"\x00",                          # count high byte only
            b"\x00\x01",                      # one count, no ID
            b"\x00\x01\x00",                  # ID high byte only
            b"\x00\x01\x00\x01",              # ID complete, parameter missing
            b"\x00\x02\x00\x01\x00",          # second item's ID missing
            b"\x00\x02\x00\x01\x00\x00",      # second item's ID high byte only
        ]
        for body in cases:
            r = decode("2019", 0x8500, body)
            self.assertEqual(r.status, BODY_PARTIAL, body.hex())
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED],
                             body.hex())
            assert_partition(self, r, body)

    def test_extra_bytes_after_declared_items_surface_as_trailing(self):
        body = build_8500_2019([(0x0001, b"\x00")]) + b"\xAA\xBB"
        r = decode("2019", 0x8500, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r)[-1], "未归属的尾部字节")
        self.assertEqual(r.fields[-1].raw, b"\xAA\xBB")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        self.assertEqual(errors(r), [])
        assert_partition(self, r, body)

    def test_reserved_control_id_stops_at_parameter_boundary_partial(self):
        tail = b"\x11\x22\x33\x44\x55"
        for control_id in (0x0002, 0x1234, 0x8000):
            body = build_8500_2019([(0x0001, b"\x01"),
                                    (control_id, tail)])
            r = decode("2019", 0x8500, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), [
                "控制类型数量",
                "控制类型[1] 控制类型 ID", "控制类型[1] 控制参数",
                "控制类型[2] 控制类型 ID",
                "预留控制类型的参数及后续项（原始字节）",
            ])
            id_field = field(r, "控制类型[2] 控制类型 ID")
            self.assertEqual(id_field.value, control_id)
            self.assertIn("标准修订预留", id_field.note)
            self.assertIn("未定义控制参数长度", id_field.note)
            raw_field = r.fields[-1]
            self.assertEqual(raw_field.raw, tail)   # all remaining bytes kept
            self.assertEqual(raw_field.offset, 2 + 3 + 2)
            self.assertEqual([d.code for d in warnings(r)],
                             [PENDING_CONFIRMATION])
            self.assertEqual(errors(r), [])
            message = warnings(r)[0].message
            self.assertIn(f"0x{control_id:04X}", message)
            self.assertIn("0x0002~0x8000", message)
            self.assertIn("不再猜测", message)
            # Only the one known BYTE parameter was consumed; no guessed
            # parameter field exists for the reserved item.
            self.assertEqual(len(r.fields), 5)
            assert_partition(self, r, body)

    def test_vendor_custom_id_keeps_parameters_raw_and_partial(self):
        for control_id in (0xF001, 0xF0FF, 0xFFFF):
            tail = b"\xDE\xAD\xBE\xEF\x00"
            body = build_8500_2019([(control_id, tail)])
            r = decode("2019", 0x8500, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), [
                "控制类型数量", "控制类型[1] 控制类型 ID",
                "厂家自定义控制参数（原始字节）",
            ])
            id_field = field(r, "控制类型[1] 控制类型 ID")
            self.assertEqual(id_field.value, control_id)
            self.assertIn("厂家自定义控制类型", id_field.note)
            raw_field = r.fields[-1]
            self.assertEqual(raw_field.raw, tail)
            self.assertEqual(raw_field.offset, 4)
            self.assertEqual([d.code for d in warnings(r)], [OPAQUE_PAYLOAD])
            self.assertEqual(errors(r), [])
            message = warnings(r)[0].message
            self.assertIn(f"0x{control_id:04X}", message)
            self.assertIn("0xF001~0xFFFF", message)
            self.assertIn("不猜测", message)
            assert_partition(self, r, body)

        # Vendor item first when count>1: later items cannot be separated
        # either, so everything after the vendor ID stays in one raw field.
        body = build_8500_2019([(0xF001, b"\x01\x02"),
                                (0xF002, b"\x03\x04")])
        r = decode("2019", 0x8500, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), [
            "控制类型数量", "控制类型[1] 控制类型 ID",
            "厂家自定义控制参数及后续项（原始字节）",
        ])
        self.assertEqual(r.fields[-1].raw,
                         b"\x01\x02\xF0\x02\x03\x04")
        self.assertEqual([d.code for d in warnings(r)], [OPAQUE_PAYLOAD])
        self.assertEqual(len(r.fields), 3)  # no invented second item
        assert_partition(self, r, body)

    def test_ids_outside_table43_are_unknown_partial(self):
        for control_id in (0x0000, 0x8001, 0xF000):
            tail = b"\x01\x02\x03"
            body = build_8500_2019([(control_id, tail)])
            r = decode("2019", 0x8500, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), [
                "控制类型数量", "控制类型[1] 控制类型 ID",
                "未定义控制类型的参数及后续项（原始字节）",
            ])
            id_field = field(r, "控制类型[1] 控制类型 ID")
            self.assertEqual(id_field.value, control_id)
            self.assertIn("标准未定义的控制类型", id_field.note)
            self.assertEqual(r.fields[-1].raw, tail)
            self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
            self.assertEqual(errors(r), [])
            self.assertIn("不在表43", warnings(r)[0].message)
            assert_partition(self, r, body)

    def test_same_bytes_have_different_meaning_in_2013_and_2019(self):
        # 00 01: 2013 = lock flag + one unexpected trailing byte (partial);
        #        2019 = count 1 followed by a missing ID (truncated error).
        r13 = decode("2013", 0x8500, b"\x00\x01")
        self.assertEqual(r13.status, BODY_PARTIAL)
        self.assertEqual(names(r13), ["控制标志", "未归属的尾部字节"])
        self.assertEqual([d.code for d in warnings(r13)], [BODY_TRAILING_BYTES])
        r19 = decode("2019", 0x8500, b"\x00\x01")
        self.assertEqual(r19.status, BODY_PARTIAL)
        self.assertEqual(names(r19), ["控制类型数量"])
        self.assertEqual(field(r19, "控制类型数量").value, 1)
        self.assertEqual([d.code for d in errors(r19)], [BODY_TRUNCATED])
        # 00 00: 2013 = unlock + trailing zero (partial);
        #        2019 = zero control types (full, no trailing bytes).
        r13b = decode("2013", 0x8500, b"\x00\x00")
        self.assertEqual(r13b.status, BODY_PARTIAL)
        self.assertEqual([d.code for d in warnings(r13b)], [BODY_TRAILING_BYTES])
        r19b = decode("2019", 0x8500, b"\x00\x00")
        self.assertEqual(r19b.status, BODY_FULL)
        self.assertEqual(names(r19b), ["控制类型数量"])
        self.assertEqual(r19b.diagnostics, [])


# ==========================================================================
# 0x0500 车辆控制应答 (both versions, nested position body preserved whole)
# ==========================================================================

class ControlAck0500Tests(unittest.TestCase):
    def test_both_versions_keep_full_position_body_with_tlv(self):
        extras = [
            b"",
            b"\x01\x04\x00\x00\x00\x05",
            (b"\x01\x04\x00\x00\x00\x05"
             + b"\xE0\x03\xAA\xBB\xCC"
             + b"\x25\x04\x00\x00\x00\x01"),
        ]
        for extra in extras:
            nested = location_body(extra)
            body = b"\x12\x34" + nested
            for version in ("2013", "2019"):
                r = decode(version, 0x0500, body)
                self.assertEqual((r.status, r.name),
                                 (BODY_FULL, "车辆控制应答"))
                self.assertEqual(names(r), ["应答流水号", "位置信息汇报消息体"])
                self.assertEqual(field(r, "应答流水号").value, 0x1234)
                loc = field(r, "位置信息汇报消息体")
                self.assertEqual(loc.raw, nested)
                self.assertEqual(loc.offset, 2)
                self.assertEqual(loc.length, len(nested))
                self.assertIn("完整位置体", loc.note)
                if extra:
                    self.assertIn(f"28 字节基本字段 + {len(extra)} 字节",
                                  loc.note)
                    self.assertIn("TLV", loc.note)
                else:
                    self.assertIn("28 字节基本字段", loc.note)
                self.assertEqual(r.diagnostics, [])
                assert_partition(self, r, body)

    def test_both_versions_28_byte_minimum_is_exact_boundary(self):
        nested = location_body()
        self.assertEqual(len(nested), 28)
        body = b"\x00\x01" + nested
        for version in ("2013", "2019"):
            r = decode(version, 0x0500, body)
            self.assertEqual(r.status, BODY_FULL)
            loc = field(r, "位置信息汇报消息体")
            self.assertEqual((len(loc.raw), loc.offset), (28, 2))
            self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)

    def test_both_versions_short_nested_body_is_truncated_not_silently_full(self):
        for n in (1, 10, 27):
            nested = b"\xAB" * n
            body = b"\x12\x34" + nested
            for version in ("2013", "2019"):
                r = decode(version, 0x0500, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(names(r), ["应答流水号",
                                            "错误后未继续解析的字节"])
                self.assertEqual(r.fields[0].value, 0x1234)
                self.assertEqual(r.fields[1].raw, nested)
                self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
                message = errors(r)[0].message
                self.assertIn("位置信息汇报消息体", message)
                self.assertIn("28", message)
                self.assertIn(str(n), message)
                assert_partition(self, r, body)

    def test_both_versions_missing_position_body_is_truncated(self):
        body = b"\x12\x34"
        for version in ("2013", "2019"):
            r = decode(version, 0x0500, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), ["应答流水号"])
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
            self.assertIn("位置信息汇报消息体", errors(r)[0].message)
            assert_partition(self, r, body)

    def test_both_versions_truncated_serial(self):
        for body, expected in ((b"", []), (b"\x12", ["错误后未继续解析的字节"])):
            for version in ("2013", "2019"):
                r = decode(version, 0x0500, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(names(r), expected)
                self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
                assert_partition(self, r, body)

    def test_position_body_tlv_is_not_mistaken_for_trailing_bytes(self):
        # Tail bytes are arbitrary TLV-ish bytes, yet 0x0500 has no field
        # after the complete position body; it must be full, not "trailing".
        extra = b"\x02\x02\x00\x01" + b"\x03\x06" + b"\x11\x22\x33\x44\x55\x66"
        nested = location_body(extra)
        body = b"\xAB\xCD" + nested
        for version in ("2013", "2019"):
            r = decode(version, 0x0500, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(len(r.fields), 2)
            self.assertEqual(r.fields[-1].raw, nested)
            self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)


# ==========================================================================
# 2013-only event / question / on-demand information family
# ==========================================================================

class EventReport0301Tests(unittest.TestCase):
    def test_valid_truncated_and_extra(self):
        body = b"\x07"
        r = decode("2013", 0x0301, body)
        self.assertEqual((r.status, r.name), (BODY_FULL, "事件报告"))
        self.assertEqual(names(r), ["事件ID"])
        self.assertEqual(field(r, "事件ID").value, 7)
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

        r = decode("2013", 0x0301, b"")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), [])
        self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
        assert_partition(self, r, b"")

        body = b"\x07\x01\x02"
        r = decode("2013", 0x0301, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["事件ID", "未归属的尾部字节"])
        self.assertEqual(r.fields[-1].raw, b"\x01\x02")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        assert_partition(self, r, body)


class QuestionAnswer0302Tests(unittest.TestCase):
    def test_valid_and_offsets(self):
        body = b"\x12\x34\x02"
        r = decode("2013", 0x0302, body, base_offset=8)
        self.assertEqual((r.status, r.name), (BODY_FULL, "提问应答"))
        self.assertEqual(names(r), ["应答流水号", "答案ID"])
        self.assertEqual([f.value for f in r.fields], [0x1234, 2])
        self.assertEqual([f.offset for f in r.fields], [8, 10])
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body, base_offset=8)

        r = decode("2013", 0x0302, b"\xff\xff\xff")
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual([f.value for f in r.fields], [0xFFFF, 255])

    def test_truncated_and_extra(self):
        for body in (b"", b"\x12", b"\x12\x34"):
            r = decode("2013", 0x0302, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
            assert_partition(self, r, body)
        body = b"\x12\x34\x02\x99"
        r = decode("2013", 0x0302, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["应答流水号", "答案ID", "未归属的尾部字节"])
        self.assertEqual(r.fields[-1].raw, b"\x99")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        assert_partition(self, r, body)


class OnDemandFlag0303Tests(unittest.TestCase):
    def test_valid_cancel_and_request(self):
        for flag, label in ((0, "0：取消"), (1, "1：点播")):
            body = bytes([0x02, flag])
            r = decode("2013", 0x0303, body)
            self.assertEqual((r.status, r.name), (BODY_FULL, "信息点播/取消"))
            self.assertEqual(names(r), ["信息类型", "点播/取消标志"])
            self.assertEqual([f.value for f in r.fields], [2, flag])
            self.assertIn(label, field(r, "点播/取消标志").note)
            self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)

    def test_unknown_flag_warns_and_keeps_value(self):
        for flag in (2, 255):
            body = bytes([1, flag])
            r = decode("2013", 0x0303, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(field(r, "点播/取消标志").value, flag)
            self.assertIn("未知标志", field(r, "点播/取消标志").note)
            self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
            self.assertEqual(errors(r), [])
            assert_partition(self, r, body)

    def test_truncated_and_extra(self):
        for body in (b"", b"\x01"):
            r = decode("2013", 0x0303, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
            assert_partition(self, r, body)
        body = b"\x01\x00\xAA"
        r = decode("2013", 0x0303, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["信息类型", "点播/取消标志",
                                    "未归属的尾部字节"])
        self.assertEqual(r.fields[-1].raw, b"\xAA")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        assert_partition(self, r, body)


class InfoService8304Tests(unittest.TestCase):
    def test_valid_gbk_and_zero_length_content(self):
        text = "今日路况：畅通"
        raw = gbk(text)
        body = bytes([0x02]) + len(raw).to_bytes(2, "big") + raw
        r = decode("2013", 0x8304, body)
        self.assertEqual((r.status, r.name), (BODY_FULL, "信息服务"))
        self.assertEqual(names(r), ["信息类型", "信息长度", "信息内容"])
        self.assertEqual(field(r, "信息类型").value, 2)
        self.assertEqual(field(r, "信息长度").value, len(raw))
        self.assertEqual(field(r, "信息内容").raw, raw)
        self.assertEqual(field(r, "信息内容").value, text)
        self.assertEqual(field(r, "信息内容").offset, 3)
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

        body = b"\x01\x00\x00"
        r = decode("2013", 0x8304, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(names(r), ["信息类型", "信息长度", "信息内容"])
        self.assertEqual(field(r, "信息内容").raw, b"")
        self.assertEqual(field(r, "信息内容").value, "")
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

    def test_truncated_at_each_stage(self):
        for body in (b"", b"\x01", b"\x01\x00", b"\x01\x00\x05abc"):
            r = decode("2013", 0x8304, body)
            self.assertEqual(r.status, BODY_PARTIAL, body.hex())
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED],
                             body.hex())
            assert_partition(self, r, body)

    def test_trailing_bytes_and_invalid_gbk(self):
        body = b"\x01\x00\x00\xAA"
        r = decode("2013", 0x8304, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["信息类型", "信息长度", "信息内容",
                                    "未归属的尾部字节"])
        self.assertEqual(r.fields[-1].raw, b"\xAA")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        assert_partition(self, r, body)

        body = b"\x01\x00\x02\xff\xfe"
        r = decode("2013", 0x8304, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn("解码失败", r.fields[2].name)
        self.assertEqual(r.fields[2].raw, b"\xff\xfe")
        self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
        assert_partition(self, r, body)


class Menu8303Tests(unittest.TestCase):
    def test_valid_multi_items_and_all_setting_types(self):
        body = build_8303(1, [(1, "新闻"), (2, "天气预报")])
        r = decode("2013", 0x8303, body)
        self.assertEqual((r.status, r.name),
                         (BODY_FULL, "信息点播菜单设置"))
        self.assertEqual(names(r), [
            "设置类型", "信息项总数",
            "信息项[1] 信息类型", "信息项[1] 信息名称长度",
            "信息项[1] 信息名称",
            "信息项[2] 信息类型", "信息项[2] 信息名称长度",
            "信息项[2] 信息名称",
        ])
        self.assertEqual(field(r, "设置类型").value, 1)
        self.assertIn("1：更新菜单", field(r, "设置类型").note)
        self.assertEqual(field(r, "信息项总数").value, 2)
        self.assertEqual(field(r, "信息项[1] 信息类型").value, 1)
        self.assertEqual(field(r, "信息项[1] 信息名称长度").value, 4)
        self.assertEqual(field(r, "信息项[1] 信息名称").value, "新闻")
        self.assertEqual(field(r, "信息项[2] 信息名称").value, "天气预报")
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

        for setting, label in ((0, "删除全部信息项"), (2, "追加菜单"),
                               (3, "修改菜单")):
            body0 = bytes([setting, 0])
            r0 = decode("2013", 0x8303, body0)
            self.assertEqual(r0.status, BODY_FULL)
            self.assertEqual(names(r0), ["设置类型", "信息项总数"])
            self.assertEqual([f.value for f in r0.fields], [setting, 0])
            self.assertIn(label, field(r0, "设置类型").note)
            self.assertEqual(r0.diagnostics, [])
            assert_partition(self, r0, body0)

    def test_unknown_setting_warns_and_still_parses_count_and_items(self):
        body = build_8303(9, [(3, "路况")])
        r = decode("2013", 0x8303, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(field(r, "设置类型").value, 9)
        self.assertIn("未知设置类型", field(r, "设置类型").note)
        self.assertEqual(field(r, "信息项[1] 信息名称").value, "路况")
        self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
        self.assertEqual(errors(r), [])
        assert_partition(self, r, body)

    def test_truncated_at_every_stage_and_trailing(self):
        cases = [
            b"",
            b"\x01",
            b"\x01\x01",                  # item type missing
            b"\x01\x01\x02",              # name length WORD missing
            b"\x01\x01\x02\x00",          # only one byte of name length
            b"\x01\x01\x02\x00\x03ab",    # name declared 3, only 2 bytes
            b"\x01\x02\x02\x00\x01A",     # first item complete, second missing
        ]
        for body in cases:
            r = decode("2013", 0x8303, body)
            self.assertEqual(r.status, BODY_PARTIAL, body.hex())
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED],
                             body.hex())
            assert_partition(self, r, body)

        body = build_8303(1, []) + b"\xAA"
        r = decode("2013", 0x8303, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["设置类型", "信息项总数",
                                    "未归属的尾部字节"])
        self.assertEqual(r.fields[-1].raw, b"\xAA")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        assert_partition(self, r, body)

    def test_invalid_gbk_name_keeps_raw_and_continues(self):
        second = gbk("路况")
        body = (bytes([1, 2, 1])
                + (2).to_bytes(2, "big") + b"\xff\xfe"
                + bytes([2]) + len(second).to_bytes(2, "big") + second)
        r = decode("2013", 0x8303, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn("解码失败", r.fields[4].name)
        self.assertEqual(r.fields[4].raw, b"\xff\xfe")
        self.assertEqual(field(r, "信息项[2] 信息名称").value, "路况")
        self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
        assert_partition(self, r, body)


class EventSet8301Tests(unittest.TestCase):
    def test_type1_update_items(self):
        body = build_8301(1, [(1, "车辆故障"), (2, "道路拥堵")])
        r = decode("2013", 0x8301, body)
        self.assertEqual((r.status, r.name), (BODY_FULL, "事件设置"))
        self.assertEqual(names(r), [
            "设置类型", "设置总数",
            "事件项[1] 事件ID", "事件项[1] 事件内容长度", "事件项[1] 事件内容",
            "事件项[2] 事件ID", "事件项[2] 事件内容长度", "事件项[2] 事件内容",
        ])
        self.assertEqual(field(r, "设置类型").value, 1)
        self.assertIn("1：更新事件", field(r, "设置类型").note)
        self.assertEqual(field(r, "设置总数").value, 2)
        self.assertEqual(field(r, "事件项[1] 事件ID").value, 1)
        self.assertEqual(field(r, "事件项[1] 事件内容长度").value,
                         len(gbk("车辆故障")))
        self.assertEqual(field(r, "事件项[1] 事件内容").value, "车辆故障")
        self.assertEqual(field(r, "事件项[2] 事件内容").value, "道路拥堵")
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

    def test_type2_and_type3_use_same_item_layout_and_allow_zero_count(self):
        for setting, label in ((2, "追加事件"), (3, "修改事件")):
            body = build_8301(setting, [(9, "测试事件")])
            r = decode("2013", 0x8301, body)
            self.assertEqual(r.status, BODY_FULL)
            self.assertIn(f"{setting}：{label}", field(r, "设置类型").note)
            self.assertEqual(field(r, "事件项[1] 事件ID").value, 9)
            self.assertEqual(field(r, "事件项[1] 事件内容").value, "测试事件")
            self.assertEqual(r.diagnostics, [])
            assert_partition(self, r, body)

            body0 = bytes([setting, 0])
            r0 = decode("2013", 0x8301, body0)
            self.assertEqual(r0.status, BODY_FULL)
            self.assertEqual(names(r0), ["设置类型", "设置总数"])
            self.assertEqual([f.value for f in r0.fields], [setting, 0])
            self.assertEqual(r0.diagnostics, [])
            assert_partition(self, r0, body0)

    def test_type4_deletes_by_event_id_only(self):
        body = bytes([4, 2, 1, 3])
        r = decode("2013", 0x8301, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(names(r), ["设置类型", "设置总数",
                                    "事件项[1] 事件ID", "事件项[2] 事件ID"])
        self.assertEqual([f.value for f in r.fields], [4, 2, 1, 3])
        self.assertIn("无需带事件内容", field(r, "设置类型").note)
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

        # If bytes that look like an event-content length follow the last ID,
        # they are NOT guessed as content fields: they surface as trailing raw.
        body = b"\x04\x01\x05\x00"
        r = decode("2013", 0x8301, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["设置类型", "设置总数",
                                    "事件项[1] 事件ID", "未归属的尾部字节"])
        self.assertEqual(field(r, "事件项[1] 事件ID").value, 5)
        self.assertEqual(r.fields[-1].raw, b"\x00")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        self.assertEqual(errors(r), [])
        assert_partition(self, r, body)

        # type 4 truncated: two IDs declared, only one present.
        body = b"\x04\x02\x01"
        r = decode("2013", 0x8301, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED])
        assert_partition(self, r, body)

    def test_type0_delete_all_carries_no_following_bytes(self):
        body = b"\x00"
        r = decode("2013", 0x8301, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(names(r), ["设置类型"])
        self.assertEqual(field(r, "设置类型").value, 0)
        self.assertIn("不带后继字节", field(r, "设置类型").note)
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

        # Per prose, any byte after type 0 is not part of that layout.
        body = b"\x00\x00"
        r = decode("2013", 0x8301, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["设置类型", "未归属的尾部字节"])
        self.assertEqual(r.fields[-1].raw, b"\x00")
        self.assertEqual([d.code for d in warnings(r)], [BODY_TRAILING_BYTES])
        self.assertEqual(errors(r), [])
        assert_partition(self, r, body)

    def test_unknown_setting_type_stops_partial_and_preserves_rest(self):
        for setting in (5, 255):
            rest = b"\x01\x02\x03\x04"
            body = bytes([setting]) + rest
            r = decode("2013", 0x8301, body)
            self.assertEqual(r.status, BODY_PARTIAL)
            self.assertEqual(names(r), ["设置类型",
                                        "未知设置类型后的原始字节"])
            self.assertEqual(field(r, "设置类型").value, setting)
            self.assertIn("未知设置类型", field(r, "设置类型").note)
            self.assertEqual(r.fields[-1].raw, rest)
            self.assertEqual(r.fields[-1].offset, 1)
            self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
            self.assertEqual(errors(r), [])
            assert_partition(self, r, body)
        # Unknown type with no tail still cannot be claimed as complete.
        r = decode("2013", 0x8301, b"\x05")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(names(r), ["设置类型"])
        self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
        assert_partition(self, r, b"\x05")

    def test_truncation_at_every_stage(self):
        cases = [
            b"",                          # setting type missing
            b"\x01",                      # total missing
            b"\x01\x01",                  # event ID missing
            b"\x01\x01\x02",              # content length missing
            b"\x01\x01\x02\x05ab",        # content declared 5, only 2 bytes
            b"\x01\x02" + bytes([1, 0]) ,  # first item complete, second missing
            b"\x04\x01",                  # type 4 ID missing
            b"\x04\x02\x01",              # type 4 second ID missing
        ]
        for body in cases:
            r = decode("2013", 0x8301, body)
            self.assertEqual(r.status, BODY_PARTIAL, body.hex())
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED],
                             body.hex())
            assert_partition(self, r, body)

    def test_invalid_gbk_event_content_keeps_raw_and_continues(self):
        body = (bytes([1, 2])
                + bytes([1, 2]) + b"\xff\xfe"
                + bytes([2, 4]) + gbk("正常"))
        r = decode("2013", 0x8301, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn("解码失败", r.fields[4].name)
        self.assertEqual(r.fields[4].raw, b"\xff\xfe")
        self.assertEqual(field(r, "事件项[2] 事件内容").value, "正常")
        self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
        assert_partition(self, r, body)


class Question8302Tests(unittest.TestCase):
    def test_valid_question_two_answers_and_flags(self):
        body = build_8302(0x19, "请选择需要的服务",
                          [(1, "路况信息"), (2, "天气预报")])
        r = decode("2013", 0x8302, body)
        self.assertEqual((r.status, r.name), (BODY_FULL, "提问下发"))
        self.assertEqual(names(r), [
            "标志", "问题内容长度", "问题",
            "候选答案[1] 答案ID", "候选答案[1] 答案内容长度",
            "候选答案[1] 答案内容",
            "候选答案[2] 答案ID", "候选答案[2] 答案内容长度",
            "候选答案[2] 答案内容",
        ])
        flag = field(r, "标志")
        self.assertEqual(flag.value, 0x19)
        for piece in ("bit0=1：紧急", "bit3=1：终端 TTS 播读",
                      "bit4=1：广告屏显示"):
            self.assertIn(piece, flag.note)
        self.assertEqual(field(r, "问题内容长度").value, len(gbk("请选择需要的服务")))
        self.assertEqual(field(r, "问题").value, "请选择需要的服务")
        self.assertEqual(field(r, "候选答案[1] 答案ID").value, 1)
        self.assertEqual(field(r, "候选答案[1] 答案内容长度").value, 8)
        self.assertEqual(field(r, "候选答案[1] 答案内容").value, "路况信息")
        self.assertEqual(field(r, "候选答案[2] 答案ID").value, 2)
        self.assertEqual(field(r, "候选答案[2] 答案内容").value, "天气预报")
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

    def test_zero_length_question_and_zero_length_answers_allowed(self):
        # flag 0, qlen 0, answer ID 7 with WORD length 0, answer ID 8 with 0.
        body = bytes([0x00, 0x00, 0x07, 0x00, 0x00, 0x08, 0x00, 0x00])
        r = decode("2013", 0x8302, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(names(r), [
            "标志", "问题内容长度", "问题",
            "候选答案[1] 答案ID", "候选答案[1] 答案内容长度",
            "候选答案[1] 答案内容",
            "候选答案[2] 答案ID", "候选答案[2] 答案内容长度",
            "候选答案[2] 答案内容",
        ])
        self.assertEqual(field(r, "问题").raw, b"")
        self.assertEqual(field(r, "问题").value, "")
        self.assertEqual(field(r, "候选答案[1] 答案内容").raw, b"")
        self.assertEqual(field(r, "候选答案[2] 答案内容").raw, b"")
        self.assertEqual(r.diagnostics, [])
        assert_partition(self, r, body)

    def test_reserved_flag_bits_warn_but_are_full(self):
        body = build_8302(0x02, "问", [(1, "答")])
        r = decode("2013", 0x8302, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(field(r, "标志").value, 0x02)
        self.assertIn("bit1=保留（置1）", field(r, "标志").note)
        self.assertEqual([d.code for d in warnings(r)], [UNKNOWN_ENUM])
        self.assertIn("bit1", warnings(r)[0].message)
        self.assertEqual(field(r, "候选答案[1] 答案内容").value, "答")
        assert_partition(self, r, body)

        body = build_8302(0xE4, "问", [(1, "答")])  # bit2, bits5-7 reserved
        r = decode("2013", 0x8302, body)
        self.assertEqual(r.status, BODY_FULL)
        note = field(r, "标志").note
        self.assertIn("bit2=保留（置1）", note)
        self.assertIn("bit5-7=保留（置1）", note)
        message = warnings(r)[0].message
        self.assertIn("bit2", message)
        self.assertIn("bit5-7", message)
        self.assertEqual(field(r, "候选答案[1] 答案内容").value, "答")
        assert_partition(self, r, body)

    def test_truncated_at_every_stage_including_missing_candidates(self):
        cases = [
            b"",                              # flag missing
            b"\x00",                          # question length missing
            b"\x00\x05ab",                    # declared question 5, 2 bytes
            bytes([0x00, 0x00]),              # no candidate answers at all
            bytes([0x00, 0x00, 0x01]),        # answer ID, length missing
            bytes([0x00, 0x00, 0x01, 0x00]),  # only high byte of WORD length
            bytes([0x00, 0x00, 0x01, 0x00, 0x03, 0x41]),  # answer content short
            # first answer complete, second has ID and short length
            bytes([0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00]),
        ]
        for body in cases:
            r = decode("2013", 0x8302, body)
            self.assertEqual(r.status, BODY_PARTIAL, body.hex())
            self.assertEqual([d.code for d in errors(r)], [BODY_TRUNCATED],
                             body.hex())
            assert_partition(self, r, body)

    def test_invalid_gbk_question_or_answer_keeps_raw_and_continues(self):
        # Invalid question bytes, then a valid candidate answer.
        body = (bytes([0x00, 0x02]) + b"\xff\xfe"
                + bytes([0x01, 0x00, 0x04]) + gbk("路况"))
        r = decode("2013", 0x8302, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn("解码失败", r.fields[2].name)
        self.assertEqual(r.fields[2].raw, b"\xff\xfe")
        self.assertEqual(field(r, "候选答案[1] 答案内容").value, "路况")
        self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
        assert_partition(self, r, body)

        # Invalid first answer content, then a valid second answer.
        body = build_8302(0x00, "问题", [(1, b"\xff\xfe"), (2, gbk("好"))])
        r = decode("2013", 0x8302, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn("解码失败", r.fields[5].name)
        self.assertEqual(r.fields[5].raw, b"\xff\xfe")
        self.assertEqual(field(r, "候选答案[2] 答案内容").value, "好")
        self.assertEqual([d.code for d in errors(r)], [INVALID_ENCODING])
        assert_partition(self, r, body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
