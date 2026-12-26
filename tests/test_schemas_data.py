"""Unit tests for the JT/T 808 data / passthrough / compression / RSA bodies.

Everything here is synthetic and generated in-memory: no capture files, no
real credentials, no vendor or brand names.  The tests exercise both
versions independently and end-to-end through the frame engine so that an
opaque payload or a warning can be shown not to fail the frame or change
the exit code.
"""
from __future__ import annotations

import gzip
import struct
import unittest

from msgcheck.diagnostics import (
    BODY_TRAILING_BYTES, BODY_TRUNCATED, INVALID_BCD, INVALID_ENCODING,
    OPAQUE_PAYLOAD, SOURCE_ERRATUM, UNKNOWN_ENUM,
)
from msgcheck.engine import decode_sources
from msgcheck.inputs import load_raw_bytes
from msgcheck.jt808.schemas import REGISTRY, register_many
from msgcheck.jt808.schemas import data
from msgcheck.jt808.schemas._base import Schema, decode_schema
from msgcheck.report import BODY_FULL, BODY_PARTIAL, INTEGRITY_PASS
from tests.builders import frame808


VERSIONS = ("2013", "2019")
TARGET_IDS = (
    0x8700, 0x0700, 0x8701, 0x0701, 0x0702, 0x8702,
    0x0705, 0x8900, 0x0900, 0x0901, 0x8A00, 0x0A00,
)
SCHEMA_MAP = data.schema_map()


def setUpModule():
    # Package-level wiring belongs to the lead.  Register only keys that are
    # still missing so this module works both before and after wiring and
    # never duplicates an existing registration.
    pending = [item for item in data.SCHEMAS
               if (item.version, item.message_id) not in REGISTRY]
    register_many(pending)


# ---------------------------------------------------------------- helpers
def bcd(digits: str) -> bytes:
    return bytes.fromhex(digits)


def decode(version: str, message_id: int, body: bytes, *, base_offset: int = 0):
    return decode_schema(
        SCHEMA_MAP[(version, message_id)], body,
        version=version, base_offset=base_offset,
    )


def codes(result):
    return [d.code for d in result.diagnostics]


def severities(result):
    return [d.severity for d in result.diagnostics]


def error_codes(result):
    return [d.code for d in result.diagnostics if d.severity == "error"]


def warning_codes(result):
    return [d.code for d in result.diagnostics if d.severity == "warning"]


def info_codes(result):
    return [d.code for d in result.diagnostics if d.severity == "info"]


def field_names(result):
    return [f.name for f in result.fields]


def field(result, name: str):
    for item in result.fields:
        if item.name == name:
            return item
    raise AssertionError(f"字段 {name!r} 不存在；实际 {field_names(result)}")


def child(field_obj, name: str):
    for item in field_obj.children:
        if item.name == name:
            return item
    raise AssertionError(
        f"子字段 {name!r} 不存在；实际 {[c.name for c in field_obj.children]}"
    )


def id_card_body(
    version: str, *, status: int = 0x01, result: int = 0x00,
    name: str = "测试驾驶员", cert: str = "CERT0000000000000001",
    issuer: str = "测试发证机构", valid: str = "20301231",
    id_no: str = "TESTID00000000000001", time_hex: str = "260102030405",
) -> bytes:
    """Build a synthetic 0x0702 body using only made-up values."""
    out = bytes([status]) + bcd(time_hex)
    if status == 0x01:
        out += bytes([result])
        if result == 0x00:
            name_raw = name.encode("gbk")
            cert_raw = cert.encode("gbk")
            issuer_raw = issuer.encode("gbk")
            id_raw = id_no.encode("gbk")
            assert len(cert_raw) <= 20 and len(id_raw) <= 20
            out += bytes([len(name_raw)]) + name_raw
            out += cert_raw.ljust(20, b"\x00")
            out += bytes([len(issuer_raw)]) + issuer_raw
            out += bcd(valid)
            if version == "2019":
                out += id_raw.ljust(20, b"\x00")
    return out


CAN_TIME = bcd("1234567890")
CAN_DATA_1 = bytes(range(1, 9))
CAN_DATA_2 = bytes.fromhex("A1A2A3A4A5A6A7A8")
CAN_DATA_3 = b"\x00" * 8
CAN_ID_1 = 0x01234567          # channel 0, standard, raw, ID 0x01234567
CAN_ID_2 = 0xEABCDEF0          # channel 1, extended, average, ID 0x0ABCDEF0
CAN_ID_3 = 0xA0000000          # channel 1, standard, average, ID 0


def can_item(can_id: int, payload: bytes) -> bytes:
    return struct.pack(">I", can_id) + payload


CAN_ITEM_1 = can_item(CAN_ID_1, CAN_DATA_1)
CAN_ITEM_2 = can_item(CAN_ID_2, CAN_DATA_2)
CAN_ITEM_3 = can_item(CAN_ID_3, CAN_DATA_3)


def can_body(count: int, *items: bytes) -> bytes:
    return struct.pack(">H", count) + CAN_TIME + b"".join(items)


def rsa_body(exponent: int, modulus: bytes) -> bytes:
    return struct.pack(">I", exponent) + modulus


RSA_E = 65537
RSA_N = bytes(range(128))      # synthetic 128-byte value, starts with 0x00 0x01


class DataCase(unittest.TestCase):
    def assertFullNoErrors(self, result):
        self.assertEqual(result.status, BODY_FULL,
                         f"{result.name}: {codes(result)}")
        self.assertEqual(error_codes(result), [])

    def assertPartialWithError(self, result, code: str):
        self.assertEqual(result.status, BODY_PARTIAL)
        self.assertEqual(error_codes(result), [code])

    def frame_report(self, version: str, message_id: int, body: bytes,
                     *, protocol: str = "auto"):
        wire = frame808(message_id, body, version=version)
        # Default to auto so 0x0705 also proves it is not misclassified as a
        # legacy heartbeat candidate; callers may pin protocol="jt808".
        return decode_sources([load_raw_bytes("synthetic", wire)],
                              protocol=protocol)

    def assertFrameOk(self, report, message_id: int):
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(len(report.frames), 1)
        frame = report.frames[0]
        self.assertEqual(frame.message_id, message_id)
        self.assertEqual(frame.integrity, INTEGRITY_PASS)
        self.assertEqual(frame.body_status, BODY_FULL)
        self.assertEqual([d for d in frame.diagnostics if d.severity == "error"], [])
        return frame


# --------------------------------------------------------------- registry
class SchemaExportTests(DataCase):
    def test_sc_chemas_exports_24_unique_entries_for_both_versions(self):
        self.assertEqual(len(data.SCHEMAS), 24)
        keys = [(s.version, s.message_id) for s in data.SCHEMAS]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(set(keys), {(v, mid) for v in VERSIONS for mid in TARGET_IDS})
        self.assertEqual(set(SCHEMA_MAP), set(keys))
        self.assertEqual(len(data.schema_map()), 24)

    def test_0704_is_not_owned_or_registered_here(self):
        ids = {s.message_id for s in data.SCHEMAS}
        self.assertNotIn(0x0704, ids)
        self.assertNotIn(("2013", 0x0704), SCHEMA_MAP)
        self.assertNotIn(("2019", 0x0704), SCHEMA_MAP)

    def test_entries_are_schemas_with_names_and_callables(self):
        for item in data.SCHEMAS:
            self.assertIsInstance(item, Schema)
            self.assertIn(item.version, VERSIONS)
            self.assertTrue(item.name)
            self.assertTrue(callable(item.decoder))
            self.assertIs(item, SCHEMA_MAP[(item.version, item.message_id)])
        # 0702 and 0705 really use independent version decoders.
        self.assertIsNot(
            SCHEMA_MAP[("2013", 0x0702)].decoder,
            SCHEMA_MAP[("2019", 0x0702)].decoder,
        )
        self.assertIsNot(
            SCHEMA_MAP[("2013", 0x0705)].decoder,
            SCHEMA_MAP[("2019", 0x0705)].decoder,
        )
        for item in data.SCHEMAS:
            res = decode_schema(item, b"", version=item.version)
            self.assertEqual(res.name, item.name)

    def test_expected_names(self):
        names = {
            0x8700: "行驶记录数据采集命令",
            0x0700: "行驶记录数据上传",
            0x8701: "行驶记录参数下传命令",
            0x0701: "电子运单上报",
            0x0702: "驾驶员身份信息采集上报",
            0x8702: "上报驾驶员身份信息请求",
            0x0705: "CAN总线数据上传",
            0x8900: "数据下行透传",
            0x0900: "数据上行透传",
            0x0901: "数据压缩上报",
            0x8A00: "平台RSA公钥",
            0x0A00: "终端RSA公钥",
        }
        for version in VERSIONS:
            for mid, expected in names.items():
                self.assertEqual(SCHEMA_MAP[(version, mid)].name, expected)


# -------------------------------------- 0x8700 / 0x0700 / 0x8701 (opaque)
class RecordCommandTests(DataCase):
    PAYLOAD = b"\x01\x02\x7E\x7D\xFF"

    def test_8700_nonempty_block_is_full_opaque_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x8700, b"\x05" + self.PAYLOAD)
                self.assertFullNoErrors(res)
                self.assertEqual(res.name, "行驶记录数据采集命令")
                self.assertEqual(field_names(res), ["命令字", "数据块"])
                cmd, block = res.fields
                self.assertEqual((cmd.value, cmd.raw, cmd.offset, cmd.length),
                                 (5, b"\x05", 0, 1))
                self.assertEqual(block.raw, self.PAYLOAD)
                self.assertIsNone(block.value)
                self.assertEqual((block.offset, block.length),
                                 (1, len(self.PAYLOAD)))
                self.assertIn("OPAQUE_PAYLOAD", block.note)
                self.assertIn("GB/T 19056", block.note)
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                self.assertEqual(severities(res), ["info"])
                self.assertEqual((res.diagnostics[0].start, res.diagnostics[0].end),
                                 (1, 1 + len(self.PAYLOAD)))

    def test_8700_empty_block_explicitly_allowed_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x8700, b"\x02")
                self.assertFullNoErrors(res)
                self.assertEqual(field_names(res), ["命令字", "数据块"])
                block = res.fields[1]
                self.assertEqual(block.raw, b"")
                self.assertEqual((block.offset, block.length), (1, 0))
                self.assertIn("空数据块", block.note)
                self.assertIn("可为空", block.note)
                self.assertIn("GB/T 19056", block.note)
                self.assertEqual(res.diagnostics, [])

    def test_0700_nonempty_block_is_full_opaque_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0700, b"\x12\x34\x05" + self.PAYLOAD)
                self.assertFullNoErrors(res)
                self.assertEqual(field_names(res), ["应答流水号", "命令字", "数据块"])
                serial, cmd, block = res.fields
                self.assertEqual((serial.value, serial.offset, serial.length),
                                 (0x1234, 0, 2))
                self.assertEqual((cmd.value, cmd.raw, cmd.offset), (5, b"\x05", 2))
                self.assertEqual(block.raw, self.PAYLOAD)
                self.assertEqual((block.offset, block.length),
                                 (3, len(self.PAYLOAD)))
                self.assertIn("OPAQUE_PAYLOAD", block.note)
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                self.assertEqual(severities(res), ["info"])
                self.assertEqual((res.diagnostics[0].start, res.diagnostics[0].end),
                                 (3, 3 + len(self.PAYLOAD)))

    def test_0700_empty_block_allowed_with_original_scope_note_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0700, b"\x12\x34\x05")
                self.assertFullNoErrors(res)
                self.assertEqual(field_names(res), ["应答流水号", "命令字", "数据块"])
                block = res.fields[2]
                self.assertEqual(block.raw, b"")
                self.assertEqual((block.offset, block.length), (3, 0))
                self.assertIn("空数据块", block.note)
                self.assertIn("未明写可为空", block.note)
                self.assertIn("GB/T 19056", block.note)
                self.assertIn("长度可为 0", block.note)
                self.assertEqual(res.diagnostics, [])

    def test_8701_nonempty_block_is_full_opaque_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x8701, b"\x03" + self.PAYLOAD)
                self.assertFullNoErrors(res)
                self.assertEqual(field_names(res), ["命令字", "数据块"])
                cmd, block = res.fields
                self.assertEqual((cmd.value, cmd.offset), (3, 0))
                self.assertEqual(block.raw, self.PAYLOAD)
                self.assertEqual(block.offset, 1)
                self.assertIn("OPAQUE_PAYLOAD", block.note)
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                self.assertEqual(severities(res), ["info"])

    def test_8701_empty_block_allowed_with_original_scope_note_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x8701, b"\x03")
                self.assertFullNoErrors(res)
                self.assertEqual(field_names(res), ["命令字", "数据块"])
                block = res.fields[1]
                self.assertEqual(block.raw, b"")
                self.assertEqual((block.offset, block.length), (1, 0))
                self.assertIn("空参数块", block.note)
                self.assertIn("未明写可为空", block.note)
                self.assertIn("GB/T 19056", block.note)
                self.assertIn("长度可为 0", block.note)
                self.assertEqual(res.diagnostics, [])

    def test_truncated_outer_headers_are_partial_errors_both_versions(self):
        cases = [
            (0x8700, b"", []),
            (0x8701, b"", []),
            (0x0700, b"", []),
            (0x0700, b"\x12", ["错误后未继续解析的字节"]),
            (0x0700, b"\x12\x34", ["应答流水号"]),
        ]
        for version in VERSIONS:
            for mid, body, expected_fields in cases:
                with self.subTest(version=version, mid=hex(mid), body=body.hex()):
                    res = decode(version, mid, body)
                    self.assertPartialWithError(res, BODY_TRUNCATED)
                    self.assertEqual([d.severity for d in res.diagnostics], ["error"])
                    self.assertEqual(field_names(res), expected_fields)

    def test_offsets_include_base_offset(self):
        res = decode("2019", 0x0700, b"\x12\x34\x05\xAA", base_offset=17)
        self.assertFullNoErrors(res)
        self.assertEqual([f.offset for f in res.fields], [17, 19, 20])
        self.assertEqual(res.diagnostics[0].start, 20)
        self.assertEqual(res.diagnostics[0].end, 21)


# ---------------------------------------------------------------- 0x0701
class ElectronicWaybillTests(DataCase):
    def test_normal_payload_is_full_opaque_both_versions(self):
        payload = b"\x01\x02\x7E\x7D\xFF\x00"
        body = struct.pack(">I", len(payload)) + payload
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0701, body)
                self.assertFullNoErrors(res)
                self.assertEqual(res.name, "电子运单上报")
                self.assertEqual(field_names(res), ["电子运单长度", "电子运单内容"])
                length, content = res.fields
                self.assertEqual((length.value, length.raw, length.offset), (6, struct.pack(">I", 6), 0))
                self.assertEqual(content.raw, payload)
                self.assertIsNone(content.value)
                self.assertEqual((content.offset, content.length), (4, 6))
                self.assertIn("OPAQUE_PAYLOAD", content.note)
                self.assertIn("不解析内部", content.note)
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                self.assertEqual(severities(res), ["info"])
                self.assertEqual((res.diagnostics[0].start, res.diagnostics[0].end), (4, 10))

    def test_declared_length_zero_is_empty_content_full_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0701, struct.pack(">I", 0))
                self.assertFullNoErrors(res)
                self.assertEqual(field_names(res), ["电子运单长度", "电子运单内容"])
                self.assertEqual(res.fields[0].value, 0)
                self.assertEqual(res.fields[1].raw, b"")
                self.assertEqual((res.fields[1].offset, res.fields[1].length), (4, 0))
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                self.assertEqual((res.diagnostics[0].start, res.diagnostics[0].end), (4, 4))

    def test_declared_longer_than_available_is_truncated_partial_both_versions(self):
        body = struct.pack(">I", 10) + b"abc"
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0701, body)
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(severities(res), ["error"])
                self.assertEqual(field_names(res),
                                 ["电子运单长度", "错误后未继续解析的字节"])
                self.assertEqual(res.fields[0].value, 10)
                self.assertEqual(res.fields[1].raw, b"abc")
                self.assertEqual(res.fields[1].offset, 4)
                self.assertIn("需要 10 字节，仅剩 3 字节", res.diagnostics[0].message)
                self.assertNotIn(OPAQUE_PAYLOAD, codes(res))

    def test_declared_shorter_than_available_leaves_trailing_raw_partial_both_versions(self):
        payload = b"abcde"
        body = struct.pack(">I", 3) + payload
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0701, body)
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                self.assertEqual(field_names(res),
                                 ["电子运单长度", "电子运单内容", "未归属的尾部字节"])
                self.assertEqual(res.fields[1].raw, b"abc")
                self.assertEqual(res.fields[2].raw, b"de")
                self.assertEqual(res.fields[2].offset, 7)
                self.assertIn(OPAQUE_PAYLOAD, codes(res))
                self.assertIn("不解析内部", res.fields[1].note)

    def test_truncated_length_prefix_is_partial_error(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0701, b"\x00\x01\x02")
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), ["错误后未继续解析的字节"])
                self.assertEqual(res.fields[0].raw, b"\x00\x01\x02")
                self.assertEqual(res.fields[0].offset, 0)

    def test_huge_declared_length_without_bytes_fails_fast(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0701, b"\xFF\xFF\xFF\xFF")
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), ["电子运单长度"])
                self.assertEqual(len(res.fields[0].raw), 4)


# ---------------------------------------------------------------- 0x8702
class DriverIdentityRequestTests(DataCase):
    def test_empty_body_full_no_fields_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x8702, b"")
                self.assertFullNoErrors(res)
                self.assertEqual(res.name, "上报驾驶员身份信息请求")
                self.assertEqual(res.fields, [])
                self.assertEqual(res.diagnostics, [])

    def test_extra_bytes_are_trailing_raw_partial_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x8702, b"\x00\x01")
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                self.assertEqual(field_names(res), ["未归属的尾部字节"])
                self.assertEqual(res.fields[0].raw, b"\x00\x01")
                self.assertEqual(res.fields[0].offset, 0)


# ---------------------------------------------------------------- 0x0702
class DriverIdentityTests(DataCase):
    FULL_2013 = [
        "状态", "时间", "IC卡读取结果", "驾驶员姓名长度", "驾驶员姓名",
        "从业资格证编码", "发证机构名称长度", "发证机构名称", "证件有效期",
    ]
    FULL_2019 = FULL_2013 + ["驾驶员身份证号"]

    def test_2013_success_full_layout_and_values(self):
        body = id_card_body("2013")
        self.assertEqual(len(body), 56)
        res = decode("2013", 0x0702, body)
        self.assertFullNoErrors(res)
        self.assertEqual(res.name, "驾驶员身份信息采集上报")
        self.assertEqual(field_names(res), self.FULL_2013)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual([f.offset for f in res.fields],
                         [0, 1, 7, 8, 9, 19, 39, 40, 52])
        values = [f.value for f in res.fields]
        self.assertEqual(values[:4], [1, "260102030405", 0, 10])
        self.assertEqual(values[4:6], ["测试驾驶员", "CERT0000000000000001"])
        self.assertEqual(values[6:], [12, "测试发证机构", "20301231"])
        # Fixed 20-byte certificate code keeps raw NUL padding; value trims it.
        self.assertEqual(res.fields[5].raw, b"CERT0000000000000001")
        self.assertEqual(res.fields[5].length, 20)
        self.assertNotIn("驾驶员身份证号", field_names(res))

    def test_2019_success_full_layout_and_values(self):
        body = id_card_body("2019")
        self.assertEqual(len(body), 76)
        res = decode("2019", 0x0702, body)
        self.assertFullNoErrors(res)
        self.assertEqual(field_names(res), self.FULL_2019)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual([f.offset for f in res.fields],
                         [0, 1, 7, 8, 9, 19, 39, 40, 52, 56])
        values = [f.value for f in res.fields]
        self.assertEqual(values[:4], [1, "260102030405", 0, 10])
        self.assertEqual(values[4:6], ["测试驾驶员", "CERT0000000000000001"])
        self.assertEqual(values[6:9], [12, "测试发证机构", "20301231"])
        self.assertEqual(values[9], "TESTID00000000000001")
        self.assertEqual(res.fields[9].raw, b"TESTID00000000000001")
        self.assertEqual(res.fields[9].length, 20)
        self.assertIn("2019 新增", res.fields[9].note)

    def test_padded_fixed_strings_are_trimmed_in_value_and_raw_kept(self):
        cert_raw = b"CERT1" + b"\x00" * 15
        id_raw = b"ID123" + b"\x00" * 15
        for version in VERSIONS:
            with self.subTest(version=version):
                body = id_card_body(version, cert="CERT1", id_no="ID123")
                res = decode(version, 0x0702, body)
                self.assertFullNoErrors(res)
                cert = field(res, "从业资格证编码")
                self.assertEqual(cert.value, "CERT1")
                self.assertEqual(cert.raw, cert_raw)
                self.assertEqual(cert.length, 20)
                if version == "2019":
                    id_f = field(res, "驾驶员身份证号")
                    self.assertEqual(id_f.value, "ID123")
                    self.assertEqual(id_f.raw, id_raw)
                    self.assertEqual(id_f.length, 20)

    def test_zero_length_name_and_issuer_are_allowed_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                body = id_card_body(version, name="", issuer="")
                res = decode(version, 0x0702, body)
                self.assertFullNoErrors(res)
                self.assertEqual(field(res, "驾驶员姓名长度").value, 0)
                self.assertEqual(field(res, "驾驶员姓名").raw, b"")
                self.assertEqual(field(res, "驾驶员姓名").value, "")
                self.assertEqual(field(res, "发证机构名称长度").value, 0)
                self.assertEqual(field(res, "发证机构名称").raw, b"")
                self.assertEqual(field(res, "发证机构名称").value, "")
                self.assertEqual(len(res.fields), 9 if version == "2013" else 10)
                self.assertEqual(error_codes(res), [])

    def test_2019_body_decoded_as_2013_is_partial_with_id_tail_raw(self):
        body = id_card_body("2019")
        id_raw = body[56:]
        self.assertEqual(len(id_raw), 20)
        res = decode("2013", 0x0702, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(error_codes(res), [])
        self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
        self.assertEqual(field_names(res), self.FULL_2013 + ["未归属的尾部字节"])
        tail = res.fields[-1]
        self.assertEqual(tail.raw, id_raw)
        self.assertEqual(tail.offset, 56)
        self.assertNotIn("驾驶员身份证号", field_names(res))

    def test_2013_body_decoded_as_2019_is_partial_truncated_id(self):
        body = id_card_body("2013")
        res = decode("2019", 0x0702, body)
        self.assertPartialWithError(res, BODY_TRUNCATED)
        self.assertEqual(field_names(res), self.FULL_2013)
        self.assertNotIn("驾驶员身份证号", field_names(res))
        self.assertIn("驾驶员身份证号", res.diagnostics[0].message)
        self.assertIn("需要 20 字节，仅剩 0 字节", res.diagnostics[0].message)
        self.assertEqual(res.fields[-1].offset, 52)

    def test_2019_id_truncated_by_one_is_partial_truncated(self):
        body = id_card_body("2019")[:-1]
        res = decode("2019", 0x0702, body)
        self.assertPartialWithError(res, BODY_TRUNCATED)
        self.assertEqual(field_names(res),
                         self.FULL_2013 + ["错误后未继续解析的字节"])
        self.assertEqual(res.fields[-1].raw, id_card_body("2019")[56:75])
        self.assertEqual(res.fields[-1].offset, 56)
        self.assertIn("驾驶员身份证号", res.diagnostics[0].message)

    def test_status_02_stops_after_time_both_versions(self):
        body = id_card_body("2019", status=0x02)
        self.assertEqual(len(body), 7)
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0702, body)
                self.assertFullNoErrors(res)
                self.assertEqual(field_names(res), ["状态", "时间"])
                self.assertEqual(res.fields[0].value, 2)
                self.assertEqual(res.fields[1].value, "260102030405")
                self.assertEqual(res.fields[1].raw, b"\x26\x01\x02\x03\x04\x05")
                self.assertEqual(res.diagnostics, [])
                self.assertEqual(error_codes(res), [])

    def test_status_02_with_extra_bytes_is_not_decoded_as_insert(self):
        extras = bytes([0x00]) + field_raw_for_rest()
        body = id_card_body("2019", status=0x02) + extras
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0702, body)
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                self.assertEqual(field_names(res),
                                 ["状态", "时间", "未归属的尾部字节"])
                tail = res.fields[-1]
                self.assertEqual(tail.raw, extras)
                self.assertEqual(tail.offset, 7)
                self.assertNotIn("IC卡读取结果", field_names(res))

    def test_status_02_missing_time_is_truncated_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0702, b"\x02")
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), ["状态"])
                self.assertIn("时间", res.diagnostics[0].message)

    def test_known_failure_results_01_to_04_stop_after_result_full(self):
        for version in VERSIONS:
            for result in (0x01, 0x02, 0x03, 0x04):
                with self.subTest(version=version, result=result):
                    res = decode(version, 0x0702,
                                 id_card_body(version, result=result))
                    self.assertFullNoErrors(res)
                    self.assertEqual(field_names(res),
                                     ["状态", "时间", "IC卡读取结果"])
                    self.assertEqual(res.fields[2].value, result)
                    self.assertEqual(res.diagnostics, [])

    def test_failure_result_with_extra_bytes_is_trailing_partial(self):
        extras = bytes([0x01]) + b"ignored-bytes"
        for version in VERSIONS:
            with self.subTest(version=version):
                body = id_card_body(version, result=0x03) + extras
                res = decode(version, 0x0702, body)
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                self.assertEqual(field_names(res),
                                 ["状态", "时间", "IC卡读取结果", "未归属的尾部字节"])
                self.assertEqual(res.fields[-1].raw, extras)
                self.assertEqual(res.fields[-1].offset, 8)

    def test_unknown_result_kept_with_warning_and_no_branch_guessed(self):
        for version in VERSIONS:
            with self.subTest(version=version, extra=False):
                body = id_card_body(version, result=0x7F)
                res = decode(version, 0x0702, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res), [UNKNOWN_ENUM])
                self.assertEqual(field_names(res),
                                 ["状态", "时间", "IC卡读取结果"])
                self.assertEqual(res.fields[2].value, 0x7F)
                self.assertIn("不在原文定义", res.fields[2].note)
            with self.subTest(version=version, extra=True):
                extras = b"\xAA\xBB"
                body = id_card_body(version, result=0x7F) + extras
                res = decode(version, 0x0702, body)
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res),
                                 [UNKNOWN_ENUM, BODY_TRAILING_BYTES])
                self.assertEqual(field_names(res),
                                 ["状态", "时间", "IC卡读取结果", "未归属的尾部字节"])
                self.assertEqual(res.fields[2].value, 0x7F)
                self.assertEqual(res.fields[-1].raw, extras)

    def test_unknown_status_kept_with_warning_and_no_branch_guessed(self):
        for version in VERSIONS:
            for status in (0x00, 0x03, 0xFF):
                with self.subTest(version=version, status=status, extra=False):
                    res = decode(version, 0x0702, bytes([status]))
                    self.assertEqual(res.status, BODY_FULL)
                    self.assertEqual(error_codes(res), [])
                    self.assertEqual(warning_codes(res), [UNKNOWN_ENUM])
                    self.assertEqual(field_names(res), ["状态"])
                    self.assertEqual(res.fields[0].value, status)
                    self.assertIn("不在原文定义", res.fields[0].note)
                with self.subTest(version=version, status=status, extra=True):
                    extras = bytes.fromhex("010203040506")
                    res = decode(version, 0x0702, bytes([status]) + extras)
                    self.assertEqual(res.status, BODY_PARTIAL)
                    self.assertEqual(error_codes(res), [])
                    self.assertEqual(warning_codes(res),
                                     [UNKNOWN_ENUM, BODY_TRAILING_BYTES])
                    self.assertEqual(field_names(res),
                                     ["状态", "未归属的尾部字节"])
                    self.assertEqual(res.fields[0].value, status)
                    self.assertEqual(res.fields[1].raw, extras)
                    self.assertEqual(res.fields[1].offset, 1)

    def test_result_00_requires_following_fields(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0702, id_card_body(version)[:8])
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res),
                                 ["状态", "时间", "IC卡读取结果"])
                self.assertEqual(res.fields[-1].value, 0)
                self.assertIn("驾驶员姓名长度", res.diagnostics[0].message)
            with self.subTest(version=version, missing_result=True):
                res = decode(version, 0x0702, id_card_body(version)[:7])
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), ["状态", "时间"])
                self.assertIn("IC卡读取结果", res.diagnostics[0].message)

    def test_truncated_name_keeps_remaining_bytes_raw(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                body = id_card_body(version)[:8] + b"\x08ab"
                res = decode(version, 0x0702, body)
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res),
                                 ["状态", "时间", "IC卡读取结果", "驾驶员姓名长度",
                                  "错误后未继续解析的字节"])
                self.assertEqual(res.fields[-1].raw, b"ab")
                self.assertEqual(res.fields[-1].offset, 9)
                self.assertIn("驾驶员姓名", res.diagnostics[0].message)

    def test_truncated_fixed_certificate_code_keeps_remaining_raw(self):
        cert_part = b"\x11" * 19
        body = id_card_body("2013")[:19] + cert_part
        res = decode("2013", 0x0702, body)
        self.assertPartialWithError(res, BODY_TRUNCATED)
        self.assertEqual(field_names(res),
                         ["状态", "时间", "IC卡读取结果", "驾驶员姓名长度",
                          "驾驶员姓名", "错误后未继续解析的字节"])
        self.assertEqual(res.fields[-1].raw, cert_part)
        self.assertEqual(res.fields[-1].offset, 19)
        self.assertIn("从业资格证编码", res.diagnostics[0].message)

    def test_invalid_bcd_time_is_partial_error(self):
        body = b"\x01" + bytes.fromhex("1A0203040506")
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0702, body)
                self.assertPartialWithError(res, INVALID_BCD)
                self.assertEqual(field_names(res), ["状态", "时间"])
                self.assertEqual(res.fields[1].value, "1A0203040506")
                self.assertEqual(res.fields[1].raw, bytes.fromhex("1A0203040506"))

    def test_invalid_gbk_name_records_nonfatal_error_and_continues(self):
        body = (
            b"\x01" + bcd("260102030405") + b"\x00" + bytes([2])
            + b"\xFF\xFF" + b"TESTCERT".ljust(20, b"\x00")
            + bytes([0]) + b"" + bcd("20301231")
            + b"TESTID".ljust(20, b"\x00")
        )
        res = decode("2019", 0x0702, body)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(error_codes(res), [INVALID_ENCODING])
        names = field_names(res)
        self.assertIn("驾驶员姓名（解码失败，保留原始字节）", names)
        failed = field(res, "驾驶员姓名（解码失败，保留原始字节）")
        self.assertEqual(failed.raw, b"\xFF\xFF")
        self.assertEqual(failed.value, "FF FF")
        # Reader keeps going because all later lengths are known.
        self.assertEqual(field(res, "从业资格证编码").value, "TESTCERT")
        self.assertEqual(field(res, "发证机构名称长度").value, 0)
        self.assertEqual(field(res, "证件有效期").value, "20301231")
        self.assertEqual(field(res, "驾驶员身份证号").value, "TESTID")

    def test_empty_body_is_truncated_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0702, b"")
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), [])

    def test_offsets_include_base_offset_for_2019(self):
        res = decode("2019", 0x0702, id_card_body("2019"), base_offset=17)
        self.assertFullNoErrors(res)
        self.assertEqual([f.offset for f in res.fields],
                         [17, 18, 24, 25, 26, 36, 56, 57, 69, 73])
        self.assertEqual(res.fields[-1].offset + res.fields[-1].length, 17 + 76)


def field_raw_for_rest() -> bytes:
    """Bytes that would look like a successful 0x01 continuation if guessed."""
    return bytes([0x00, 0x00, 0x00]) + b"X" * 24


# ---------------------------------------------------------------- 0x0705
class CanUploadTests(DataCase):
    ITEMS = (CAN_ITEM_1, CAN_ITEM_2, CAN_ITEM_3)

    def test_three_items_and_can_id_bitfields_both_versions(self):
        body = can_body(3, *self.ITEMS)
        self.assertEqual(len(body), 7 + 3 * 12)
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0705, body)
                self.assertFullNoErrors(res)
                self.assertEqual(res.name, "CAN总线数据上传")
                self.assertEqual(field_names(res),
                                 ["数据项个数", "CAN总线数据接收时间",
                                  "CAN总线数据项[1]", "CAN总线数据项[2]",
                                  "CAN总线数据项[3]"])
                self.assertEqual([f.offset for f in res.fields], [0, 2, 7, 19, 31])
                self.assertEqual(res.fields[0].value, 3)
                self.assertEqual(res.fields[0].raw, b"\x00\x03")
                self.assertEqual(res.fields[1].value, "1234567890")
                self.assertEqual(res.fields[1].raw, CAN_TIME)
                self.assertEqual(res.fields[1].length, 5)
                self.assertEqual(error_codes(res), [])

                expected_ids = [
                    ("0x01234567", "CAN1", "标准帧", "原始数据", "0x01234567"),
                    ("0xEABCDEF0", "CAN2", "扩展帧", "采集区间的平均值", "0x0ABCDEF0"),
                    ("0xA0000000", "CAN2", "标准帧", "采集区间的平均值", "0x00000000"),
                ]
                expected_data = [CAN_DATA_1, CAN_DATA_2, CAN_DATA_3]
                for index, (raw_item, exp_id, exp_data) in enumerate(
                        zip(self.ITEMS, expected_ids, expected_data), start=1):
                    item = res.fields[1 + index]
                    self.assertEqual(item.raw, raw_item)
                    self.assertEqual(item.offset, 7 + (index - 1) * 12)
                    self.assertEqual(item.length, 12)
                    self.assertEqual([c.name for c in item.children],
                                     ["CAN ID", "CAN DATA"])
                    id_field = child(item, "CAN ID")
                    self.assertEqual(id_field.raw, raw_item[:4])
                    self.assertEqual(id_field.value, exp_id[0])
                    self.assertEqual(id_field.offset, item.offset)
                    self.assertEqual(id_field.length, 4)
                    self.assertEqual([c.name for c in id_field.children],
                                     ["CAN通道号", "帧类型", "数据采集方式", "CAN总线ID"])
                    self.assertEqual([c.value for c in id_field.children],
                                     list(exp_id[1:]))
                    self.assertEqual([c.offset for c in id_field.children],
                                     [item.offset] * 4)
                    for bit_child in id_field.children:
                        self.assertEqual(bit_child.raw, b"")
                    data_field = child(item, "CAN DATA")
                    self.assertEqual(data_field.raw, exp_data)
                    self.assertEqual(data_field.offset, item.offset + 4)
                    self.assertEqual(data_field.length, 8)
                    self.assertIsNone(data_field.value)

                if version == "2013":
                    self.assertEqual(codes(res), [SOURCE_ERRATUM])
                    self.assertEqual(severities(res), ["warning"])
                    diag = res.diagnostics[0]
                    self.assertEqual((diag.start, diag.end), (7, len(body)))
                    self.assertIn("表78", diag.message)
                    self.assertIn("表69", diag.message)
                    self.assertIn("@7", diag.message)
                else:
                    # 2019 table 69 already says @7: no erratum warning.
                    self.assertEqual(res.diagnostics, [])

    def test_count_zero_is_warned_kept_full_when_only_time(self):
        body = can_body(0)
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0705, body)
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(error_codes(res), [])
                expected_warnings = ([UNKNOWN_ENUM, SOURCE_ERRATUM]
                                     if version == "2013" else [UNKNOWN_ENUM])
                self.assertEqual(warning_codes(res), expected_warnings)
                self.assertEqual(field_names(res),
                                 ["数据项个数", "CAN总线数据接收时间"])
                count_field = res.fields[0]
                self.assertEqual(count_field.value, 0)
                self.assertEqual(count_field.raw, b"\x00\x00")
                self.assertIn("实际为 0", count_field.note)
                self.assertIn(">0", count_field.note)

    def test_count_zero_with_extra_bytes_is_trailing_partial(self):
        extras = CAN_ITEM_1
        body = can_body(0) + extras
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0705, body)
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [])
                expected_warnings = ([UNKNOWN_ENUM, SOURCE_ERRATUM, BODY_TRAILING_BYTES]
                                     if version == "2013"
                                     else [UNKNOWN_ENUM, BODY_TRAILING_BYTES])
                self.assertEqual(warning_codes(res), expected_warnings)
                self.assertEqual(field_names(res),
                                 ["数据项个数", "CAN总线数据接收时间",
                                  "未归属的尾部字节"])
                self.assertEqual(res.fields[-1].raw, extras)
                self.assertEqual(res.fields[-1].offset, 7)

    def test_more_declared_items_than_complete_items_is_truncated_partial(self):
        # Count says 3; only 2 complete items plus 5 bytes of a third arrive.
        partial_third = CAN_DATA_1[:5]
        body = can_body(3, CAN_ITEM_1, CAN_ITEM_2) + partial_third
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0705, body)
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res),
                                 ["数据项个数", "CAN总线数据接收时间",
                                  "CAN总线数据项[1]", "CAN总线数据项[2]",
                                  "错误后未继续解析的字节"])
                self.assertEqual(res.fields[-1].raw, partial_third)
                self.assertEqual(res.fields[-1].offset, 31)
                self.assertIn("CAN总线数据项[3]", res.diagnostics[-1].message)
                self.assertIn("需要 12 字节，仅剩 5 字节",
                              res.diagnostics[-1].message)
                warnings = warning_codes(res)
                if version == "2013":
                    self.assertIn(SOURCE_ERRATUM, warnings)
                else:
                    self.assertNotIn(SOURCE_ERRATUM, warnings)
                self.assertEqual(res.fields[2].raw, CAN_ITEM_1)
                self.assertEqual(res.fields[3].raw, CAN_ITEM_2)

    def test_more_declared_items_at_exact_boundary_is_truncated_partial(self):
        body = can_body(3, CAN_ITEM_1, CAN_ITEM_2)
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0705, body)
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res),
                                 ["数据项个数", "CAN总线数据接收时间",
                                  "CAN总线数据项[1]", "CAN总线数据项[2]"])
                self.assertIn("CAN总线数据项[3]", res.diagnostics[-1].message)
                self.assertIn("需要 12 字节，仅剩 0 字节",
                              res.diagnostics[-1].message)

    def test_fewer_declared_items_than_bytes_leaves_trailing_partial(self):
        body = can_body(2, *self.ITEMS)
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0705, body)
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [])
                expected_warnings = ([SOURCE_ERRATUM, BODY_TRAILING_BYTES]
                                     if version == "2013"
                                     else [BODY_TRAILING_BYTES])
                self.assertEqual(warning_codes(res), expected_warnings)
                self.assertEqual(field_names(res),
                                 ["数据项个数", "CAN总线数据接收时间",
                                  "CAN总线数据项[1]", "CAN总线数据项[2]",
                                  "未归属的尾部字节"])
                self.assertEqual(res.fields[2].raw, CAN_ITEM_1)
                self.assertEqual(res.fields[3].raw, CAN_ITEM_2)
                self.assertEqual(res.fields[-1].raw, CAN_ITEM_3)
                self.assertEqual(res.fields[-1].offset, 31)

    def test_truncated_header_is_partial_error(self):
        cases = [
            (b"", []),
            (b"\x00", ["错误后未继续解析的字节"]),
            (b"\x00\x01", ["数据项个数"]),
            (b"\x00\x01\x12\x34",
             ["数据项个数", "错误后未继续解析的字节"]),
        ]
        for version in VERSIONS:
            for body, expected_fields in cases:
                with self.subTest(version=version, body=body.hex()):
                    res = decode(version, 0x0705, body)
                    self.assertPartialWithError(res, BODY_TRUNCATED)
                    self.assertEqual(field_names(res), expected_fields)
                    self.assertEqual(error_codes(res), [BODY_TRUNCATED])
                    if expected_fields and expected_fields[-1] == "错误后未继续解析的字节":
                        tail_len = 1 if body == b"\x00" else 2
                        self.assertEqual(res.fields[-1].raw, body[-tail_len:])

    def test_invalid_bcd_time_is_partial_error(self):
        body = b"\x00\x01" + bytes.fromhex("1A34567890")
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0705, body)
                self.assertPartialWithError(res, INVALID_BCD)
                self.assertEqual(field_names(res),
                                 ["数据项个数", "CAN总线数据接收时间"])
                self.assertEqual(res.fields[1].value, "1A34567890")

    def test_2019_no_erratum_and_2013_has_it_even_with_three_items(self):
        body = can_body(3, *self.ITEMS)
        res13 = decode("2013", 0x0705, body)
        res19 = decode("2019", 0x0705, body)
        self.assertIn(SOURCE_ERRATUM, codes(res13))
        self.assertNotIn(SOURCE_ERRATUM, codes(res19))
        self.assertEqual(warning_codes(res19), [])
        self.assertEqual(warning_codes(res13), [SOURCE_ERRATUM])
        for res in (res13, res19):
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(len(res.fields), 5)


# ------------------------------------------------------- 0x8900 / 0x0900
class PassthroughTests(DataCase):
    PAYLOAD = b"\x10\x20\x30\x7E\x7D\xFF"
    KNOWN = {
        0x00: "GNSS模块详细定位数据",
        0x41: "串口1透传",
        0x42: "串口2透传",
        0xF0: "用户自定义透传",
        0xFF: "用户自定义透传",
    }

    def test_known_non_ic_types_full_opaque_both_directions_and_versions(self):
        for version in VERSIONS:
            for mid in (0x8900, 0x0900):
                for type_value, label in self.KNOWN.items():
                    with self.subTest(version=version, mid=hex(mid), t=hex(type_value)):
                        res = decode(version, mid, bytes([type_value]) + self.PAYLOAD)
                        self.assertFullNoErrors(res)
                        self.assertEqual(res.name,
                                         "数据下行透传" if mid == 0x8900 else "数据上行透传")
                        self.assertEqual(field_names(res),
                                         ["透传消息类型", "透传消息内容"])
                        type_field, content = res.fields
                        self.assertEqual(type_field.value, type_value)
                        self.assertEqual(type_field.raw, bytes([type_value]))
                        self.assertIn(label, type_field.note)
                        self.assertIn("本消息类型", type_field.note)
                        self.assertEqual(content.raw, self.PAYLOAD)
                        self.assertIsNone(content.value)
                        self.assertEqual((content.offset, content.length),
                                         (1, len(self.PAYLOAD)))
                        self.assertIn("OPAQUE_PAYLOAD", content.note)
                        self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                        self.assertEqual(severities(res), ["info"])
                        self.assertIn(label, res.diagnostics[0].message)
                        self.assertIn("下行" if mid == 0x8900 else "上行",
                                      res.diagnostics[0].message)

    def test_unknown_types_warn_keep_raw_and_stay_full(self):
        for version in VERSIONS:
            for mid in (0x8900, 0x0900):
                for type_value in (0x01, 0x0A, 0x43, 0xEF):
                    with self.subTest(version=version, mid=hex(mid), t=hex(type_value)):
                        payload = b"\xCA\xFE\xBA\xBE"
                        res = decode(version, mid, bytes([type_value]) + payload)
                        self.assertEqual(res.status, BODY_FULL)
                        self.assertEqual(error_codes(res), [])
                        self.assertEqual(codes(res), [UNKNOWN_ENUM, OPAQUE_PAYLOAD])
                        self.assertEqual(severities(res), ["warning", "info"])
                        self.assertEqual(field_names(res),
                                         ["透传消息类型", "透传消息内容"])
                        self.assertEqual(res.fields[0].value, type_value)
                        self.assertEqual(res.fields[1].raw, payload)
                        self.assertIn("不在原文定义", res.fields[0].note)
                        self.assertIn("OPAQUE_PAYLOAD", res.fields[1].note)
                        self.assertIn(f"0x{type_value:02X}", res.diagnostics[0].message)
                        self.assertIn("未知类型", res.fields[1].note)

    def test_unknown_type_with_empty_content_keeps_warning_and_full(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x8900, b"\x01")
                self.assertEqual(res.status, BODY_FULL)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res), [UNKNOWN_ENUM])
                self.assertEqual(field_names(res),
                                 ["透传消息类型", "透传消息内容"])
                self.assertEqual(res.fields[1].raw, b"")
                self.assertEqual(codes(res), [UNKNOWN_ENUM, OPAQUE_PAYLOAD])

    def test_ic_card_uses_direction_specific_64_and_24_byte_norm(self):
        down_payload = b"\x55" * 24
        up_payload = b"\x66" * 64
        for version in VERSIONS:
            with self.subTest(version=version, mid="8900"):
                res = decode(version, 0x8900, b"\x0B" + down_payload)
                self.assertFullNoErrors(res)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res), [])
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                type_field, content = res.fields
                self.assertEqual(content.raw, down_payload)
                self.assertIn("64Byte", type_field.note)
                self.assertIn("24Byte", type_field.note)
                self.assertIn("下行", type_field.note)
                self.assertIn("对应规范长度 24 字节", type_field.note)
                self.assertIn("规范长度 24 字节", content.note)
                self.assertIn("实际内容 24 字节", content.note)
                self.assertIn("（一致）", content.note)
                self.assertNotIn("不一致", content.note)
            with self.subTest(version=version, mid="0900"):
                res = decode(version, 0x0900, b"\x0B" + up_payload)
                self.assertFullNoErrors(res)
                self.assertEqual(warning_codes(res), [])
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                type_field, content = res.fields
                self.assertEqual(content.raw, up_payload)
                self.assertIn("上行", type_field.note)
                self.assertIn("对应规范长度 64 字节", type_field.note)
                self.assertIn("规范长度 64 字节", content.note)
                self.assertIn("实际内容 64 字节", content.note)
                self.assertIn("（一致）", content.note)

    def test_ic_card_length_mismatch_is_only_a_note_not_error_or_warning(self):
        cases = [
            (0x8900, b"\x77" * 64, "下行", 24),
            (0x0900, b"\x88" * 24, "上行", 64),
        ]
        for version in VERSIONS:
            for mid, payload, direction, expected in cases:
                with self.subTest(version=version, mid=hex(mid)):
                    res = decode(version, mid, b"\x0B" + payload)
                    self.assertFullNoErrors(res)
                    self.assertEqual(warning_codes(res), [])
                    self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                    type_field, content = res.fields
                    self.assertEqual(content.raw, payload)
                    self.assertIn(direction, type_field.note)
                    self.assertIn(f"对应规范长度 {expected} 字节", type_field.note)
                    self.assertIn(f"规范长度 {expected} 字节", content.note)
                    self.assertIn(f"实际内容 {len(payload)} 字节", content.note)
                    self.assertIn("不一致，仅提示、不判错", content.note)
                    self.assertIn("不透明内容仍原样保留", content.note)

    def test_type_only_body_is_full_with_empty_content(self):
        for version in VERSIONS:
            for mid in (0x8900, 0x0900):
                with self.subTest(version=version, mid=hex(mid)):
                    res = decode(version, mid, b"\x41")
                    self.assertFullNoErrors(res)
                    self.assertEqual(warning_codes(res), [])
                    self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                    self.assertEqual(field_names(res),
                                     ["透传消息类型", "透传消息内容"])
                    self.assertEqual(res.fields[1].raw, b"")
                    self.assertEqual((res.fields[1].offset, res.fields[1].length),
                                     (1, 0))
                    self.assertEqual((res.diagnostics[0].start,
                                      res.diagnostics[0].end), (1, 1))

    def test_empty_body_is_truncated_partial(self):
        for version in VERSIONS:
            for mid in (0x8900, 0x0900):
                with self.subTest(version=version, mid=hex(mid)):
                    res = decode(version, mid, b"")
                    self.assertPartialWithError(res, BODY_TRUNCATED)
                    self.assertEqual(field_names(res), [])
                    self.assertIn("透传消息类型", res.diagnostics[0].message)


# ---------------------------------------------------------------- 0x0901
class CompressionTests(DataCase):
    RAW = b"synthetic gzip payload " * 6
    GZ = gzip.compress(RAW, mtime=0)
    NOT_GZIP = b"\x1f\x8b\x08\x00NOT-A-REAL-GZIP-STREAM"

    def test_gzip_bytes_are_full_and_never_decompressed_both_versions(self):
        body = struct.pack(">I", len(self.GZ)) + self.GZ
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0901, body)
                self.assertFullNoErrors(res)
                self.assertEqual(res.name, "数据压缩上报")
                self.assertEqual(field_names(res), ["压缩消息长度", "压缩消息体"])
                length, content = res.fields
                self.assertEqual(length.value, len(self.GZ))
                self.assertEqual(length.raw, struct.pack(">I", len(self.GZ)))
                self.assertEqual(length.offset, 0)
                self.assertEqual(content.raw, self.GZ)
                self.assertIsNone(content.value)
                self.assertEqual((content.offset, content.length),
                                 (4, len(self.GZ)))
                self.assertIn("OPAQUE_PAYLOAD", content.note)
                self.assertIn("GZIP", content.note)
                self.assertIn("不解压", content.note)
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                self.assertEqual(severities(res), ["info"])
                self.assertIn("未解压", res.diagnostics[0].message)
                self.assertEqual((res.diagnostics[0].start,
                                  res.diagnostics[0].end), (4, 4 + len(self.GZ)))

    def test_non_gzip_bytes_are_not_validated_or_decompressed(self):
        body = struct.pack(">I", len(self.NOT_GZIP)) + self.NOT_GZIP
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0901, body)
                self.assertFullNoErrors(res)
                self.assertEqual(res.fields[1].raw, self.NOT_GZIP)
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                self.assertEqual(warning_codes(res), [])

    def test_declared_zero_is_empty_content_full_both_versions(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0901, b"\x00\x00\x00\x00")
                self.assertFullNoErrors(res)
                self.assertEqual(field_names(res), ["压缩消息长度", "压缩消息体"])
                self.assertEqual(res.fields[0].value, 0)
                self.assertEqual(res.fields[1].raw, b"")
                self.assertEqual(codes(res), [OPAQUE_PAYLOAD])
                self.assertEqual(warning_codes(res), [])

    def test_declared_longer_than_available_is_truncated_partial_both_versions(self):
        payload = b"X" * 10
        body = struct.pack(">I", 11) + payload
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0901, body)
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(severities(res), ["error"])
                self.assertEqual(field_names(res),
                                 ["压缩消息长度", "错误后未继续解析的字节"])
                self.assertEqual(res.fields[0].value, 11)
                self.assertEqual(res.fields[1].raw, payload)
                self.assertEqual(res.fields[1].offset, 4)
                self.assertIn("需要 11 字节，仅剩 10 字节",
                              res.diagnostics[0].message)
                self.assertNotIn(OPAQUE_PAYLOAD, codes(res))

    def test_declared_shorter_than_available_leaves_trailing_raw_partial_both_versions(self):
        payload = b"0123456789AB"     # 12 synthetic bytes
        body = struct.pack(">I", 8) + payload
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0901, body)
                self.assertEqual(res.status, BODY_PARTIAL)
                self.assertEqual(error_codes(res), [])
                self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                self.assertEqual(field_names(res),
                                 ["压缩消息长度", "压缩消息体", "未归属的尾部字节"])
                self.assertEqual(res.fields[0].value, 8)
                self.assertEqual(res.fields[1].raw, payload[:8])
                self.assertEqual(res.fields[2].raw, payload[8:])
                self.assertEqual(res.fields[2].offset, 12)
                self.assertIn(OPAQUE_PAYLOAD, codes(res))
                self.assertIn("不解压", res.fields[1].note)

    def test_truncated_length_prefix_is_partial_error(self):
        for version in VERSIONS:
            for body, expected_fields in (
                (b"", []),
                (b"\x00", ["错误后未继续解析的字节"]),
                (b"\x00\x01\x02", ["错误后未继续解析的字节"]),
            ):
                with self.subTest(version=version, body=body.hex()):
                    res = decode(version, 0x0901, body)
                    self.assertPartialWithError(res, BODY_TRUNCATED)
                    self.assertEqual(field_names(res), expected_fields)
                    if expected_fields:
                        self.assertEqual(res.fields[0].raw, body)
                        self.assertEqual(res.fields[0].offset, 0)

    def test_huge_declared_length_without_bytes_fails_fast(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                res = decode(version, 0x0901, b"\xFF\xFF\xFF\xFF")
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), ["压缩消息长度"])


# ------------------------------------------------------- 0x8A00 / 0x0A00
class RsaPublicKeyTests(DataCase):
    def test_fixed_132_byte_body_full_both_ids_and_versions(self):
        body = rsa_body(RSA_E, RSA_N)
        self.assertEqual(len(body), 132)
        for version in VERSIONS:
            for mid, owner in ((0x8A00, "平台"), (0x0A00, "终端")):
                with self.subTest(version=version, mid=hex(mid)):
                    res = decode(version, mid, body)
                    self.assertFullNoErrors(res)
                    self.assertEqual(res.name,
                                     "平台RSA公钥" if mid == 0x8A00 else "终端RSA公钥")
                    self.assertEqual(field_names(res), ["e", "n"])
                    self.assertEqual(res.diagnostics, [])
                    e_field, n_field = res.fields
                    self.assertEqual(e_field.value, RSA_E)
                    self.assertEqual(e_field.raw, b"\x00\x01\x00\x01")
                    self.assertEqual((e_field.offset, e_field.length), (0, 4))
                    self.assertIn(owner, e_field.note)
                    self.assertEqual(n_field.raw, RSA_N)
                    self.assertEqual(n_field.length, 128)
                    self.assertEqual((n_field.offset, n_field.length), (4, 128))
                    self.assertEqual(n_field.value, "0x" + RSA_N.hex().upper())
                    self.assertEqual(len(n_field.value), 2 + 256)
                    self.assertTrue(n_field.value.startswith("0x0001"))
                    self.assertTrue(n_field.value.endswith("7F"))
                    self.assertIn(owner, n_field.note)
                    self.assertIn("128", n_field.note)

    def test_leading_zero_bytes_of_n_are_preserved(self):
        n_raw = b"\x00\x00" + bytes(range(126))
        body = rsa_body(0, n_raw)
        for mid in (0x8A00, 0x0A00):
            with self.subTest(mid=hex(mid)):
                res = decode("2019", mid, body)
                self.assertFullNoErrors(res)
                self.assertEqual(res.fields[0].value, 0)
                self.assertEqual(res.fields[1].raw, n_raw)
                self.assertEqual(res.fields[1].value, "0x" + n_raw.hex().upper())
                self.assertTrue(res.fields[1].value.startswith("0x00000001"))
                self.assertEqual(res.diagnostics, [])

    def test_short_modulus_is_truncated_partial_with_remaining_raw(self):
        short_n = b"\x11" * 127
        body = struct.pack(">I", RSA_E) + short_n
        for version in VERSIONS:
            for mid in (0x8A00, 0x0A00):
                with self.subTest(version=version, mid=hex(mid)):
                    res = decode(version, mid, body)
                    self.assertPartialWithError(res, BODY_TRUNCATED)
                    self.assertEqual(severities(res), ["error"])
                    self.assertEqual(field_names(res),
                                     ["e", "错误后未继续解析的字节"])
                    self.assertEqual(res.fields[0].value, RSA_E)
                    self.assertEqual(res.fields[1].raw, short_n)
                    self.assertEqual(res.fields[1].offset, 4)
                    self.assertIn("n 需要 128 字节，仅剩 127 字节",
                                  res.diagnostics[0].message)
                    self.assertIn("128", res.diagnostics[0].message)

    def test_missing_modulus_or_short_e_is_truncated_partial(self):
        for version in VERSIONS:
            with self.subTest(version=version, body="e-only"):
                res = decode(version, 0x8A00, struct.pack(">I", RSA_E))
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), ["e"])
                self.assertIn("n 需要 128 字节，仅剩 0 字节",
                              res.diagnostics[0].message)
            with self.subTest(version=version, body="short-e"):
                res = decode(version, 0x0A00, b"\x00\x01")
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), ["错误后未继续解析的字节"])
                self.assertEqual(res.fields[0].raw, b"\x00\x01")
                self.assertIn("e 需要 4 字节，仅剩 2 字节",
                              res.diagnostics[0].message)
            with self.subTest(version=version, body="empty"):
                res = decode(version, 0x8A00, b"")
                self.assertPartialWithError(res, BODY_TRUNCATED)
                self.assertEqual(field_names(res), [])

    def test_extra_byte_after_fixed_body_is_trailing_partial(self):
        extra = bytes.fromhex("AA")
        body = rsa_body(RSA_E, RSA_N) + extra
        for version in VERSIONS:
            for mid in (0x8A00, 0x0A00):
                with self.subTest(version=version, mid=hex(mid)):
                    res = decode(version, mid, body)
                    self.assertEqual(res.status, BODY_PARTIAL)
                    self.assertEqual(error_codes(res), [])
                    self.assertEqual(warning_codes(res), [BODY_TRAILING_BYTES])
                    self.assertEqual(field_names(res), ["e", "n", "未归属的尾部字节"])
                    self.assertEqual(res.fields[2].raw, extra)
                    self.assertEqual(res.fields[2].offset, 132)
                    self.assertEqual(res.fields[1].value,
                                     "0x" + RSA_N.hex().upper())


# --------------------------------------------------------- end-to-end
class EndToEndFrameTests(DataCase):
    def test_opaque_full_payloads_exit_zero_both_versions(self):
        payload = b"\x01\x02\x7E\x7D\xFF" * 3
        gz_payload = b"\x1f\x8b\x08\x00\x7e\x7dNOT-A-REAL-GZIP"
        rsa = rsa_body(RSA_E, RSA_N)
        cases = [
            (0x8700, b"\x05" + payload, True),
            (0x0700, b"\x12\x34\x05" + payload, True),
            (0x8701, b"\x05" + payload, True),
            (0x0701, struct.pack(">I", len(payload)) + payload, True),
            (0x0901, struct.pack(">I", len(gz_payload)) + gz_payload, True),
            (0x8900, b"\x41" + payload, True),
            (0x0900, b"\x00" + payload, True),
            (0x8A00, rsa, False),
            (0x0A00, rsa, False),
        ]
        for version in VERSIONS:
            for mid, body, expect_opaque in cases:
                with self.subTest(version=version, mid=hex(mid)):
                    report = self.frame_report(version, mid, body)
                    frame = self.assertFrameOk(report, mid)
                    self.assertEqual(report.counts()["body_full"], 1)
                    if expect_opaque:
                        self.assertTrue(frame.has_code(OPAQUE_PAYLOAD),
                                        [d.code for d in frame.diagnostics])
                        self.assertFalse(frame.has_code(UNKNOWN_ENUM))
                    else:
                        self.assertFalse(frame.has_code(OPAQUE_PAYLOAD))
        # Payload bytes, including escaped 7E/7D, arrive unchanged in the field.
        report = self.frame_report("2019", 0x0701,
                                   struct.pack(">I", len(payload)) + payload)
        frame = self.assertFrameOk(report, 0x0701)
        self.assertEqual(field(frame, "电子运单内容").raw, payload)
        self.assertEqual(field(frame, "电子运单内容").offset, 17 + 4)
        report = self.frame_report("2019", 0x0901,
                                   struct.pack(">I", len(gz_payload)) + gz_payload)
        frame = self.assertFrameOk(report, 0x0901)
        self.assertEqual(field(frame, "压缩消息体").raw, gz_payload)

    def test_empty_gbt19056_blocks_exit_zero_both_versions(self):
        cases = [
            (0x8700, b"\x02", "空数据块"),
            (0x0700, b"\x12\x34\x05", "空数据块"),
            (0x8701, b"\x03", "空参数块"),
        ]
        for version in VERSIONS:
            for mid, body, note_word in cases:
                with self.subTest(version=version, mid=hex(mid)):
                    report = self.frame_report(version, mid, body)
                    frame = self.assertFrameOk(report, mid)
                    self.assertFalse(frame.has_code(OPAQUE_PAYLOAD))
                    self.assertFalse(frame.has_code(UNKNOWN_ENUM))
                    data_block = frame.fields[-1]
                    self.assertEqual(data_block.name, "数据块")
                    self.assertEqual(data_block.raw, b"")
                    self.assertEqual(data_block.length, 0)
                    self.assertIn(note_word, data_block.note)
                    if version == "2019":
                        self.assertEqual(frame.fields[-1].offset, 17 + (
                            1 if mid != 0x0700 else 3))
                    else:
                        self.assertEqual(frame.fields[-1].offset, 12 + (
                            1 if mid != 0x0700 else 3))

    def test_passthrough_unknown_type_warns_but_exits_zero_both_versions(self):
        for version in VERSIONS:
            for mid in (0x8900, 0x0900):
                with self.subTest(version=version, mid=hex(mid)):
                    payload = b"\xDE\xAD\xBE\xEF"
                    report = self.frame_report(version, mid, b"\x01" + payload)
                    frame = self.assertFrameOk(report, mid)
                    self.assertTrue(frame.has_code(UNKNOWN_ENUM))
                    self.assertTrue(frame.has_code(OPAQUE_PAYLOAD))
                    self.assertEqual(frame.fields[-1].raw, payload)

    def test_0705_2013_erratum_warning_exits_zero_and_2019_is_clean(self):
        body = can_body(3, CAN_ITEM_1, CAN_ITEM_2, CAN_ITEM_3)
        r13 = self.frame_report("2013", 0x0705, body)
        f13 = self.assertFrameOk(r13, 0x0705)
        self.assertTrue(f13.has_code(SOURCE_ERRATUM))
        self.assertEqual([d.code for d in f13.diagnostics if d.layer == "body"],
                         [SOURCE_ERRATUM])
        r19 = self.frame_report("2019", 0x0705, body)
        f19 = self.assertFrameOk(r19, 0x0705)
        self.assertFalse(f19.has_code(SOURCE_ERRATUM))
        self.assertEqual(f19.diagnostics, [])
        for frame, base in ((f13, 12), (f19, 17)):
            items = [f for f in frame.fields if f.name.startswith("CAN总线数据项[")]
            self.assertEqual(len(items), 3)
            self.assertEqual([f.offset for f in items],
                             [base + 7, base + 19, base + 31])
            self.assertEqual(child(items[1], "CAN ID").value, "0xEABCDEF0")
            self.assertEqual([c.value for c in
                              child(items[1], "CAN ID").children],
                             ["CAN2", "扩展帧", "采集区间的平均值", "0x0ABCDEF0"])
            self.assertEqual(child(items[1], "CAN DATA").raw, CAN_DATA_2)

    def test_0702_version_difference_end_to_end(self):
        body13 = id_card_body("2013")
        body19 = id_card_body("2019")
        # 2013 frame + 2013 body: full, no ID field, offsets after 12-byte header.
        r13 = self.frame_report("2013", 0x0702, body13)
        f13 = self.assertFrameOk(r13, 0x0702)
        names13 = [f.name for f in f13.fields]
        self.assertIn("证件有效期", names13)
        self.assertNotIn("驾驶员身份证号", names13)
        id_field = f13.fields[-1]
        self.assertEqual((id_field.name, id_field.offset), ("证件有效期", 12 + 52))
        # 2019 frame + 2019 body: full, ID field present.
        r19 = self.frame_report("2019", 0x0702, body19)
        f19 = self.assertFrameOk(r19, 0x0702)
        names19 = [f.name for f in f19.fields]
        self.assertEqual(names19[-2:], ["证件有效期", "驾驶员身份证号"])
        id_f = field(f19, "驾驶员身份证号")
        self.assertEqual((id_f.offset, id_f.length), (17 + 56, 20))
        self.assertEqual(id_f.value, "TESTID00000000000001")
        self.assertEqual(id_f.raw, body19[56:])
        self.assertEqual(f19.fields[-1].offset + f19.fields[-1].length, 17 + 76)
        # 2019 body under a 2013 frame: warning-only trailing, exit 3, partial.
        cross13 = self.frame_report("2013", 0x0702, body19)
        self.assertEqual(cross13.exit_code, 3)
        cf = cross13.frames[0]
        self.assertEqual(cf.integrity, INTEGRITY_PASS)
        self.assertEqual(cf.body_status, BODY_PARTIAL)
        self.assertEqual(error_codes(cf), [])
        self.assertTrue(cf.has_code(BODY_TRAILING_BYTES))
        self.assertNotIn("驾驶员身份证号", [f.name for f in cf.fields])
        self.assertEqual(cf.fields[-1].raw, body19[56:])
        # 2013 body under a 2019 frame: missing ID bytes -> BODY_TRUNCATED
        # error, so the report exits 1 (hard); warning-only partials exit 3.
        cross19 = self.frame_report("2019", 0x0702, body13)
        self.assertEqual(cross19.exit_code, 1)
        cf = cross19.frames[0]
        self.assertEqual(cf.integrity, INTEGRITY_PASS)
        self.assertEqual(cf.body_status, BODY_PARTIAL)
        self.assertEqual(error_codes(cf), [BODY_TRUNCATED])
        self.assertNotIn("驾驶员身份证号", [f.name for f in cf.fields])

    def test_0702_status_02_and_unknown_status_exit_zero_in_2019(self):
        # Status 0x02 ends after time in both versions; 2019 must not demand ID.
        report = self.frame_report("2019", 0x0702, id_card_body("2019", status=0x02))
        frame = self.assertFrameOk(report, 0x0702)
        self.assertNotIn("驾驶员身份证号", [f.name for f in frame.fields])
        # Unknown status alone is a warning, not a partial body.
        report = self.frame_report("2019", 0x0702, b"\x03")
        frame = self.assertFrameOk(report, 0x0702)
        self.assertTrue(frame.has_code(UNKNOWN_ENUM))
        self.assertEqual([f.name for f in frame.fields if (f.offset or 0) >= 17],
                         ["状态"])
        # Unknown status plus bytes is partial and exit 3, raw preserved.
        report = self.frame_report("2019", 0x0702, b"\x03\xAA\xBB")
        self.assertEqual(report.exit_code, 3)
        frame = report.frames[0]
        self.assertEqual(frame.integrity, INTEGRITY_PASS)
        self.assertEqual(frame.body_status, BODY_PARTIAL)
        self.assertEqual(error_codes(frame), [])
        self.assertTrue(frame.has_code(UNKNOWN_ENUM))
        self.assertTrue(frame.has_code(BODY_TRAILING_BYTES))
        self.assertEqual(frame.fields[-1].raw, b"\xAA\xBB")

    def test_waybill_and_compression_declared_length_errors_exit_one(self):
        payload = b"abc"
        body = struct.pack(">I", 10) + payload
        for version in VERSIONS:
            for mid in (0x0701, 0x0901):
                with self.subTest(version=version, mid=hex(mid)):
                    report = self.frame_report(version, mid, body)
                    # Reader BODY_TRUNCATED is an error-severity diagnostic:
                    # frame integrity still passes, report exit is the hard 1.
                    self.assertEqual(report.exit_code, 1)
                    frame = report.frames[0]
                    self.assertEqual(frame.integrity, INTEGRITY_PASS)
                    self.assertEqual(frame.body_status, BODY_PARTIAL)
                    self.assertEqual(error_codes(frame), [BODY_TRUNCATED])
                    self.assertFalse(frame.has_code(OPAQUE_PAYLOAD))

    def test_rsa_public_keys_exit_zero_and_short_key_exits_one(self):
        body = rsa_body(RSA_E, RSA_N)
        for version in VERSIONS:
            for mid in (0x8A00, 0x0A00):
                with self.subTest(version=version, mid=hex(mid), kind="full"):
                    report = self.frame_report(version, mid, body)
                    frame = self.assertFrameOk(report, mid)
                    self.assertEqual(field(frame, "n").value,
                                     "0x" + RSA_N.hex().upper())
                    self.assertEqual(field(frame, "n").offset,
                                     (17 + 4) if version == "2019" else (12 + 4))
                with self.subTest(version=version, mid=hex(mid), kind="short"):
                    report = self.frame_report(version, mid, body[:-1])
                    self.assertEqual(report.exit_code, 1)
                    frame = report.frames[0]
                    self.assertEqual(frame.integrity, INTEGRITY_PASS)
                    self.assertEqual(frame.body_status, BODY_PARTIAL)
                    self.assertEqual(error_codes(frame), [BODY_TRUNCATED])

    def test_0705_count_mismatch_end_to_end_exits_one(self):
        body = can_body(3, CAN_ITEM_1, CAN_ITEM_2)
        for version in VERSIONS:
            with self.subTest(version=version):
                report = self.frame_report(version, 0x0705, body)
                self.assertEqual(report.exit_code, 1)
                frame = report.frames[0]
                self.assertEqual(frame.integrity, INTEGRITY_PASS)
                self.assertEqual(frame.body_status, BODY_PARTIAL)
                self.assertEqual(error_codes(frame), [BODY_TRUNCATED])
                self.assertEqual(len([f for f in frame.fields
                                      if f.name.startswith("CAN总线数据项[")]), 2)


if __name__ == "__main__":
    unittest.main()
