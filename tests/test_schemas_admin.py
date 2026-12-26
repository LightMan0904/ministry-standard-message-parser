"""Synthetic unit tests for the terminal-management/admin JT/T 808 schemas."""
from __future__ import annotations

import os
import struct
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from msgcheck.diagnostics import (  # noqa: E402
    BODY_TRAILING_BYTES, BODY_TRUNCATED, INVALID_BCD, INVALID_ENCODING,
    PENDING_CONFIRMATION, SOURCE_ERRATUM, UNKNOWN_ENUM,
)
from msgcheck.jt808.schemas import admin  # noqa: E402
from msgcheck.jt808.schemas._base import Schema, decode_schema  # noqa: E402
from msgcheck.report import BODY_FULL, BODY_PARTIAL  # noqa: E402


SCHEMA_MAP = {(item.version, item.message_id): item for item in admin.SCHEMAS}


def decode(version, message_id, body, *, base_offset=0):
    item = SCHEMA_MAP[(version, message_id)]
    return decode_schema(
        item, body, version=version, message_id=message_id,
        base_offset=base_offset,
    )


def codes(result):
    return [diag.code for diag in result.diagnostics]


def field_names(result):
    return [item.name for item in result.fields]


def field(result, name):
    matches = [item for item in result.fields if item.name == name]
    if not matches:
        raise AssertionError(f"字段 {name!r} 不存在；实际 {field_names(result)}")
    return matches[0]


def pad(raw, size):
    if len(raw) > size:
        raise ValueError("fixture too long")
    return raw + b"\x00" * (size - len(raw))


class RegistryTests(unittest.TestCase):
    def test_expected_ids_per_version(self):
        ids_2013 = {
            0x0001, 0x8001, 0x0002, 0x0003, 0x8100, 0x8104, 0x8106, 0x8107,
            0x8108, 0x0108, 0x8105, 0x0100, 0x0102, 0x0107, 0x8003,
        }
        ids_2019_only = {0x0004, 0x8004, 0x0005, 0x8204}
        self.assertEqual({mid for ver, mid in SCHEMA_MAP if ver == "2013"}, ids_2013)
        self.assertEqual(
            {mid for ver, mid in SCHEMA_MAP if ver == "2019"},
            ids_2013 | ids_2019_only,
        )
        for mid in ids_2019_only:
            self.assertNotIn(("2013", mid), SCHEMA_MAP)
            self.assertIn(("2019", mid), SCHEMA_MAP)

    def test_all_entries_are_unique_schemas_with_names(self):
        self.assertEqual(len(admin.SCHEMAS), 34)
        keys = [(item.version, item.message_id) for item in admin.SCHEMAS]
        self.assertEqual(len(keys), len(set(keys)))
        for item in admin.SCHEMAS:
            self.assertIsInstance(item, Schema)
            self.assertIn(item.version, ("2013", "2019"))
            self.assertTrue(item.name)
            self.assertNotIn(item.name, ("", "未命名"))
        # 2019 注册、鉴权、属性应答必须是独立登记项，而不是沿用 2013 解码器。
        for mid in (0x0100, 0x0102, 0x0107, 0x8003):
            self.assertIsNot(
                SCHEMA_MAP[("2013", mid)].decoder,
                SCHEMA_MAP[("2019", mid)].decoder,
            )


class GeneralAckTests(unittest.TestCase):
    def test_terminal_general_ack_normal_both_versions(self):
        body = b"\x12\x34\x80\x01\x00"
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                result = decode(version, 0x0001, body)
                self.assertEqual(result.status, BODY_FULL)
                self.assertEqual(result.name, "终端通用应答")
                self.assertEqual(field_names(result), ["应答流水号", "应答ID", "结果"])
                self.assertEqual([f.value for f in result.fields], [0x1234, 0x8001, 0])
                self.assertEqual([f.raw for f in result.fields],
                                 [b"\x12\x34", b"\x80\x01", b"\x00"])
                self.assertEqual([f.offset for f in result.fields], [0, 2, 4])
                self.assertEqual([f.length for f in result.fields], [2, 2, 1])
                self.assertEqual(result.diagnostics, [])

    def test_platform_general_ack_accepts_alarm_confirmation(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                result = decode(version, 0x8001, b"\x00\x0A\x00\x02\x04", base_offset=17)
                self.assertEqual(result.status, BODY_FULL)
                self.assertEqual(result.name, "平台通用应答")
                self.assertEqual([f.value for f in result.fields], [10, 2, 4])
                self.assertEqual([f.offset for f in result.fields], [17, 19, 21])
                self.assertEqual(result.diagnostics, [])
                self.assertIn("报警处理确认", field(result, "结果").note)

    def test_result_enum_boundaries_and_unknown_warn_not_fail(self):
        for version in ("2013", "2019"):
            for value in range(4):
                r = decode(version, 0x0001, bytes([0, 1, 0x80, 1, value]))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.diagnostics, [])
            r = decode(version, 0x0001, b"\x00\x01\x80\x01\x04")
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(codes(r), [UNKNOWN_ENUM])
            self.assertEqual(field(r, "结果").value, 4)
            self.assertEqual(field(r, "结果").raw, b"\x04")
            for value in range(5):
                r = decode(version, 0x8001, bytes([0, 1, 0x00, 2, value]))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.diagnostics, [])
            r = decode(version, 0x8001, b"\x00\x01\x00\x02\x05")
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(codes(r), [UNKNOWN_ENUM])
            self.assertEqual(field(r, "结果").value, 5)

    def test_general_ack_truncation_and_trailing(self):
        for version in ("2013", "2019"):
            for message_id in (0x0001, 0x8001):
                body = b"\x12\x34\x80\x01\x00"
                for length in range(5):
                    with self.subTest(version=version, message_id=message_id, length=length):
                        r = decode(version, message_id, body[:length])
                        self.assertEqual(r.status, BODY_PARTIAL)
                        self.assertEqual(codes(r), [BODY_TRUNCATED])
                        self.assertNotIn(BODY_TRAILING_BYTES, codes(r))
                r = decode(version, message_id, body + b"\xAA")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                self.assertEqual(field(r, "未归属的尾部字节").raw, b"\xAA")
                self.assertEqual(field(r, "未归属的尾部字节").offset, 5)
                self.assertEqual([f.value for f in r.fields[:3]], [0x1234, 0x8001, 0])


class EmptyBodyMessageTests(unittest.TestCase):
    def test_common_empty_messages_both_versions(self):
        for version in ("2013", "2019"):
            for message_id in (0x0002, 0x0003, 0x8104, 0x8107):
                with self.subTest(version=version, message_id=message_id):
                    r = decode(version, message_id, b"")
                    self.assertEqual(r.status, BODY_FULL)
                    self.assertEqual(r.fields, [])
                    self.assertEqual(r.diagnostics, [])
                    r2 = decode(version, message_id, b"\x00")
                    self.assertEqual(r2.status, BODY_PARTIAL)
                    self.assertEqual(codes(r2), [BODY_TRAILING_BYTES])
                    self.assertEqual(field_names(r2), ["未归属的尾部字节"])
                    self.assertEqual(r2.fields[0].raw, b"\x00")
                    self.assertEqual(r2.fields[0].offset, 0)

    def test_2019_only_empty_messages(self):
        for message_id in (0x0004, 0x8204):
            with self.subTest(message_id=message_id):
                r = decode("2019", message_id, b"")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.fields, [])
                self.assertEqual(r.diagnostics, [])
                r2 = decode("2019", message_id, b"\x7E\x00")
                self.assertEqual(r2.status, BODY_PARTIAL)
                self.assertEqual(codes(r2), [BODY_TRAILING_BYTES])
                self.assertEqual(r2.fields[-1].raw, b"\x7E\x00")
                self.assertEqual(r2.fields[-1].offset, 0)


class RegisterAckTests(unittest.TestCase):
    def test_success_decodes_gbk_auth_code_both_versions(self):
        auth = "鉴权码-01".encode("gbk")
        body = struct.pack(">HB", 0x0007, 0) + auth
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8100, body)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, "终端注册应答")
                self.assertEqual(field_names(r), ["应答流水号", "结果", "鉴权码"])
                self.assertEqual([f.value for f in r.fields], [7, 0, "鉴权码-01"])
                self.assertEqual([f.raw for f in r.fields],
                                 [b"\x00\x07", b"\x00", auth])
                self.assertEqual([f.offset for f in r.fields], [0, 2, 3])
                self.assertEqual(r.diagnostics, [])

    def test_non_success_has_no_auth_code(self):
        for version in ("2013", "2019"):
            for result_value in (1, 2, 3, 4):
                with self.subTest(version=version, result_value=result_value):
                    r = decode(version, 0x8100, struct.pack(">HB", 0x0102, result_value))
                    self.assertEqual(r.status, BODY_FULL)
                    self.assertEqual(field_names(r), ["应答流水号", "结果"])
                    self.assertEqual(field(r, "结果").value, result_value)
                    self.assertEqual(r.diagnostics, [])

    def test_non_success_with_extra_bytes_is_trailing_partial(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8100, b"\x01\x02\x02EXTRA")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                self.assertEqual(field_names(r),
                                 ["应答流水号", "结果", "未归属的尾部字节"])
                self.assertEqual(r.fields[-1].raw, b"EXTRA")
                self.assertEqual(r.fields[-1].offset, 3)

    def test_unknown_result_warns_and_never_claims_auth_code(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8100, b"\x00\x01\x09")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [UNKNOWN_ENUM])
                self.assertEqual(field(r, "结果").value, 9)
                self.assertEqual(field_names(r), ["应答流水号", "结果"])
                r2 = decode(version, 0x8100, b"\x00\x01\x09X")
                self.assertEqual(r2.status, BODY_PARTIAL)
                self.assertEqual(codes(r2), [UNKNOWN_ENUM, BODY_TRAILING_BYTES])
                self.assertNotIn("鉴权码", field_names(r2))
                self.assertEqual(r2.fields[-1].raw, b"X")

    def test_register_ack_truncation_and_missing_success_auth(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                for length in (0, 1, 2):
                    r = decode(version, 0x8100, b"\x00\x01\x00"[:length])
                    self.assertEqual(r.status, BODY_PARTIAL)
                    self.assertEqual(codes(r), [BODY_TRUNCATED])
                    self.assertNotIn("鉴权码", field_names(r))
                r = decode(version, 0x8100, b"\x00\x01\x00")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertEqual(field_names(r), ["应答流水号", "结果"])

    def test_success_invalid_auth_encoding_keeps_raw_and_errors(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8100, b"\x00\x01\x00\xFF")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [INVALID_ENCODING])
                failed = field(r, "鉴权码（解码失败，保留原始字节）")
                self.assertEqual(failed.raw, b"\xFF")
                self.assertEqual(failed.offset, 3)
                self.assertEqual(failed.value, "FF")


class QuerySpecifiedParamsTests(unittest.TestCase):
    def test_normal_and_zero_count_both_versions(self):
        body = b"\x02" + bytes.fromhex("000000010000F001")
        for version in ("2013", "2019"):
            with self.subTest(version=version, count=2):
                r = decode(version, 0x8106, body)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(field_names(r), ["参数总数", "参数ID列表"])
                self.assertEqual(field(r, "参数总数").value, 2)
                listed = field(r, "参数ID列表")
                self.assertEqual(listed.raw, bytes.fromhex("000000010000F001"))
                self.assertEqual(listed.value, ["0x00000001", "0x0000F001"])
                self.assertEqual((listed.offset, listed.length), (1, 8))
                self.assertEqual(r.diagnostics, [])
            with self.subTest(version=version, count=0):
                r = decode(version, 0x8106, b"\x00")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(field(r, "参数总数").value, 0)
                self.assertEqual(field(r, "参数ID列表").raw, b"")
                self.assertEqual(field(r, "参数ID列表").value, [])
                self.assertEqual(field(r, "参数ID列表").offset, 1)
                self.assertEqual(r.diagnostics, [])

    def test_truncation_and_trailing_both_versions(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version, case="missing_total"):
                r = decode(version, 0x8106, b"")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertEqual(r.fields, [])
            with self.subTest(version=version, case="short_list"):
                r = decode(version, 0x8106, b"\x02" + bytes.fromhex("00000001"))
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertEqual(field_names(r),
                                 ["参数总数", "错误后未继续解析的字节"])
                self.assertEqual(r.fields[-1].raw, bytes.fromhex("00000001"))
                self.assertEqual(field(r, "参数总数").value, 2)
            with self.subTest(version=version, case="trailing"):
                r = decode(version, 0x8106,
                           b"\x01" + bytes.fromhex("0000F001") + b"\xEE")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                self.assertEqual(field_names(r),
                                 ["参数总数", "参数ID列表", "未归属的尾部字节"])
                self.assertEqual(field(r, "参数ID列表").raw, bytes.fromhex("0000F001"))
                self.assertEqual(field(r, "参数ID列表").value, ["0x0000F001"])
                self.assertEqual(field(r, "未归属的尾部字节").raw, b"\xEE")
                self.assertEqual(field(r, "未归属的尾部字节").offset, 5)


class UpgradeTests(unittest.TestCase):
    @staticmethod
    def package_body(upgrade_type=0, mfr=b"MFR01", version=b"V2.0",
                     package=b"\xDE\xAD\xBE\xEF", declared=None,
                     version_len=None):
        n = len(version) if version_len is None else version_len
        p = len(package) if declared is None else declared
        return (bytes([upgrade_type]) + mfr + bytes([n]) + version +
                struct.pack(">I", p) + package)

    def test_upgrade_package_normal_both_versions(self):
        body = self.package_body()
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8108, body)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, "下发终端升级包")
                self.assertEqual(field_names(r), [
                    "升级类型", "制造商ID", "版本号长度", "版本号",
                    "升级数据包长度", "升级数据包",
                ])
                self.assertEqual([f.value for f in r.fields],
                                 [0, "MFR01", 4, "V2.0", 4, None])
                self.assertEqual([f.raw for f in r.fields], [
                    b"\x00", b"MFR01", b"\x04", b"V2.0",
                    b"\x00\x00\x00\x04", b"\xDE\xAD\xBE\xEF",
                ])
                self.assertEqual([f.offset for f in r.fields],
                                 [0, 1, 6, 7, 11, 15])
                self.assertEqual([f.length for f in r.fields], [1, 5, 1, 4, 4, 4])
                self.assertEqual(r.diagnostics, [])

    def test_upgrade_type_unknown_warns_but_decodes(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8108, self.package_body(upgrade_type=99))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [UNKNOWN_ENUM])
                self.assertEqual(field(r, "升级类型").value, 99)
                self.assertEqual(field(r, "升级数据包").raw, b"\xDE\xAD\xBE\xEF")

    def test_upgrade_package_declared_length_shortage_is_truncated(self):
        body = self.package_body(package=b"\x01\x02\x03", declared=5)
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8108, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertNotIn("升级数据包", field_names(r))
                self.assertEqual(field_names(r)[-1], "错误后未继续解析的字节")
                self.assertEqual(r.fields[-1].raw, b"\x01\x02\x03")
                self.assertEqual(field(r, "升级数据包长度").value, 5)
                self.assertTrue(any(d.severity == "error" for d in r.diagnostics))

    def test_upgrade_package_extra_bytes_are_trailing_partial(self):
        body = self.package_body(package=b"\x01\x02\x03\x04", declared=2)
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8108, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                self.assertEqual(field(r, "升级数据包").raw, b"\x01\x02")
                self.assertEqual(field(r, "升级数据包").offset, 15)
                self.assertEqual(field(r, "未归属的尾部字节").raw, b"\x03\x04")
                self.assertEqual(field(r, "未归属的尾部字节").offset, 17)

    def test_upgrade_package_truncated_version(self):
        body = b"\x00" + b"MFR01" + b"\x05" + b"AB"
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8108, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertEqual(field_names(r), [
                    "升级类型", "制造商ID", "版本号长度",
                    "错误后未继续解析的字节",
                ])
                self.assertEqual(r.fields[-1].raw, b"AB")
                self.assertEqual(r.fields[-1].offset, 7)
                self.assertEqual(field(r, "版本号长度").value, 5)

    def test_upgrade_result_semantics_both_versions(self):
        for version in ("2013", "2019"):
            for upgrade_type, result_value in ((0, 0), (12, 1), (52, 2)):
                with self.subTest(version=version, upgrade_type=upgrade_type,
                                  result_value=result_value):
                    r = decode(version, 0x0108, bytes([upgrade_type, result_value]))
                    self.assertEqual(r.status, BODY_FULL)
                    self.assertEqual(r.name, "终端升级结果通知")
                    self.assertEqual(field_names(r), ["升级类型", "升级结果"])
                    self.assertEqual([f.value for f in r.fields],
                                     [upgrade_type, result_value])
                    self.assertEqual([f.offset for f in r.fields], [0, 1])
                    self.assertEqual(r.diagnostics, [])

    def test_upgrade_result_unknown_enums_warn_full(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x0108, b"\x07\x09")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [UNKNOWN_ENUM, UNKNOWN_ENUM])
                self.assertEqual([f.value for f in r.fields], [7, 9])

    def test_upgrade_result_truncated_and_trailing(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version, case="truncated0"):
                r = decode(version, 0x0108, b"")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertEqual(r.fields, [])
            with self.subTest(version=version, case="truncated1"):
                r = decode(version, 0x0108, b"\x00")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertEqual(field_names(r), ["升级类型"])
            with self.subTest(version=version, case="trailing"):
                r = decode(version, 0x0108, b"\x00\x00\xAA")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                self.assertEqual(field_names(r),
                                 ["升级类型", "升级结果", "未归属的尾部字节"])
                self.assertEqual(field(r, "未归属的尾部字节").raw, b"\xAA")
                self.assertEqual(field(r, "未归属的尾部字节").offset, 2)


class TerminalControlTests(unittest.TestCase):
    def test_2013_known_commands_and_gbk_params(self):
        for command in range(1, 8):
            with self.subTest(command=command):
                r = decode("2013", 0x8105, bytes([command]))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, "终端控制")
                self.assertEqual(field_names(r), ["命令字", "命令参数"])
                self.assertEqual([f.value for f in r.fields], [command, ""])
                self.assertEqual([f.offset for f in r.fields], [0, 1])
                self.assertEqual(r.diagnostics, [])
        params = "控制;鉴权码甲;APN".encode("gbk")
        r = decode("2013", 0x8105, b"\x02" + params)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(field(r, "命令字").value, 2)
        self.assertEqual(field(r, "命令参数").value, "控制;鉴权码甲;APN")
        self.assertEqual(field(r, "命令参数").raw, params)
        self.assertEqual(r.diagnostics, [])

    def test_2019_keeps_outer_structure_and_warns_removed_commands(self):
        for command in (1, 2, 4, 5):
            with self.subTest(command=command):
                r = decode("2019", 0x8105, bytes([command]) + b"P1;P2")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(field(r, "命令字").value, command)
                self.assertEqual(field(r, "命令参数").value, "P1;P2")
                self.assertEqual(r.diagnostics, [])
        for command in (3, 6, 7):
            with self.subTest(removed_command=command):
                r = decode("2019", 0x8105, bytes([command]) + b"P1")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [UNKNOWN_ENUM])
                self.assertIn("已删除", r.diagnostics[0].message)
                self.assertIn("不做合法性硬拒", r.diagnostics[0].message)
                self.assertEqual(field(r, "命令字").value, command)
                self.assertEqual(field(r, "命令参数").value, "P1")
                self.assertEqual(field(r, "命令参数").raw, b"P1")
                self.assertEqual(field(r, "命令参数").offset, 1)
                # 同一命令在 2013 是已知枚举，不产生警告。
                old = decode("2013", 0x8105, bytes([command]) + b"P1")
                self.assertEqual(old.status, BODY_FULL)
                self.assertEqual(old.diagnostics, [])

    def test_unknown_command_warns_full_both_versions(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version):
                r = decode(version, 0x8105, b"\x63" + "参数".encode("gbk"))
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(codes(r), [UNKNOWN_ENUM])
                self.assertEqual(field(r, "命令字").value, 0x63)
                self.assertEqual(field(r, "命令参数").value, "参数")

    def test_terminal_control_missing_command_and_bad_encoding(self):
        for version in ("2013", "2019"):
            with self.subTest(version=version, case="empty"):
                r = decode(version, 0x8105, b"")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertEqual(r.fields, [])
            with self.subTest(version=version, case="bad_gbk"):
                r = decode(version, 0x8105, b"\x01\xFF")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [INVALID_ENCODING])
                self.assertEqual(field_names(r), [
                    "命令字", "命令参数（解码失败，保留原始字节）",
                ])
                self.assertEqual(r.fields[-1].raw, b"\xFF")
                self.assertEqual(r.fields[-1].offset, 1)
                self.assertEqual(r.fields[-1].value, "FF")


def register_2013_body(*, province=1, city=2, manufacturer=b"MFR01",
                       model=b"MDL-2013", terminal_id=b"DEV0001",
                       plate_color=1, vehicle=b"TESTPLATE"):
    return (
        struct.pack(">HH", province, city)
        + pad(manufacturer, 5)
        + pad(model, 20)
        + pad(terminal_id, 7)
        + bytes([plate_color])
        + vehicle
    )


def register_2019_body(*, province=1, city=2, manufacturer=b"000000MFR01",
                       model=b"MODEL-2019", terminal_id=b"TERM-2019",
                       plate_color=1, plate=b"TEST-PLATE"):
    return (
        struct.pack(">HH", province, city)
        + pad(manufacturer, 11)
        + pad(model, 30)
        + pad(terminal_id, 30)
        + bytes([plate_color])
        + plate
    )


class TerminalRegisterTests(unittest.TestCase):
    def test_2013_layout_and_offsets(self):
        vehicle = "测试车辆A1".encode("gbk")
        body = register_2013_body(vehicle=vehicle)
        self.assertEqual(len(body), 37 + len(vehicle))
        r = decode("2013", 0x0100, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.name, "终端注册")
        self.assertEqual(field_names(r), [
            "省域ID", "市县域ID", "制造商ID", "终端型号", "终端ID",
            "车牌颜色", "车辆标识",
        ])
        self.assertEqual([f.value for f in r.fields],
                         [1, 2, "MFR01", "MDL-2013", "DEV0001", 1, "测试车辆A1"])
        self.assertEqual([f.offset for f in r.fields], [0, 2, 4, 9, 29, 36, 37])
        self.assertEqual([f.length for f in r.fields], [2, 2, 5, 20, 7, 1, len(vehicle)])
        self.assertEqual(field(r, "制造商ID").raw, b"MFR01")
        self.assertEqual(field(r, "终端型号").raw, pad(b"MDL-2013", 20))
        self.assertEqual(field(r, "终端ID").raw, pad(b"DEV0001", 7))
        self.assertEqual(field(r, "车辆标识").raw, vehicle)
        self.assertEqual(r.diagnostics, [])

    def test_2019_layout_and_offsets_independent_from_2013(self):
        plate = "测试车牌B2".encode("gbk")
        body = register_2019_body(plate=plate)
        self.assertEqual(len(body), 76 + len(plate))
        r = decode("2019", 0x0100, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.name, "终端注册")
        self.assertEqual(field_names(r), [
            "省域ID", "市县域ID", "制造商ID", "终端型号", "终端ID",
            "车牌颜色", "车牌",
        ])
        self.assertEqual([f.value for f in r.fields], [
            1, 2, "000000MFR01", "MODEL-2019", "TERM-2019", 1, "测试车牌B2",
        ])
        self.assertEqual([f.offset for f in r.fields], [0, 2, 4, 15, 45, 75, 76])
        self.assertEqual([f.length for f in r.fields],
                         [2, 2, 11, 30, 30, 1, len(plate)])
        self.assertEqual(field(r, "制造商ID").raw, b"000000MFR01")
        self.assertEqual(field(r, "终端型号").raw, pad(b"MODEL-2019", 30))
        self.assertEqual(field(r, "终端ID").raw, pad(b"TERM-2019", 30))
        self.assertEqual(field(r, "车牌").raw, plate)
        self.assertEqual(r.diagnostics, [])

    def test_2013_and_2019_reject_each_others_short_layout(self):
        body_2013 = register_2013_body()
        body_2019 = register_2019_body()
        r = decode("2019", 0x0100, body_2013)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn(BODY_TRUNCATED, codes(r))
        self.assertNotIn("车牌", field_names(r))
        # 反过来，2013 解码器读 2019 布局时字段边界明显不同：
        # 2019 的制造商 11 字节在 2013 只取前 5 字节，车牌起点为 37 而非 76。
        old = decode("2013", 0x0100, body_2019)
        self.assertEqual(field(old, "制造商ID").raw, b"00000")
        self.assertNotEqual(field(old, "车辆标识").raw,
                            field(decode("2019", 0x0100, body_2019), "车牌").raw)
        self.assertEqual(field(old, "车辆标识").offset, 37)

    def test_2013_truncation_boundaries(self):
        body = register_2013_body(vehicle=b"TESTPLATE")
        r = decode("2013", 0x0100, body[:36])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertEqual(field_names(r),
                         ["省域ID", "市县域ID", "制造商ID", "终端型号", "终端ID"])
        r = decode("2013", 0x0100, body[:37])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertEqual(field_names(r)[-1], "车牌颜色")
        self.assertNotIn("车辆标识", field_names(r))
        r = decode("2013", 0x0100, body[:35])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertNotIn("终端ID", field_names(r))
        self.assertEqual(r.fields[-1].name, "错误后未继续解析的字节")
        self.assertEqual(r.fields[-1].raw, body[29:35])
        self.assertEqual(len(r.fields[-1].raw), 6)

    def test_2019_truncation_boundaries(self):
        body = register_2019_body(plate=b"TEST-PLATE")
        r = decode("2019", 0x0100, body[:75])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertNotIn("车牌颜色", field_names(r))
        self.assertEqual(field_names(r)[-1], "终端ID")
        r = decode("2019", 0x0100, body[:76])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertEqual(field_names(r)[-1], "车牌颜色")
        self.assertNotIn("车牌", field_names(r))
        r = decode("2019", 0x0100, body[:60])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertNotIn("终端ID", field_names(r))

    def test_fixed_byte_fields_keep_raw_and_show_hex_when_nonprintable(self):
        body = register_2013_body(manufacturer=b"\x01\x02\x03\x04\x05")
        r = decode("2013", 0x0100, body)
        self.assertEqual(r.status, BODY_FULL)
        manufacturer = field(r, "制造商ID")
        self.assertEqual(manufacturer.raw, b"\x01\x02\x03\x04\x05")
        self.assertEqual(manufacturer.value, "01 02 03 04 05")
        self.assertEqual(manufacturer.length, 5)

    def test_register_invalid_plate_encoding_keeps_raw(self):
        body = register_2019_body(plate=b"\xFF")
        r = decode("2019", 0x0100, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [INVALID_ENCODING])
        failed = field(r, "车牌（解码失败，保留原始字节）")
        self.assertEqual(failed.raw, b"\xFF")
        self.assertEqual(failed.offset, 76)
        self.assertEqual(failed.value, "FF")


class TerminalAuthTests(unittest.TestCase):
    def test_2013_auth_decodes_remaining_gbk_string(self):
        for text in ("AUTH-01", "鉴权码甲"):
            raw = text.encode("gbk")
            with self.subTest(text=text):
                r = decode("2013", 0x0102, raw)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, "终端鉴权")
                self.assertEqual(field_names(r), ["鉴权码"])
                self.assertEqual(r.fields[0].value, text)
                self.assertEqual(r.fields[0].raw, raw)
                self.assertEqual((r.fields[0].offset, r.fields[0].length),
                                 (0, len(raw)))
                self.assertEqual(r.diagnostics, [])

    def test_2013_auth_empty_is_truncated_and_bad_gbk_is_partial(self):
        r = decode("2013", 0x0102, b"")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertEqual(r.fields, [])
        r = decode("2013", 0x0102, b"\xFF\xFE")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [INVALID_ENCODING])
        failed = field(r, "鉴权码（解码失败，保留原始字节）")
        self.assertEqual(failed.raw, b"\xFF\xFE")
        self.assertEqual(failed.value, "FF FE")

    def test_2019_auth_is_whole_body_pending_partial(self):
        samples = (
            b"\x03ABC" + bytes(15) + bytes(20),
            b"\x03ABC\x01\x02\x03\x04\x05",
            b"".join(bytes([i]) for i in range(22)),
            b"",
        )
        for body in samples:
            with self.subTest(length=len(body)):
                r = decode("2019", 0x0102, body)
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(r.name, "终端鉴权")
                self.assertEqual(codes(r), [PENDING_CONFIRMATION])
                self.assertNotIn(BODY_TRUNCATED, codes(r))
                self.assertTrue(all(d.severity == "warning" for d in r.diagnostics))
                if body:
                    self.assertEqual(field_names(r), ["待确认部分（原始字节）"])
                    self.assertEqual(r.fields[0].raw, body)
                    self.assertEqual(r.fields[0].offset, 0)
                    self.assertIsNone(r.fields[0].value)
                else:
                    self.assertEqual(r.fields, [])
                message = r.diagnostics[0].message
                self.assertIn("表10", message)
                self.assertIn("4.4.3.5", message)

    def test_auth_version_difference(self):
        body = b"\x03ABC\x11\x22\x33\x01V1"
        old = decode("2013", 0x0102, body)
        self.assertEqual(old.status, BODY_FULL)
        self.assertEqual(old.fields[0].value, "\x03ABC\x11\x22\x33\x01V1")
        new = decode("2019", 0x0102, body)
        self.assertEqual(new.status, BODY_PARTIAL)
        self.assertEqual(codes(new), [PENDING_CONFIRMATION])
        self.assertEqual(new.fields[0].raw, body)


def attrs_2013_prefix(*, terminal_type=0x0003, manufacturer=b"MFR01",
                      model=b"MODEL-2013", terminal_id=b"DEV0001"):
    return (
        struct.pack(">H", terminal_type)
        + pad(manufacturer, 5)
        + pad(model, 20)
        + pad(terminal_id, 7)
    )


ICCID_OK = bytes.fromhex("12345678901234567890")


def attrs_2019_body(*, terminal_type=0x0003, manufacturer=b"MFR01",
                    model=b"MODEL-2019", terminal_id=b"TERM-2019",
                    iccid=ICCID_OK, hardware=b"HW-1", firmware=b"FW-2",
                    gnss=0x0F, comm=0x21, extra=b"",
                    hardware_len=None, firmware_len=None):
    n = len(hardware) if hardware_len is None else hardware_len
    m = len(firmware) if firmware_len is None else firmware_len
    return (
        struct.pack(">H", terminal_type)
        + pad(manufacturer, 5)
        + pad(model, 30)
        + pad(terminal_id, 30)
        + iccid
        + bytes([n]) + hardware
        + bytes([m]) + firmware
        + bytes([gnss, comm])
        + extra
    )


class TerminalAttrsResponseTests(unittest.TestCase):
    def test_2013_decodes_only_first_four_fields_then_pending_raw(self):
        prefix = attrs_2013_prefix()
        self.assertEqual(len(prefix), 34)
        tail = bytes(range(0x10, 0x28))
        body = prefix + tail
        r = decode("2013", 0x0107, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(r.name, "查询终端属性应答")
        self.assertEqual(codes(r), [PENDING_CONFIRMATION])
        self.assertEqual(field_names(r), [
            "终端类型", "制造商ID", "终端型号", "终端ID", "待确认部分（原始字节）",
        ])
        self.assertEqual([f.value for f in r.fields[:4]],
                         [3, "MFR01", "MODEL-2013", "DEV0001"])
        self.assertEqual([f.offset for f in r.fields], [0, 2, 7, 27, 34])
        self.assertEqual([f.length for f in r.fields], [2, 5, 20, 7, len(tail)])
        self.assertEqual(r.fields[-1].raw, tail)
        self.assertEqual(r.fields[-1].value, None)
        self.assertNotIn("终端SIM卡ICCID", field_names(r))
        self.assertTrue(all(d.severity == "warning" for d in r.diagnostics))
        message = r.diagnostics[0].message
        self.assertIn("34", message)
        self.assertIn("42", message)

    def test_2013_exact_prefix_still_partial_not_full(self):
        body = attrs_2013_prefix()
        r = decode("2013", 0x0107, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [PENDING_CONFIRMATION])
        self.assertEqual(field_names(r), ["终端类型", "制造商ID", "终端型号", "终端ID"])
        self.assertEqual(b"".join(f.raw for f in r.fields), body)
        self.assertTrue(all(d.code != BODY_TRUNCATED for d in r.diagnostics))

    def test_2013_truncated_before_prefix_end(self):
        prefix = attrs_2013_prefix()
        r = decode("2013", 0x0107, prefix[:33])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertNotIn(PENDING_CONFIRMATION, codes(r))
        self.assertNotIn("终端ID", field_names(r))
        self.assertEqual(r.fields[-1].name, "错误后未继续解析的字节")
        self.assertEqual(r.fields[-1].raw, prefix[27:33])
        r = decode("2013", 0x0107, b"")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertEqual(r.fields, [])

    def test_2019_full_decode_with_erratum_warning(self):
        body = attrs_2019_body()
        r = decode("2019", 0x0107, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.name, "查询终端属性应答")
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        self.assertEqual(r.diagnostics[0].severity, "info")
        self.assertEqual(field_names(r), [
            "终端类型", "制造商ID", "终端型号", "终端ID", "终端SIM卡ICCID",
            "终端硬件版本号长度", "终端硬件版本号", "终端固件版本号长度",
            "终端固件版本号", "GNSS模块属性", "通信模块属性",
        ])
        self.assertEqual([f.value for f in r.fields], [
            3, "MFR01", "MODEL-2019", "TERM-2019", "12345678901234567890",
            4, "HW-1", 4, "FW-2", 15, 33,
        ])
        self.assertEqual([f.offset for f in r.fields],
                         [0, 2, 7, 37, 67, 77, 78, 82, 83, 87, 88])
        self.assertEqual([f.length for f in r.fields],
                         [2, 5, 30, 30, 10, 1, 4, 1, 4, 1, 1])
        self.assertEqual(field(r, "终端型号").raw, pad(b"MODEL-2019", 30))
        self.assertEqual(field(r, "终端ID").raw, pad(b"TERM-2019", 30))
        self.assertEqual(field(r, "终端SIM卡ICCID").raw, ICCID_OK)
        self.assertEqual(len(body), 89)
        self.assertEqual(b"".join(f.raw for f in r.fields), body)
        erratum = r.diagnostics[0].message
        self.assertIn("BYTE[30]", erratum)
        self.assertIn("20 字节", erratum)
        self.assertIn("30", field(r, "终端型号").note)
        self.assertIn("30", field(r, "终端ID").note)

    def test_2019_zero_length_version_strings_allowed(self):
        body = attrs_2019_body(hardware=b"", firmware=b"")
        self.assertEqual(len(body), 81)
        r = decode("2019", 0x0107, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM])
        self.assertEqual(field(r, "终端硬件版本号长度").value, 0)
        self.assertEqual(field(r, "终端硬件版本号").value, "")
        self.assertEqual(field(r, "终端硬件版本号").raw, b"")
        self.assertEqual(field(r, "终端硬件版本号").offset, 78)
        self.assertEqual(field(r, "终端硬件版本号").length, 0)
        self.assertEqual(field(r, "终端固件版本号长度").value, 0)
        self.assertEqual(field(r, "终端固件版本号").value, "")
        self.assertEqual(field(r, "终端固件版本号").raw, b"")
        self.assertEqual(field(r, "终端固件版本号").offset, 79)
        self.assertEqual(field(r, "GNSS模块属性").offset, 79)
        self.assertEqual(field(r, "通信模块属性").offset, 80)
        self.assertEqual(b"".join(f.raw for f in r.fields), body)

    def test_2019_invalid_iccid_bcd_is_partial_error(self):
        bad = bytes.fromhex("1234567890123456783A")
        body = attrs_2019_body(iccid=bad)
        r = decode("2019", 0x0107, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn(INVALID_BCD, codes(r))
        self.assertIn(SOURCE_ERRATUM, codes(r))
        self.assertTrue(any(d.severity == "error" for d in r.diagnostics))
        iccid = field(r, "终端SIM卡ICCID")
        self.assertEqual(iccid.raw, bad)
        self.assertEqual(iccid.offset, 67)
        self.assertEqual(iccid.value, "1234567890123456783A")
        self.assertNotIn("终端硬件版本号长度", field_names(r))
        self.assertEqual(r.fields[-1].name, "错误后未继续解析的字节")
        self.assertEqual(r.fields[-1].raw, body[77:])

    def test_2019_truncated_at_several_points(self):
        body = attrs_2019_body()
        r = decode("2019", 0x0107, body[:-1])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn(BODY_TRUNCATED, codes(r))
        self.assertEqual(field_names(r)[-1], "GNSS模块属性")
        self.assertNotIn("通信模块属性", field_names(r))
        r = decode("2019", 0x0107, body[:80])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn(BODY_TRUNCATED, codes(r))
        self.assertNotIn("终端硬件版本号", field_names(r))
        self.assertEqual(field_names(r)[-1], "错误后未继续解析的字节")
        self.assertEqual(r.fields[-1].raw, b"HW")
        self.assertEqual(r.fields[-1].offset, 78)
        r = decode("2019", 0x0107, body[:70])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertIn(BODY_TRUNCATED, codes(r))
        self.assertNotIn("终端SIM卡ICCID", field_names(r))

    def test_2019_trailing_bytes_partial_and_cross_version(self):
        body = attrs_2019_body()
        r = decode("2019", 0x0107, body + b"\xAA")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [SOURCE_ERRATUM, BODY_TRAILING_BYTES])
        self.assertEqual(field(r, "未归属的尾部字节").raw, b"\xAA")
        self.assertEqual(field(r, "未归属的尾部字节").offset, len(body))
        # 2019 布局远长于 2013 前四字段，用 2019 解 2013 前缀/尾部只会截断。
        prefix_2013 = attrs_2013_prefix()
        cross_new = decode("2019", 0x0107, prefix_2013 + b"\x00" * 8)
        self.assertEqual(cross_new.status, BODY_PARTIAL)
        self.assertIn(BODY_TRUNCATED, codes(cross_new))
        # 2013 解码器对 2019 布局只解前四字段，余下全部 raw 待确认。
        cross_old = decode("2013", 0x0107, body)
        self.assertEqual(cross_old.status, BODY_PARTIAL)
        self.assertEqual(codes(cross_old), [PENDING_CONFIRMATION])
        self.assertEqual(cross_old.fields[-1].raw, body[34:])
        self.assertNotIn("终端SIM卡ICCID", field_names(cross_old))


class RetransmitTests(unittest.TestCase):
    def test_2013_retransmit_only_first_word_is_decoded(self):
        tail = bytes.fromhex("000100050006")
        body = b"\x12\x34" + tail
        r = decode("2013", 0x8003, body)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(r.name, "补传分包请求")
        self.assertEqual(codes(r), [PENDING_CONFIRMATION])
        self.assertEqual(field_names(r),
                         ["原始消息流水号", "待确认部分（原始字节）"])
        self.assertEqual(field(r, "原始消息流水号").value, 0x1234)
        self.assertEqual(field(r, "原始消息流水号").raw, b"\x12\x34")
        self.assertEqual(field(r, "原始消息流水号").offset, 0)
        self.assertEqual(r.fields[-1].raw, tail)
        self.assertEqual(r.fields[-1].offset, 2)
        self.assertEqual(r.fields[-1].value, None)
        self.assertNotIn("重传包总数", field_names(r))
        self.assertNotIn("重传包ID列表", field_names(r))
        message = r.diagnostics[0].message
        self.assertIn("BYTE", message)
        self.assertIn("WORD", message)
        self.assertTrue(all(d.severity == "warning" for d in r.diagnostics))

    def test_2013_retransmit_exact_two_bytes_still_pending(self):
        r = decode("2013", 0x8003, b"\xAB\xCD")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [PENDING_CONFIRMATION])
        self.assertEqual(field_names(r), ["原始消息流水号"])
        self.assertEqual(field(r, "原始消息流水号").value, 0xABCD)
        self.assertEqual(b"".join(f.raw for f in r.fields), b"\xAB\xCD")

    def test_2013_retransmit_short_body_is_truncated_error(self):
        r = decode("2013", 0x8003, b"")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertNotIn(PENDING_CONFIRMATION, codes(r))
        self.assertEqual(r.fields, [])
        r = decode("2013", 0x8003, b"\x12")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertNotIn(PENDING_CONFIRMATION, codes(r))
        self.assertNotIn("原始消息流水号", field_names(r))
        self.assertEqual(field_names(r), ["错误后未继续解析的字节"])
        self.assertEqual(r.fields[0].raw, b"\x12")

    def test_2019_retransmit_full_both_ids(self):
        body = b"\xAB\xCD\x00\x02\x00\x01\x00\x02"
        for message_id, expected_name in (
            (0x8003, "服务器补传分包请求"),
            (0x0005, "终端补传分包请求"),
        ):
            with self.subTest(message_id=message_id):
                r = decode("2019", message_id, body)
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(r.name, expected_name)
                self.assertEqual(field_names(r), [
                    "原始消息流水号", "重传包总数", "重传包ID列表",
                ])
                self.assertEqual([f.value for f in r.fields],
                                 [0xABCD, 2, ["0x0001", "0x0002"]])
                self.assertEqual([f.raw for f in r.fields],
                                 [b"\xAB\xCD", b"\x00\x02", b"\x00\x01\x00\x02"])
                self.assertEqual([f.offset for f in r.fields], [0, 2, 4])
                self.assertEqual([f.length for f in r.fields], [2, 2, 4])
                self.assertEqual(r.diagnostics, [])

    def test_2019_retransmit_zero_count(self):
        for message_id in (0x8003, 0x0005):
            with self.subTest(message_id=message_id):
                r = decode("2019", message_id, b"\x00\x01\x00\x00")
                self.assertEqual(r.status, BODY_FULL)
                self.assertEqual(field(r, "重传包总数").value, 0)
                self.assertEqual(field(r, "重传包ID列表").raw, b"")
                self.assertEqual(field(r, "重传包ID列表").value, [])
                self.assertEqual(field(r, "重传包ID列表").offset, 4)
                self.assertEqual(r.diagnostics, [])

    def test_2019_retransmit_truncated_and_trailing(self):
        for message_id in (0x8003, 0x0005):
            with self.subTest(message_id=message_id, case="short_list"):
                r = decode("2019", message_id, b"\x00\x01\x00\x02\x00\x01")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertNotIn("重传包ID列表", field_names(r))
                self.assertEqual(field_names(r),
                                 ["原始消息流水号", "重传包总数",
                                  "错误后未继续解析的字节"])
                self.assertEqual(r.fields[-1].raw, b"\x00\x01")
            with self.subTest(message_id=message_id, case="missing_count"):
                r = decode("2019", message_id, b"\x00\x01")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRUNCATED])
                self.assertEqual(field_names(r), ["原始消息流水号"])
            with self.subTest(message_id=message_id, case="trailing"):
                r = decode("2019", message_id,
                           b"\x00\x01\x00\x01\x00\x05\xFF")
                self.assertEqual(r.status, BODY_PARTIAL)
                self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
                self.assertEqual(field(r, "重传包ID列表").raw, b"\x00\x05")
                self.assertEqual(field(r, "重传包ID列表").value, ["0x0005"])
                self.assertEqual(field(r, "未归属的尾部字节").raw, b"\xFF")
                self.assertEqual(field(r, "未归属的尾部字节").offset, 6)

    def test_retransmit_version_difference(self):
        # 2019 布局按 WORD 计数读取；用 2013 的“前 2 字节 + 其它”样本解会截断。
        body_2013_like = b"\x12\x34\xAA\xBB\xCC\xDD"
        r = decode("2019", 0x8003, body_2013_like)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertEqual(field(r, "重传包总数").value, 0xAABB)
        # 2013 解码器永不声称完整。
        body_2019 = b"\xAB\xCD\x00\x02\x00\x01\x00\x02"
        old = decode("2013", 0x8003, body_2019)
        self.assertEqual(old.status, BODY_PARTIAL)
        self.assertEqual(codes(old), [PENDING_CONFIRMATION])
        self.assertEqual(field(old, "原始消息流水号").value, 0xABCD)
        self.assertEqual(old.fields[-1].raw, body_2019[2:])
        self.assertNotIn(("2013", 0x0005), SCHEMA_MAP)


class ServerTimeTests(unittest.TestCase):
    def test_2019_server_time_utc_bcd6(self):
        body = bytes.fromhex("261226143000")
        r = decode("2019", 0x8004, body)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual(r.name, "查询服务器时间应答")
        self.assertEqual(field_names(r), ["服务器时间"])
        self.assertEqual(r.fields[0].value, "261226143000")
        self.assertEqual(r.fields[0].raw, body)
        self.assertEqual((r.fields[0].offset, r.fields[0].length), (0, 6))
        self.assertEqual(r.diagnostics, [])
        self.assertIn("UTC", r.fields[0].note)
        self.assertIn("不转换为本地时间", r.fields[0].note)
        self.assertNotIn(("2013", 0x8004), SCHEMA_MAP)

    def test_2019_server_time_invalid_bcd_truncated_trailing(self):
        bad = bytes.fromhex("2612261A3000")
        r = decode("2019", 0x8004, bad)
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [INVALID_BCD])
        self.assertEqual(field(r, "服务器时间").raw, bad)
        self.assertTrue(any(d.severity == "error" for d in r.diagnostics))
        r = decode("2019", 0x8004, bad[:5])
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        self.assertNotIn("服务器时间", field_names(r))
        self.assertEqual(field_names(r), ["错误后未继续解析的字节"])
        self.assertEqual(r.fields[0].raw, bad[:5])
        self.assertEqual(r.fields[0].offset, 0)
        r = decode("2019", 0x8004, b"")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRUNCATED])
        good = bytes.fromhex("261226143000")
        r = decode("2019", 0x8004, good + b"\xAA")
        self.assertEqual(r.status, BODY_PARTIAL)
        self.assertEqual(codes(r), [BODY_TRAILING_BYTES])
        self.assertEqual(field(r, "服务器时间").value, "261226143000")
        self.assertEqual(field(r, "未归属的尾部字节").raw, b"\xAA")
        self.assertEqual(field(r, "未归属的尾部字节").offset, 6)


if __name__ == "__main__":
    unittest.main()
