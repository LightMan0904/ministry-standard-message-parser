"""Unit tests for the JT/T 1078 draft reference signalling profile.

These tests are independent of the engine: every new message is driven directly
through ``decode_schema`` with ``profile="jt1078-signal"``; the two extension
hooks are called directly with a real ``BodyCursor``.  A small engine-level
section checks that the profile wiring and reference-only declaration still
hold end to end.  All payloads are synthetic test vectors.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from msgcheck.diagnostics import (  # noqa: E402
    BODY_TRAILING_BYTES,
    BODY_TRUNCATED,
    INVALID_BCD,
    INVALID_ENCODING,
    PENDING_CONFIRMATION,
    REFERENCE_ONLY,
    RESERVED_BIT,
    UNKNOWN_ENUM,
    UNSUPPORTED_MESSAGE,
)
from msgcheck.jt1078 import PROFILE, REFERENCE_NOTE  # noqa: E402
from msgcheck.jt1078 import signaling  # noqa: E402
from msgcheck.jt1078.signaling import (  # noqa: E402
    EXTENSIONS,
    NEW_MESSAGE_IDS,
    decode_extra_parameter,
    decode_extra_tlv,
    get_extension_schema,
)
from msgcheck.jt808.schemas import REGISTRY  # noqa: E402
from msgcheck.jt808.schemas._base import decode_schema  # noqa: E402
from msgcheck.readers import BodyCursor  # noqa: E402
from msgcheck.report import BODY_FULL, BODY_PARTIAL, BODY_UNSUPPORTED  # noqa: E402


EXPECTED_IDS = frozenset({
    0x9003, 0x1003, 0x1005,
    0x9101, 0x9102, 0x9105,
    0x9205, 0x1205, 0x9201, 0x9202, 0x9206, 0x1206, 0x9207,
    0x9301, 0x9302, 0x9303, 0x9304, 0x9305, 0x9306,
})

EXPECTED_NAMES = {
    0x9003: "查询终端音视频属性",
    0x1003: "终端上传音视频属性",
    0x1005: "终端上传乘客流量",
    0x9101: "实时音视频传输请求",
    0x9102: "音视频实时传输控制",
    0x9105: "实时音视频传输状态通知",
    0x9205: "查询资源列表",
    0x1205: "终端上传音视频资源列表",
    0x9201: "平台下发远程录像回放请求",
    0x9202: "平台下发远程录像回放控制",
    0x9206: "文件上传指令",
    0x1206: "文件上传完成通知",
    0x9207: "文件上传控制",
    0x9301: "云台旋转",
    0x9302: "云台调整焦距控制",
    0x9303: "云台调整光圈控制",
    0x9304: "云台雨刷控制",
    0x9305: "红外补光控制",
    0x9306: "云台变倍控制",
}


# ----------------------------------------------------------------- helpers
def decode(mid: int, body: bytes, *, version: str = "2013", base: int = 0):
    return decode_schema(EXTENSIONS[mid], body, version=version,
                         profile=PROFILE, base_offset=base)


def all_fields(fields):
    out = []
    for f in fields:
        out.append(f)
        out.extend(all_fields(f.children))
    return out


def named_field(res, name: str):
    for f in all_fields(res.fields):
        if f.name == name or f.name.startswith(name):
            return f
    raise AssertionError(f"field {name!r} not found in {[f.name for f in all_fields(res.fields)]}")


def child_field(field, name: str):
    for c in field.children:
        if c.name == name or c.name.startswith(name):
            return c
    raise AssertionError(f"child {name!r} not found in {[c.name for c in field.children]}")


def warnings_of(res):
    return [d for d in res.diagnostics if d.severity == "warning"]


def errors_of(res):
    return [d for d in res.diagnostics if d.severity == "error"]


def codes(res, severity: str | None = None):
    return [d.code for d in res.diagnostics if severity is None or d.severity == severity]


def bcd(digits: str) -> bytes:
    assert len(digits) % 2 == 0 and all("0" <= c <= "9" for c in digits)
    return bytes.fromhex(digits)


# ------------------------------------------------------- message builders
def av_attr(audio=6, channels=2, rate=1, bits=1, frame_len=320, output=1,
            video=98, max_audio=4, max_video=4) -> bytes:
    return (bytes([audio, channels, rate, bits])
            + frame_len.to_bytes(2, "big")
            + bytes([output, video, max_audio, max_video]))


def passenger_body(start="240102030405", end="240102040506", up=12, down=9) -> bytes:
    return bcd(start) + bcd(end) + up.to_bytes(2, "big") + down.to_bytes(2, "big")


def realtime_request(ip=b"198.51.100.1", tcp=8000, udp=8001, channel=1,
                     data_type=0, stream_type=1) -> bytes:
    return (bytes([len(ip)]) + ip + tcp.to_bytes(2, "big") + udp.to_bytes(2, "big")
            + bytes([channel, data_type, stream_type]))


def query_body(channel=0, start="000000000000", end="000000000000",
               alarm=b"\x00" * 8, rtype=0, stream=0, storage=0) -> bytes:
    return (bytes([channel]) + bcd(start) + bcd(end) + alarm
            + bytes([rtype, stream, storage]))


def resource_entry(channel=1, start="240101000000", end="240101010000",
                   alarm=b"\x00" * 8, rtype=0, stream=1, storage=1,
                   size=1048576) -> bytes:
    return (bytes([channel]) + bcd(start) + bcd(end) + alarm
            + bytes([rtype, stream, storage]) + size.to_bytes(4, "big"))


def resource_list(serial=1, entries=(), declared=None) -> bytes:
    n = len(entries) if declared is None else declared
    return serial.to_bytes(2, "big") + n.to_bytes(4, "big") + b"".join(entries)


def playback_request(ip=b"198.51.100.1", tcp=9000, udp=9001, channel=2,
                     av_type=0, stream=0, storage=0, mode=1, speed=4,
                     start="240102030405", end="000000000000") -> bytes:
    return (bytes([len(ip)]) + ip + tcp.to_bytes(2, "big") + udp.to_bytes(2, "big")
            + bytes([channel, av_type, stream, storage, mode, speed])
            + bcd(start) + bcd(end))


def playback_control(channel=1, control=3, speed=5, drag="240501020304") -> bytes:
    return bytes([channel, control, speed]) + bcd(drag)


def ftp_upload(addr=b"addr0009", port=2121, user=b"tester1", pwd=b"testpass",
               path="录像/2026".encode("gbk"), channel=3,
               start="260101000000", end="260101010000",
               alarm=bytes.fromhex("0000000000000005"), rtype=3, stream=0,
               storage=2, task=5) -> bytes:
    return (bytes([len(addr)]) + addr + port.to_bytes(2, "big")
            + bytes([len(user)]) + user
            + bytes([len(pwd)]) + pwd
            + bytes([len(path)]) + path
            + bytes([channel]) + bcd(start) + bcd(end) + alarm
            + bytes([rtype, stream, storage, task]))


def ptz_focus_body(channel=1, control=0) -> bytes:
    return bytes([channel, control])


# =================================================================== registry
class RegistryAndProfileTests(unittest.TestCase):
    def test_extension_table_has_exactly_the_19_new_messages(self):
        self.assertEqual(len(EXPECTED_IDS), 19)
        self.assertEqual(NEW_MESSAGE_IDS, EXPECTED_IDS)
        self.assertEqual(frozenset(EXTENSIONS), EXPECTED_IDS)
        for mid, schema in EXTENSIONS.items():
            self.assertEqual(schema.version, "any")
            self.assertEqual(schema.message_id, mid)
            self.assertEqual(schema.name, "报批稿参考·" + EXPECTED_NAMES[mid])
            self.assertTrue(callable(schema.decoder))
        self.assertEqual(len(set(EXTENSIONS)), 19)

    def test_extensions_are_not_in_the_core_808_registry(self):
        registered_ids = {schema.message_id for schema in REGISTRY.values()}
        self.assertFalse(EXPECTED_IDS & registered_ids)
        for schema in EXTENSIONS.values():
            self.assertNotIn((schema.version, schema.message_id), REGISTRY)
        for mid in (0x8103, 0x0200, 0x0001, 0x8001, 0x0800, 0x0801, 0x8802,
                    0x0802, 0x8803, 0x8804, 0x1001, 0x1205 - 1):
            self.assertNotIn(mid, EXTENSIONS)

    def test_get_extension_schema_is_profile_gated_and_version_independent(self):
        for mid, schema in EXTENSIONS.items():
            for version in ("2013", "2019"):
                self.assertIs(get_extension_schema(version, mid, PROFILE), schema)
            for profile in ("core", "", "JT1078-SIGNAL", "jt1078", "legacy"):
                self.assertIsNone(get_extension_schema("2013", mid, profile))
            self.assertIsNone(get_extension_schema("2013", mid, "core"))
        for mid in (0x8103, 0x0200, 0x0001, 0x8001, 0x0075, 0x007C, 0x1234,
                    0x9103, 0x9203, 0x9204, 0x1001, 0x0002):
            self.assertIsNone(get_extension_schema("2013", mid, PROFILE))

    def test_extension_names_and_disclaimer_are_reference_only(self):
        self.assertEqual(PROFILE, "jt1078-signal")
        self.assertIn("参考", REFERENCE_NOTE)
        self.assertIn("非正式", REFERENCE_NOTE)
        self.assertIn("报批稿参考语义", signaling.__doc__ or "")
        self.assertIn("不是正式标准符合性结论", signaling.__doc__ or "")
        for name in (schema.name for schema in EXTENSIONS.values()):
            self.assertTrue(name.startswith("报批稿参考·"))
            self.assertNotIn("正式", name)
            self.assertNotIn("符合", name)
        # A directly decoded result carries the reference prefix but does not
        # need the engine's profile diagnostic when called outside the engine.
        res = decode(0x9003, b"")
        self.assertTrue(res.name.startswith("报批稿参考·"))
        self.assertNotIn(REFERENCE_ONLY, codes(res))

    def test_hooks_and_core_messages_stay_out_of_extensions(self):
        self.assertNotIn(0x0200, EXTENSIONS)
        self.assertNotIn(0x8103, EXTENSIONS)
        self.assertNotIn(0x0001, EXTENSIONS)  # video-terminal general ack not invented
        self.assertNotIn(0x8001, EXTENSIONS)  # video-platform general ack not invented
        self.assertNotIn(0x9203, EXTENSIONS)
        self.assertNotIn(0x9204, EXTENSIONS)
        self.assertNotIn(0x1206 + 1, EXTENSIONS)
        self.assertNotIn("表18", " ".join(EXPECTED_NAMES.values()))


# ====================================================== attributes / flow
class AttributeAndPassengerTests(unittest.TestCase):
    def test_0x9003_empty_body_is_full_and_trailing_bytes_are_not_full(self):
        res = decode(0x9003, b"")
        self.assertEqual(res.name, "报批稿参考·查询终端音视频属性")
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.fields, [])
        self.assertEqual(res.diagnostics, [])

        res_tail = decode(0x9003, b"\x01", base=12)
        self.assertEqual(res_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(res_tail), [BODY_TRAILING_BYTES])
        self.assertEqual(len(res_tail.fields), 1)
        self.assertEqual(res_tail.fields[0].name, "未归属的尾部字节")
        self.assertEqual(res_tail.fields[0].raw, b"\x01")
        self.assertEqual(res_tail.fields[0].offset, 12)
        self.assertEqual(decode(0x9003, b"", version="2019").status, BODY_FULL)

    def test_0x1003_valid_all_fields_and_offsets(self):
        res = decode(0x1003, av_attr(), base=20)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        expected = [
            ("输入音频编码方式", 6, 0, 1),
            ("输入音频声道数", 2, 1, 1),
            ("输入音频采样率", 1, 2, 1),
            ("输入音频采样位数", 1, 3, 1),
            ("音频帧长度", 320, 4, 2),
            ("是否支持音频输出", 1, 6, 1),
            ("视频编码方式", 98, 7, 1),
            ("终端支持的最大音频物理通道数量", 4, 8, 1),
            ("终端支持的最大视频物理通道数量", 4, 9, 1),
        ]
        self.assertEqual(len(res.fields), len(expected))
        for field, (name, value, rel, length) in zip(res.fields, expected):
            self.assertEqual(field.name, name)
            self.assertEqual(field.value, value)
            self.assertEqual(field.offset, 20 + rel)
            self.assertEqual(field.length, length)
            self.assertEqual(field.raw, av_attr()[rel:rel + length])
        by = {f.name: f for f in res.fields}
        self.assertIn("G.711A", by["输入音频编码方式"].note)
        self.assertIn("H.264", by["视频编码方式"].note)
        self.assertIn("22.05 kHz", by["输入音频采样率"].note)
        self.assertIn("16 位", by["输入音频采样位数"].note)
        self.assertIn("支持", by["是否支持音频输出"].note)
        self.assertIn("4,294,967,295", by["音频帧长度"].note)
        self.assertIn("WORD", by["音频帧长度"].note)
        self.assertIn("不据此硬拒", by["音频帧长度"].note)
        self.assertEqual(decode(0x1003, av_attr(), version="2019").status, BODY_FULL)

    def test_0x1003_truncation_and_trailing(self):
        # decode_with appends any unconsumed bytes as an "error tail" raw
        # field after BodyError; count it as the preservation field it is.
        for cut, count in ((0, 0), (1, 1), (5, 5), (9, 8)):
            body = av_attr()[:cut]
            res = decode(0x1003, body, base=7)
            self.assertEqual(res.status, BODY_PARTIAL, cut)
            self.assertEqual(codes(res, "error"), [BODY_TRUNCATED], cut)
            self.assertEqual(len(res.fields), count, cut)
            if cut == 5:
                self.assertEqual(res.fields[-1].name, "错误后未继续解析的字节")
        res = decode(0x1003, av_attr()[:-1], base=7)
        self.assertEqual(len(res.fields), 8)
        self.assertEqual(errors_of(res)[0].start, 7 + 9)

        res_tail = decode(0x1003, av_attr() + b"\x99", base=5)
        self.assertEqual(res_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(res_tail), [BODY_TRAILING_BYTES])
        self.assertEqual(len(res_tail.fields), 10)
        tail = res_tail.fields[-1]
        self.assertEqual((tail.name, tail.raw, tail.offset), ("未归属的尾部字节", b"\x99", 5 + 10))

    def test_0x1003_codec_table_19_categories(self):
        # All 28 audio codecs are accepted for the audio field without warnings,
        # and the four named video codecs for the video field.
        for code in range(1, 29):
            res = decode(0x1003, av_attr(audio=code))
            self.assertEqual(res.status, BODY_FULL, code)
            self.assertEqual(res.diagnostics, [], code)
            self.assertIn("（音频）", res.fields[0].note, code)
        for code, name in ((1, "G.721"), (6, "G.711A"), (9, "G.729A"), (19, "AAC"),
                           (24, "AACLC"), (28, "AMR")):
            self.assertIn(name, decode(0x1003, av_attr(audio=code)).fields[0].note)
        for code, name in ((98, "H.264"), (99, "H.265"), (100, "AVS"), (101, "SVAC")):
            res = decode(0x1003, av_attr(video=code))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])
            self.assertIn(name, res.fields[6].note)
            self.assertIn("（视频）", res.fields[6].note)
        # A video/system code in the audio field and audio/system code in the
        # video field are suspicious: warning, original value kept.
        for code, label in ((91, "透传"), (98, "H.264"), (99, "H.265"), (100, "AVS"), (101, "SVAC")):
            res = decode(0x1003, av_attr(audio=code))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(codes(res), [UNKNOWN_ENUM], code)
            self.assertEqual(res.fields[0].value, code)
            self.assertIn(label, res.fields[0].note)
            self.assertEqual(warnings_of(res)[0].start, 0)
        for code, label in ((1, "G.721"), (6, "G.711A"), (91, "透传")):
            res = decode(0x1003, av_attr(video=code))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(codes(res), [UNKNOWN_ENUM], code)
            self.assertEqual(res.fields[6].value, code)
            self.assertIn(label, res.fields[6].note)
            self.assertEqual(warnings_of(res)[0].start, 7)

    def test_0x1003_reserved_and_custom_codec_values(self):
        for code in (0, 29, 90, 92, 97, 102, 110, 128, 255):
            res = decode(0x1003, av_attr(audio=code))
            self.assertEqual(res.status, BODY_FULL, code)
            self.assertEqual(codes(res), [UNKNOWN_ENUM], code)
            self.assertEqual(res.fields[0].value, code)
            self.assertIn("保留/未定义", res.fields[0].note)
            res_v = decode(0x1003, av_attr(video=code))
            self.assertEqual(codes(res_v), [UNKNOWN_ENUM], code)
            self.assertEqual(res_v.fields[6].value, code)
        for code in (111, 120, 127):
            res = decode(0x1003, av_attr(audio=code, video=code))
            self.assertEqual(res.status, BODY_FULL, code)
            self.assertEqual(res.diagnostics, [], code)
            self.assertEqual(res.fields[0].value, code)
            self.assertEqual(res.fields[6].value, code)
            self.assertIn("自定义", res.fields[0].note)
            self.assertIn("自定义", res.fields[6].note)

    def test_0x1003_unknown_simple_enums_warn_and_keep_raw(self):
        res = decode(0x1003, av_attr(rate=9, bits=7, output=2), base=7)
        self.assertEqual(res.status, BODY_FULL)
        warn = warnings_of(res)
        self.assertEqual([(d.code, d.start) for d in warn],
                         [(UNKNOWN_ENUM, 7 + 2), (UNKNOWN_ENUM, 7 + 3), (UNKNOWN_ENUM, 7 + 6)])
        self.assertEqual([res.fields[i].value for i in (2, 3, 5)], [9, 7, 2])
        self.assertIn("3：48 kHz", res.fields[2].note)
        self.assertIn("2：32 位", res.fields[3].note)
        self.assertIn("1：支持", res.fields[5].note)

    def test_0x1003_audio_frame_length_word_flaw_boundaries(self):
        # Range printed as 1..4,294,967,295 while the wire type is WORD:
        # decode WORD, do not reject large WORD values, just annotate.
        for value, note_part in ((0xFFFF, None), (0x8000, None), (1, None)):
            res = decode(0x1003, av_attr(frame_len=value))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            f = res.fields[4]
            self.assertEqual(f.value, value)
            self.assertEqual(f.length, 2)
            self.assertIn("4,294,967,295", f.note)
            self.assertIn("WORD", f.note)
            self.assertIn("不据此硬拒", f.note)
            if value == 0xFFFF:
                self.assertNotIn("低于原文下限", f.note)
        res0 = decode(0x1003, av_attr(frame_len=0))
        self.assertEqual(res0.status, BODY_FULL)
        self.assertEqual(res0.diagnostics, [])
        self.assertEqual(res0.fields[4].value, 0)
        self.assertIn("低于原文下限 1", res0.fields[4].note)

    def test_0x1005_valid_and_truncation(self):
        body = passenger_body()
        self.assertEqual(len(body), 16)
        res = decode(0x1005, body, base=10)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        expected = [("起始时间", "240102030405", 0, 6), ("结束时间", "240102040506", 6, 6),
                    ("上车人数", 12, 12, 2), ("下车人数", 9, 14, 2)]
        for f, (name, value, rel, length) in zip(res.fields, expected):
            self.assertEqual((f.name, f.value, f.offset, f.length), (name, value, 10 + rel, length))
        self.assertIn("GMT+8", res.fields[0].note)

        res_short = decode(0x1005, body[:-1], base=3)
        self.assertEqual(res_short.status, BODY_PARTIAL)
        self.assertEqual(codes(res_short, "error"), [BODY_TRUNCATED])
        self.assertEqual([f.name for f in res_short.fields],
                         ["起始时间", "结束时间", "上车人数", "错误后未继续解析的字节"])
        self.assertEqual(res_short.fields[-1].raw, body[14:15])
        self.assertEqual(res_short.fields[-1].offset, 3 + 14)
        self.assertEqual(errors_of(res_short)[0].start, 3 + 14)

        res_empty = decode(0x1005, b"")
        self.assertEqual(res_empty.status, BODY_PARTIAL)
        self.assertEqual(codes(res_empty, "error"), [BODY_TRUNCATED])
        self.assertEqual(res_empty.fields, [])

        res_tail = decode(0x1005, body + b"\x00", base=2)
        self.assertEqual(res_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(res_tail), [BODY_TRAILING_BYTES])
        self.assertEqual(res_tail.fields[-1].offset, 2 + 16)
        self.assertEqual(res_tail.fields[-1].raw, b"\x00")

    def test_0x1005_invalid_bcd_is_error_and_preserves_raw(self):
        bad = bytes.fromhex("24010203040A") + bcd("240102040506") + (12).to_bytes(2, "big") + (9).to_bytes(2, "big")
        res = decode(0x1005, bad, base=10)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(codes(res, "error"), [INVALID_BCD])
        self.assertEqual(len(res.fields), 2)
        self.assertEqual(res.fields[0].name, "起始时间")
        self.assertEqual(res.fields[0].raw, bad[:6])
        self.assertEqual(res.fields[0].value, "24010203040A")
        self.assertEqual(res.fields[1].name, "错误后未继续解析的字节")
        self.assertEqual(res.fields[1].raw, bad[6:])
        self.assertEqual(errors_of(res)[0].start, 10)


# ============================================================ realtime 5.5
class RealtimeSignallingTests(unittest.TestCase):
    def test_0x9101_valid_variable_length(self):
        body = realtime_request()
        self.assertEqual(len(body), 20)
        res = decode(0x9101, body, base=12)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        expected = [
            ("服务器IP地址长度", 12, 1, 0),
            ("服务器IP地址", "198.51.100.1", 12, 1),
            ("服务器视频通道监听端口号（TCP）", 8000, 2, 13),
            ("服务器视频通道监听端口号（UDP）", 8001, 2, 15),
            ("逻辑通道号", 1, 1, 17),
            ("数据类型", 0, 1, 18),
            ("码流类型", 1, 1, 19),
        ]
        self.assertEqual(len(res.fields), len(expected))
        for f, (name, value, length, rel) in zip(res.fields, expected):
            self.assertEqual(f.name, name)
            self.assertEqual(f.value, value)
            self.assertEqual(f.length, length)
            self.assertEqual(f.offset, 12 + rel)
            self.assertEqual(f.raw, body[rel:rel + length])
        self.assertEqual(res.fields[1].raw, b"198.51.100.1")
        self.assertIn("音视频", res.fields[5].note)
        self.assertIn("子码流", res.fields[6].note)
        self.assertIn("表2", res.fields[4].note)

    def test_0x9101_zero_length_ip_and_enum_mappings(self):
        body = realtime_request(ip=b"", tcp=1000, udp=1001, channel=2, data_type=5, stream_type=0)
        self.assertEqual(len(body), 8)
        res = decode(0x9101, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        by = {f.name: f for f in res.fields}
        self.assertEqual(by["服务器IP地址"].raw, b"")
        self.assertEqual(by["服务器IP地址"].value, "")
        self.assertEqual(by["服务器IP地址"].offset, 1)
        self.assertEqual(by["服务器IP地址"].length, 0)
        self.assertEqual(by["服务器视频通道监听端口号（TCP）"].offset, 1)
        self.assertIn("透传", by["数据类型"].note)
        self.assertIn("主码流", by["码流类型"].note)

        data_labels = ["音视频", "视频", "双向对讲", "监听", "中心广播", "透传"]
        for value, label in enumerate(data_labels):
            res = decode(0x9101, realtime_request(ip=b"", data_type=value))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertEqual(res.fields[5].value, value)
            self.assertIn(label, res.fields[5].note)
        for value, label in enumerate(["主码流", "子码流"]):
            res = decode(0x9101, realtime_request(ip=b"", stream_type=value))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [])
            self.assertEqual(res.fields[6].value, value)
            self.assertIn(label, res.fields[6].note)

    def test_0x9101_strict_length_check(self):
        body = realtime_request()  # n=12 -> 20 bytes
        for bad, code in ((body[:-1], BODY_TRUNCATED), (body + b"\x00", BODY_TRAILING_BYTES),
                          (bytes([11]) + body[1:], BODY_TRAILING_BYTES),
                          (bytes([13]) + body[1:], BODY_TRUNCATED),
                          (bytes([255]) + b"1.2.3.4", BODY_TRUNCATED),
                          (b"", BODY_TRUNCATED)):
            res = decode(0x9101, bad, base=6)
            self.assertEqual(res.status, BODY_PARTIAL, bad[:1])
            self.assertEqual(codes(res, "error"), [code], bad[:1])
            if bad:
                self.assertEqual([f.name for f in res.fields], ["错误后未继续解析的字节"], bad[:1])
                self.assertEqual(res.fields[0].raw, bad)
                self.assertEqual(res.fields[0].offset, 6)
            else:
                self.assertEqual(res.fields, [])
            self.assertEqual(errors_of(res)[0].start, 6)
        # The declared length field is the sole determinant: n=12 but only 19 bytes.
        res = decode(0x9101, body[:-1])
        self.assertIn("n=12", errors_of(res)[0].message)
        self.assertIn("20", errors_of(res)[0].message)

    def test_0x9101_unknown_enums_warn_and_invalid_ip_text(self):
        res = decode(0x9101, realtime_request(data_type=6, stream_type=2), base=4)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(res)],
                         [(UNKNOWN_ENUM, 4 + 18), (UNKNOWN_ENUM, 4 + 19)])
        self.assertEqual((res.fields[5].value, res.fields[6].value), (6, 2))
        self.assertIn("0：音视频", res.fields[5].note)
        self.assertIn("1：子码流", res.fields[6].note)

        bad_ip = realtime_request(ip=b"\xff\xfe", tcp=1, udp=2, channel=1, data_type=0, stream_type=1)
        self.assertEqual(len(bad_ip), 10)
        res = decode(0x9101, bad_ip, base=3)
        self.assertEqual(res.status, BODY_PARTIAL)
        self.assertEqual(codes(res, "error"), [INVALID_ENCODING])
        self.assertEqual(errors_of(res)[0].start, 3 + 1)
        ip_field = res.fields[1]
        self.assertTrue(ip_field.name.startswith("服务器IP地址（解码失败"))
        self.assertEqual(ip_field.raw, b"\xff\xfe")
        self.assertEqual(ip_field.value, "FF FE")
        # Later fixed fields are still readable; structure was length-checked.
        self.assertEqual(len(res.fields), 7)
        self.assertEqual(res.fields[4].value, 1)  # logical channel
        self.assertEqual(res.fields[5].value, 0)  # data type

    def test_0x9102_valid_and_conditional_notes(self):
        res = decode(0x9102, bytes([1, 0, 2, 0]), base=8)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual([f.name for f in res.fields],
                         ["逻辑通道号", "控制指令", "关闭音视频类型", "切换码流类型"])
        self.assertEqual([f.value for f in res.fields], [1, 0, 2, 0])
        self.assertEqual([f.offset for f in res.fields], [8, 9, 10, 11])
        self.assertIn("关闭音视频传输指令", res.fields[1].note)
        self.assertIn("只关闭该通道有关的视频", res.fields[2].note)
        self.assertNotIn("未规定", res.fields[2].note)  # control=0: close type relevant
        self.assertIn("仅控制指令为 1", res.fields[3].note)
        self.assertIn("原文未规定", res.fields[3].note)
        self.assertIn("不硬拒", res.fields[3].note)

        # control=1: switch stream relevant, close type is the unrelated field.
        res1 = decode(0x9102, bytes([3, 1, 1, 1]))
        self.assertEqual(res1.status, BODY_FULL)
        self.assertEqual(res1.diagnostics, [])
        self.assertIn("仅控制指令为 0", res1.fields[2].note)
        self.assertIn("原文未规定", res1.fields[2].note)
        self.assertNotIn("未规定", res1.fields[3].note)
        self.assertIn("切换码流", res1.fields[1].note)

        # Unrelated fields set to a known non-zero value are NOT rejected.
        res2 = decode(0x9102, bytes([2, 2, 2, 1]))
        self.assertEqual(res2.status, BODY_FULL)
        self.assertEqual(res2.diagnostics, [])
        self.assertEqual([f.value for f in res2.fields], [2, 2, 2, 1])
        self.assertIn("仅控制指令为 0", res2.fields[2].note)
        self.assertIn("仅控制指令为 1", res2.fields[3].note)

    def test_0x9102_enum_mappings_unknown_and_lengths(self):
        controls = ["关闭音视频传输指令", "切换码流", "暂停该通道所有流的发送",
                    "恢复暂停前流的发送", "关闭双向对讲"]
        for value, label in enumerate(controls):
            res = decode(0x9102, bytes([1, value, 0, 0]))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertEqual(res.fields[1].value, value)
            self.assertIn(label, res.fields[1].note)
        close_labels = ["关闭该通道有关的音视频数据", "只关闭该通道有关的音频", "只关闭该通道有关的视频"]
        for value, label in enumerate(close_labels):
            res = decode(0x9102, bytes([1, 0, value, 0]))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[2].note)
        for value, label in enumerate(["主码流", "子码流"]):
            res = decode(0x9102, bytes([1, 1, 0, value]))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[3].note)

        res = decode(0x9102, bytes([1, 9, 3, 2]), base=4)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(res)],
                         [(UNKNOWN_ENUM, 5), (UNKNOWN_ENUM, 6), (UNKNOWN_ENUM, 7)])
        self.assertEqual([f.value for f in res.fields], [1, 9, 3, 2])
        self.assertIn("0：关闭音视频传输指令", res.fields[1].note)

        for cut in (0, 1, 3):
            short = bytes([1, 0, 2, 0])[:cut]
            r = decode(0x9102, short, base=3)
            self.assertEqual(r.status, BODY_PARTIAL, cut)
            self.assertEqual(codes(r, "error"), [BODY_TRUNCATED], cut)
            self.assertEqual(len(r.fields), cut, cut)
        r_tail = decode(0x9102, bytes([1, 0, 2, 0, 9]), base=3)
        self.assertEqual(r_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(r_tail), [BODY_TRAILING_BYTES])
        self.assertEqual((r_tail.fields[-1].raw, r_tail.fields[-1].offset), (b"\x09", 3 + 4))

    def test_0x9105_loss_rate_raw_only(self):
        res = decode(0x9105, bytes([1, 5]), base=4)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual([(f.name, f.value, f.offset, f.length) for f in res.fields],
                         [("逻辑通道号", 1, 4, 1), ("丢包率", 5, 5, 1)])
        note = res.fields[1].note
        self.assertIn("BYTE", note)
        self.assertIn("原文数值×100取整", note)
        self.assertIn("口径未定", note)
        self.assertIn("不换算", note)
        self.assertIn("不判定", note)
        # No derived percentage/integer is substituted for the raw byte.
        self.assertEqual(res.fields[1].value, 5)
        self.assertEqual(res.fields[1].raw, b"\x05")
        for loss in (0, 1, 100, 255):
            r = decode(0x9105, bytes([1, loss]))
            self.assertEqual(r.status, BODY_FULL, loss)
            self.assertEqual(r.diagnostics, [], loss)
            self.assertEqual(r.fields[1].value, loss)

        r_short = decode(0x9105, b"\x01", base=2)
        self.assertEqual(r_short.status, BODY_PARTIAL)
        self.assertEqual(codes(r_short, "error"), [BODY_TRUNCATED])
        self.assertEqual(len(r_short.fields), 1)
        r_empty = decode(0x9105, b"")
        self.assertEqual(r_empty.status, BODY_PARTIAL)
        self.assertEqual(r_empty.fields, [])
        r_tail = decode(0x9105, bytes([1, 5, 0]), base=2)
        self.assertEqual(r_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(r_tail), [BODY_TRAILING_BYTES])
        self.assertEqual((r_tail.fields[-1].raw, r_tail.fields[-1].offset), (b"\x00", 2 + 2))


# ================================================== history / playback 5.6
class ResourceAndPlaybackTests(unittest.TestCase):
    def test_0x9205_valid_fields_offsets_and_hex_alarm(self):
        body = query_body(channel=0, start="000000000000", end="250630235959",
                          alarm=bytes.fromhex("0000008000000001"), rtype=3, stream=0, storage=0)
        self.assertEqual(len(body), 24)
        res = decode(0x9205, body, base=0)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        expected = [
            ("逻辑通道号", 0, 1, 0), ("开始时间", "000000000000", 6, 1),
            ("结束时间", "250630235959", 6, 7), ("报警标志", "0x0000008000000001", 8, 13),
            ("音视频资源类型", 3, 1, 21), ("码流类型", 0, 1, 22), ("存储器类型", 0, 1, 23),
        ]
        self.assertEqual(len(res.fields), len(expected))
        for f, (name, value, length, rel) in zip(res.fields, expected):
            self.assertEqual((f.name, f.value, f.length, f.offset), (name, value, length, rel))
            self.assertEqual(f.raw, body[rel:rel + length])
        self.assertIn("0 表示所有通道", res.fields[0].note)
        self.assertIn("无起始时间条件", res.fields[1].note)
        self.assertIn("当前全 0＝无起始时间条件", res.fields[1].note)
        self.assertNotIn("当前全 0", res.fields[2].note)
        self.assertIn("无终止时间条件", res.fields[2].note)
        alarm_note = res.fields[3].note
        self.assertIn("表18", alarm_note)
        self.assertIn("表13", alarm_note)
        self.assertIn("不拆位", alarm_note)
        self.assertIn("视频或音视频", res.fields[4].note)
        self.assertIn("所有码流", res.fields[5].note)
        self.assertIn("所有存储器", res.fields[6].note)

    def test_0x9205_alarm_is_raw_64_bit_hex_only(self):
        for alarm in (b"\x00" * 8, b"\xff" * 8, bytes.fromhex("FFFFFFFF00000000")):
            res = decode(0x9205, query_body(alarm=alarm))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [])  # high bits are never "corrected"
            f = res.fields[3]
            self.assertEqual(f.value, "0x" + alarm.hex().upper())
            self.assertEqual(f.raw, alarm)
            self.assertEqual(f.length, 8)
        # Non-zero channel and time: no "current all zero" annotation is added.
        res = decode(0x9205, query_body(channel=2, start="240101000000", end="240101010000"))
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.fields[0].value, 2)
        self.assertNotIn("当前全 0", res.fields[1].note)
        self.assertEqual(res.fields[1].value, "240101000000")

    def test_0x9205_enum_mappings_unknown_and_lengths(self):
        for value, label in enumerate(["音视频", "音频", "视频", "视频或音视频"]):
            res = decode(0x9205, query_body(rtype=value))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[4].note)
        for value, label in enumerate(["所有码流", "主码流", "子码流"]):
            res = decode(0x9205, query_body(stream=value))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[5].note)
        for value, label in enumerate(["所有存储器", "主存储器", "灾备存储器"]):
            res = decode(0x9205, query_body(storage=value))
            self.assertEqual(res.status, BODY_FULL)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[6].note)

        res = decode(0x9205, query_body(rtype=4, stream=3, storage=5), base=20)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(res)],
                         [(UNKNOWN_ENUM, 20 + 21), (UNKNOWN_ENUM, 20 + 22), (UNKNOWN_ENUM, 20 + 23)])
        self.assertEqual([res.fields[i].value for i in (4, 5, 6)], [4, 3, 5])

        body = query_body()
        r_short = decode(0x9205, body[:-1], base=4)
        self.assertEqual(r_short.status, BODY_PARTIAL)
        self.assertEqual(codes(r_short, "error"), [BODY_TRUNCATED])
        self.assertEqual(len(r_short.fields), 6)
        r_empty = decode(0x9205, b"")
        self.assertEqual((r_empty.status, r_empty.fields), (BODY_PARTIAL, []))
        r_tail = decode(0x9205, body + b"\x00", base=4)
        self.assertEqual(r_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(r_tail), [BODY_TRAILING_BYTES])
        self.assertEqual((r_tail.fields[-1].raw, r_tail.fields[-1].offset), (b"\x00", 4 + 24))

        bad = (bytes([0]) + bytes.fromhex("24010A030405") + bcd("000000000000")
               + bytes(8) + bytes([0, 0, 0]))
        r_bad = decode(0x9205, bad, base=10)
        self.assertEqual(r_bad.status, BODY_PARTIAL)
        self.assertEqual(codes(r_bad, "error"), [INVALID_BCD])
        self.assertEqual([f.name for f in r_bad.fields],
                         ["逻辑通道号", "开始时间", "错误后未继续解析的字节"])
        self.assertEqual(named_field(r_bad, "开始时间").raw, bytes.fromhex("24010A030405"))
        self.assertEqual(r_bad.fields[-1].raw, bad[7:])
        self.assertEqual(errors_of(r_bad)[0].start, 10 + 1)

    def test_0x1205_zero_and_multi_entry_valid(self):
        res0 = decode(0x1205, resource_list(0x1234, []), base=6)
        self.assertEqual(res0.status, BODY_FULL)
        self.assertEqual(res0.diagnostics, [])
        self.assertEqual([(f.name, f.value, f.offset, f.length) for f in res0.fields],
                         [("流水号", 0x1234, 6, 2), ("音视频资源总数", 0, 8, 4)])
        self.assertIn("没有满足条件的资源", res0.fields[1].note)
        self.assertNotIn("符合", res0.fields[1].note)
        for key in ("0x9205", "0x9201", "单帧", "不做判定"):
            self.assertIn(key, res0.fields[0].note)

        e1 = resource_entry(channel=1, start="240101000000", end="240101010000",
                            alarm=b"\x00" * 8, rtype=0, stream=1, storage=1, size=1048576)
        e2 = resource_entry(channel=2, start="240102000000", end="240102020000",
                            alarm=bytes.fromhex("0000000100000002"), rtype=2, stream=2, storage=2, size=0)
        body = resource_list(1, [e1, e2])
        self.assertEqual(len(body), 62)
        res = decode(0x1205, body, base=10)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual([f.name for f in res.fields],
                         ["流水号", "音视频资源总数", "音视频资源[1]", "音视频资源[2]"])
        self.assertEqual([f.offset for f in res.fields], [10, 12, 16, 44])
        self.assertEqual([f.length for f in res.fields], [2, 4, 28, 28])
        self.assertEqual([f.value for f in res.fields[:2]], [1, 2])

        child_names = ["逻辑通道号", "开始时间", "结束时间", "报警标志",
                       "音视频资源类型", "码流类型", "存储器类型", "文件大小"]
        rels = [0, 1, 7, 13, 21, 22, 23, 24]
        lengths = [1, 6, 6, 8, 1, 1, 1, 4]
        g1, g2 = res.fields[2], res.fields[3]
        self.assertEqual([c.name for c in g1.children], child_names)
        self.assertEqual([c.name for c in g2.children], child_names)
        self.assertEqual([c.offset - g1.offset for c in g1.children], rels)
        self.assertEqual([c.offset - g2.offset for c in g2.children], rels)
        self.assertEqual([c.length for c in g1.children], lengths)
        vals1 = [1, "240101000000", "240101010000", "0x0000000000000000", 0, 1, 1, 1048576]
        vals2 = [2, "240102000000", "240102020000", "0x0000000100000002", 2, 2, 2, 0]
        self.assertEqual([c.value for c in g1.children], vals1)
        self.assertEqual([c.value for c in g2.children], vals2)
        self.assertEqual(g1.raw, e1)
        self.assertEqual(g2.raw, e2)
        self.assertIn("音视频", g1.children[4].note)
        self.assertIn("主码流", g1.children[5].note)
        self.assertIn("主存储器", g1.children[6].note)
        self.assertIn("视频", g2.children[4].note)
        self.assertIn("子码流", g2.children[5].note)
        self.assertIn("灾备存储器", g2.children[6].note)
        self.assertIn("字节", g1.children[7].note)

    def test_0x1205_strict_length_and_huge_declared_count(self):
        entry = resource_entry()
        good = resource_list(7, [entry], declared=1)

        huge = resource_list(7, [], declared=0xFFFFFFFF)
        res_huge = decode(0x1205, huge, base=4)
        self.assertEqual(res_huge.status, BODY_PARTIAL)
        self.assertEqual(codes(res_huge, "error"), [BODY_TRUNCATED])
        self.assertEqual([f.name for f in res_huge.fields], ["流水号", "音视频资源总数"])
        self.assertEqual(res_huge.fields[1].value, 0xFFFFFFFF)
        self.assertIn("N=4294967295", errors_of(res_huge)[0].message)
        self.assertNotIn("音视频资源[1]", [f.name for f in res_huge.fields])

        short = decode(0x1205, good[:-1], base=4)  # N=1, 27 bytes of entry
        self.assertEqual(short.status, BODY_PARTIAL)
        self.assertEqual(codes(short, "error"), [BODY_TRUNCATED])
        self.assertEqual([f.name for f in short.fields], ["流水号", "音视频资源总数", "错误后未继续解析的字节"])
        self.assertEqual(short.fields[-1].raw, good[6:-1])
        self.assertEqual(short.fields[-1].offset, 4 + 6)
        self.assertEqual(errors_of(short)[0].start, 4 + 6)

        long_body = decode(0x1205, good + b"\x00", base=4)  # N=1 but 29 bytes of entry
        self.assertEqual(long_body.status, BODY_PARTIAL)
        self.assertEqual(codes(long_body, "error"), [BODY_TRAILING_BYTES])
        self.assertEqual(long_body.fields[-1].raw, good[6:] + b"\x00")
        self.assertEqual(errors_of(long_body)[0].start, 4 + 34)

        zero_plus = decode(0x1205, resource_list(1, []) + b"\x00", base=0)
        self.assertEqual(zero_plus.status, BODY_PARTIAL)
        self.assertEqual(codes(zero_plus, "error"), [BODY_TRAILING_BYTES])
        self.assertEqual(zero_plus.fields[-1].raw, b"\x00")
        self.assertEqual(zero_plus.fields[-1].offset, 6)

        declared_zero = decode(0x1205, resource_list(1, [entry], declared=0), base=0)
        self.assertEqual(declared_zero.status, BODY_PARTIAL)
        self.assertEqual(codes(declared_zero, "error"), [BODY_TRAILING_BYTES])
        self.assertEqual(declared_zero.fields[-1].raw, entry)

        # cut=1: only 1 of 2 serial bytes -> error tail raw; cut=5: serial read,
        # 3 of 4 count bytes -> error tail raw; cut=2: serial only; cut=0: none.
        for cut, count in ((0, 0), (1, 1), (2, 1), (5, 2)):
            r = decode(0x1205, good[:cut], base=3)
            self.assertEqual(r.status, BODY_PARTIAL, cut)
            self.assertEqual(codes(r, "error"), [BODY_TRUNCATED], cut)
            self.assertEqual(len(r.fields), count, cut)
            if cut in (1, 5):
                self.assertEqual(r.fields[-1].name, "错误后未继续解析的字节")
                self.assertEqual(r.fields[-1].raw, good[:cut] if cut == 1 else good[2:cut])

    def test_0x1205_per_message_enums_unknown_values_and_invalid_bcd(self):
        bad_enum = resource_entry(rtype=3, stream=0, storage=0)
        res = decode(0x1205, resource_list(1, [bad_enum]), base=10)
        self.assertEqual(res.status, BODY_FULL)
        warns = warnings_of(res)
        self.assertEqual([(d.code, d.start) for d in warns],
                         [(UNKNOWN_ENUM, 10 + 6 + 21), (UNKNOWN_ENUM, 10 + 6 + 22), (UNKNOWN_ENUM, 10 + 6 + 23)])
        g = res.fields[2]
        self.assertEqual([c.value for c in g.children[4:7]], [3, 0, 0])
        self.assertIn("0：音视频；1：音频；2：视频", g.children[4].note)
        self.assertNotIn("3：", g.children[4].note)
        # Table 23 defines only 1/2 for stream and storage: 0 is unknown here,
        # even though the query message 0x9205 uses 0 for "all".
        self.assertIn("1：主码流；2：子码流", g.children[5].note)
        self.assertNotIn("所有", g.children[5].note)
        self.assertNotIn("0：", g.children[5].note)
        self.assertIn("1：主存储器；2：灾备存储器", g.children[6].note)
        self.assertNotIn("0：", g.children[6].note)

        bad_entry = bytearray(resource_entry())
        bad_entry[1] = 0xFA  # first byte of start time
        res_bad = decode(0x1205, resource_list(1, [bytes(bad_entry)]), base=10)
        self.assertEqual(res_bad.status, BODY_PARTIAL)
        self.assertEqual(codes(res_bad, "error"), [INVALID_BCD])
        self.assertEqual(errors_of(res_bad)[0].start, 10 + 6 + 1)
        g = res_bad.fields[2]
        self.assertEqual(len(g.children), 8)
        self.assertTrue(g.children[1].name.startswith("开始时间"))
        self.assertEqual(g.children[1].raw, b"\xfa\x01\x01\x00\x00\x00")
        self.assertEqual(g.children[2].value, "240101010000")
        self.assertEqual(g.children[7].value, 1048576)

    def test_0x9201_valid_and_zero_length_ip(self):
        body = playback_request()
        self.assertEqual(len(body), 35)
        res = decode(0x9201, body, base=0)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        expected = [
            ("服务器IP地址长度", 12, 1, 0), ("服务器IP地址", "198.51.100.1", 12, 1),
            ("服务器音视频通道监听端口号（TCP）", 9000, 2, 13),
            ("服务器音视频通道监听端口号（UDP）", 9001, 2, 15),
            ("逻辑通道号", 2, 1, 17), ("音视频类型", 0, 1, 18),
            ("码流类型", 0, 1, 19), ("存储器类型", 0, 1, 20),
            ("回放方式", 1, 1, 21), ("快进或快退倍数", 4, 1, 22),
            ("开始时间", "240102030405", 6, 23), ("结束时间", "000000000000", 6, 29),
        ]
        self.assertEqual(len(res.fields), len(expected))
        for f, (name, value, length, rel) in zip(res.fields, expected):
            self.assertEqual((f.name, f.value, f.length, f.offset), (name, value, length, rel))
            self.assertEqual(f.raw, body[rel:rel + length])
        by = {f.name: f for f in res.fields}
        self.assertIn("不使用 TCP 传输时置 0", by["服务器音视频通道监听端口号（TCP）"].note)
        self.assertIn("不使用 UDP 传输时置 0", by["服务器音视频通道监听端口号（UDP）"].note)
        self.assertIn("只传输音频", by["码流类型"].note)
        self.assertIn("快进回放", by["回放方式"].note)
        self.assertIn("此字段有效", by["快进或快退倍数"].note)
        self.assertIn("开始时间", by["开始时间"].note)
        self.assertIn("一直回放", by["结束时间"].note)

        minimal = playback_request(ip=b"", tcp=0, udp=0, channel=1, av_type=0, stream=1,
                                   storage=1, mode=0, speed=0,
                                   start="000000000000", end="000000000000")
        self.assertEqual(len(minimal), 23)
        res0 = decode(0x9201, minimal, base=0)
        self.assertEqual(res0.status, BODY_FULL)
        self.assertEqual(res0.diagnostics, [])
        self.assertEqual(len(res0.fields), 12)
        self.assertEqual((res0.fields[1].raw, res0.fields[1].value), (b"", ""))
        self.assertEqual((res0.fields[2].offset, res0.fields[3].offset), (1, 3))
        self.assertEqual((res0.fields[4].offset, res0.fields[8].offset, res0.fields[9].offset), (5, 9, 10))
        self.assertEqual((res0.fields[10].offset, res0.fields[11].offset), (11, 17))
        speed = res0.fields[9]
        self.assertEqual(speed.value, 0)
        self.assertIn("原文要求此字段置 0", speed.note)
        self.assertIn("实得 0", speed.note)
        self.assertIn("当前为 0", speed.note)
        self.assertIn("全 0 表示一直回放", res0.fields[11].note)

    def test_0x9201_single_frame_and_conditional_fields_are_not_rejected(self):
        # mode=4 single frame upload: start is the single-frame time, end is
        # invalid but still shown as-is; speed must be 0 by the text.
        body = playback_request(ip=b"", tcp=0, udp=0, channel=1, av_type=2, stream=0,
                                storage=0, mode=4, speed=0,
                                start="240601010203", end="240601010204")
        res = decode(0x9201, body)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        by = {f.name: f for f in res.fields}
        self.assertEqual(by["开始时间"].value, "240601010203")
        self.assertEqual(by["结束时间"].value, "240601010204")
        self.assertIn("单帧上传时间", by["开始时间"].note)
        self.assertIn("无效", by["结束时间"].note)
        self.assertIn("仅展示原值", by["结束时间"].note)
        self.assertIn("原文要求此字段置 0", by["快进或快退倍数"].note)

        # Non-fast-forward mode with a known non-zero speed: note only, no warning.
        res2 = decode(0x9201, playback_request(ip=b"", tcp=0, udp=0, mode=3, speed=3))
        self.assertEqual(res2.status, BODY_FULL)
        self.assertEqual(res2.diagnostics, [])
        speed = res2.fields[9]
        self.assertEqual(speed.value, 3)
        self.assertIn("仅回放方式为 1", speed.note)
        self.assertIn("实得 3", speed.note)
        self.assertIn("不硬拒", speed.note)

        # mode=1/2 with defined speed 0..5: relevant, no unknown-enum warning.
        for mode in (1, 2):
            for speed in range(6):
                r = decode(0x9201, playback_request(ip=b"", tcp=0, udp=0, mode=mode, speed=speed))
                self.assertEqual(r.status, BODY_FULL, (mode, speed))
                self.assertEqual(r.diagnostics, [], (mode, speed))
                self.assertIn("此字段有效", r.fields[9].note)
                self.assertEqual(r.fields[9].value, speed)
        # mode=1 with undefined multiplier 6: warning, raw kept.
        r_bad_speed = decode(0x9201, playback_request(ip=b"", tcp=0, udp=0, mode=1, speed=6), base=5)
        self.assertEqual(r_bad_speed.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(r_bad_speed)], [(UNKNOWN_ENUM, 5 + 10)])
        self.assertEqual(r_bad_speed.fields[9].value, 6)

    def test_0x9201_enum_mappings_unknown_and_lengths(self):
        base_kw = dict(ip=b"", tcp=0, udp=0)
        av_labels = ["音视频", "音频", "视频", "视频或音视频"]
        for value, label in enumerate(av_labels):
            res = decode(0x9201, playback_request(av_type=value, **base_kw))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[5].note)
        for value, label in enumerate(["主码流或子码流", "主码流", "子码流"]):
            res = decode(0x9201, playback_request(stream=value, **base_kw))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[6].note)
        for value, label in enumerate(["主存储器或灾备存储器", "主存储器", "灾备存储器"]):
            res = decode(0x9201, playback_request(storage=value, **base_kw))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[7].note)
        for value, label in enumerate(["正常回放", "快进回放", "关键帧快退回放", "关键帧播放", "单帧上传"]):
            res = decode(0x9201, playback_request(mode=value, speed=0, **base_kw))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[8].note)
        for value, label in enumerate(["无效", "1 倍", "2 倍", "4 倍", "8 倍", "16 倍"]):
            res = decode(0x9201, playback_request(mode=1, speed=value, **base_kw))
            self.assertEqual(res.status, BODY_FULL, value)
            self.assertEqual(res.diagnostics, [], value)
            self.assertIn(label, res.fields[9].note)

        res = decode(0x9201, playback_request(av_type=4, stream=3, storage=3, mode=9, speed=6, **base_kw), base=5)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(res)],
                         [(UNKNOWN_ENUM, 5 + 6), (UNKNOWN_ENUM, 5 + 7), (UNKNOWN_ENUM, 5 + 8),
                          (UNKNOWN_ENUM, 5 + 9), (UNKNOWN_ENUM, 5 + 10)])
        self.assertEqual([res.fields[i].value for i in (5, 6, 7, 8, 9)], [4, 3, 3, 9, 6])

        # Strict 23+n length: truncation, overlong, wrong n, huge n, empty.
        good = playback_request(ip=b"198.51.100.1")
        for bad, code in ((good[:-1], BODY_TRUNCATED), (good + b"\x00", BODY_TRAILING_BYTES),
                          (bytes([11]) + good[1:], BODY_TRAILING_BYTES),
                          (bytes([13]) + good[1:], BODY_TRUNCATED),
                          (bytes([255]) + b"1.2.3.4", BODY_TRUNCATED),
                          (b"\x00" + bytes(21), BODY_TRUNCATED),
                          (b"", BODY_TRUNCATED)):
            r = decode(0x9201, bad, base=6)
            self.assertEqual(r.status, BODY_PARTIAL, bad[:1])
            self.assertEqual(codes(r, "error"), [code], bad[:1])
            if bad:
                self.assertEqual([f.name for f in r.fields], ["错误后未继续解析的字节"], bad[:1])
                self.assertEqual(r.fields[0].raw, bad)
            else:
                self.assertEqual(r.fields, [])
            self.assertEqual(errors_of(r)[0].start, 6)
        r_msg = decode(0x9201, good[:-1])
        self.assertIn("n=12", errors_of(r_msg)[0].message)
        self.assertIn("35", errors_of(r_msg)[0].message)
        r_neg = decode(0x9201, b"\x00" + bytes(21))
        self.assertIn("23+n=23", errors_of(r_neg)[0].message)

        # Non-ASCII IP is flagged by strict ASCII decode; the rest stays readable.
        bad_ip = playback_request(ip=b"\xff\xfe", tcp=1, udp=2, channel=2, mode=0, speed=0)
        self.assertEqual(len(bad_ip), 25)
        r_ip = decode(0x9201, bad_ip, base=2)
        self.assertEqual(r_ip.status, BODY_PARTIAL)
        self.assertEqual(codes(r_ip, "error"), [INVALID_ENCODING])
        self.assertEqual(errors_of(r_ip)[0].start, 2 + 1)
        self.assertTrue(r_ip.fields[1].name.startswith("服务器IP地址（解码失败"))
        self.assertEqual(r_ip.fields[1].raw, b"\xff\xfe")
        self.assertEqual(r_ip.fields[4].value, 2)  # logical channel still in place

        bad_bcd = bytearray(playback_request(ip=b"", tcp=0, udp=0, mode=0, speed=0))
        bad_bcd[11] = 0x0A
        bad_bcd = bytes(bad_bcd)
        r_bcd = decode(0x9201, bad_bcd, base=4)
        self.assertEqual(r_bcd.status, BODY_PARTIAL)
        self.assertEqual(codes(r_bcd, "error"), [INVALID_BCD])
        self.assertEqual(named_field(r_bcd, "开始时间").raw, bytes.fromhex("0A0102030405"))
        self.assertEqual(r_bcd.fields[-1].name, "错误后未继续解析的字节")
        self.assertEqual(errors_of(r_bcd)[0].start, 4 + 11)

    def test_0x9202_valid_conditional_and_mappings(self):
        res = decode(0x9202, playback_control(channel=1, control=3, speed=5, drag="240501020304"), base=8)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual([f.name for f in res.fields],
                         ["音视频通道号", "回放控制", "快进或快退倍数", "拖动回放位置"])
        self.assertEqual([f.value for f in res.fields], [1, 3, 5, "240501020304"])
        self.assertEqual([f.offset for f in res.fields], [8, 9, 10, 11])
        self.assertEqual([f.length for f in res.fields], [1, 1, 1, 6])
        self.assertIn("快进回放", res.fields[1].note)
        self.assertIn("此字段有效", res.fields[2].note)
        self.assertIn("非拖动回放", res.fields[3].note)
        self.assertIn("无效", res.fields[3].note)
        self.assertIn("仅展示原值", res.fields[3].note)

        # control=5: drag position is the relevant field; speed 0 is required.
        res5 = decode(0x9202, playback_control(channel=2, control=5, speed=0, drag="240501020304"))
        self.assertEqual(res5.status, BODY_FULL)
        self.assertEqual(res5.diagnostics, [])
        self.assertIn("当前回放控制为 5（拖动回放），此字段有效", res5.fields[3].note)
        self.assertIn("原文要求此字段置 0", res5.fields[2].note)
        self.assertIn("实得 0", res5.fields[2].note)

        # control=0 with zero speed/drag: no warning, raw values displayed.
        res0 = decode(0x9202, playback_control(channel=1, control=0, speed=0, drag="000000000000"))
        self.assertEqual(res0.status, BODY_FULL)
        self.assertEqual(res0.diagnostics, [])
        self.assertEqual([f.value for f in res0.fields], [1, 0, 0, "000000000000"])
        self.assertIn("当前回放控制为 0", res0.fields[3].note)
        self.assertIn("非拖动回放", res0.fields[3].note)

        # control=2 with a known non-zero speed: note only, not rejected.
        res2 = decode(0x9202, playback_control(channel=1, control=2, speed=2, drag="240501020304"))
        self.assertEqual(res2.status, BODY_FULL)
        self.assertEqual(res2.diagnostics, [])
        self.assertEqual(res2.fields[2].value, 2)
        self.assertIn("仅回放控制为 3", res2.fields[2].note)
        self.assertIn("实得 2", res2.fields[2].note)
        self.assertIn("不硬拒", res2.fields[2].note)

        control_labels = ["开始回放", "暂停回放", "结束回放", "快进回放",
                          "关键帧快退回放", "拖动回放", "关键帧播放"]
        for value, label in enumerate(control_labels):
            r = decode(0x9202, playback_control(control=value, speed=0, drag="000000000000"))
            self.assertEqual(r.status, BODY_FULL, value)
            self.assertEqual(r.diagnostics, [], value)
            self.assertEqual(r.fields[1].value, value)
            self.assertIn(label, r.fields[1].note)
        speed_labels = ["无效", "1 倍", "2 倍", "4 倍", "8 倍", "16 倍"]
        for value, label in enumerate(speed_labels):
            r = decode(0x9202, playback_control(control=0, speed=value, drag="000000000000"))
            self.assertEqual(r.status, BODY_FULL, value)
            self.assertEqual(r.diagnostics, [], value)
            self.assertEqual(r.fields[2].value, value)
            self.assertIn(label, r.fields[2].note)

    def test_0x9202_unknown_enums_invalid_bcd_and_lengths(self):
        res = decode(0x9202, bytes([1, 9, 6]) + bcd("240501020304"), base=3)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(res)],
                         [(UNKNOWN_ENUM, 3 + 1), (UNKNOWN_ENUM, 3 + 2)])
        self.assertEqual([f.value for f in res.fields], [1, 9, 6, "240501020304"])
        self.assertIn("0：开始回放", res.fields[1].note)
        self.assertIn("5：16 倍", res.fields[2].note)

        bad_drag = bytes([1, 5, 0]) + b"\xfa" * 6
        r_bad = decode(0x9202, bad_drag, base=3)
        self.assertEqual(r_bad.status, BODY_PARTIAL)
        self.assertEqual(codes(r_bad, "error"), [INVALID_BCD])
        self.assertEqual(r_bad.fields[-1].name, "拖动回放位置")
        self.assertEqual(r_bad.fields[-1].raw, b"\xfa" * 6)
        self.assertEqual(errors_of(r_bad)[0].start, 3 + 3)

        good = playback_control()
        for cut, count in ((0, 0), (1, 1), (3, 3), (8, 4)):
            r = decode(0x9202, good[:cut], base=2)
            self.assertEqual(r.status, BODY_PARTIAL, cut)
            self.assertEqual(codes(r, "error"), [BODY_TRUNCATED], cut)
            self.assertEqual(len(r.fields), count, cut)
            if cut == 8:
                self.assertEqual(r.fields[-1].name, "错误后未继续解析的字节")
                self.assertEqual(r.fields[-1].raw, good[3:8])
        r_tail = decode(0x9202, good + b"\x00", base=2)
        self.assertEqual(r_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(r_tail), [BODY_TRAILING_BYTES])
        self.assertEqual(len(r_tail.fields), 5)
        self.assertEqual((r_tail.fields[-1].raw, r_tail.fields[-1].offset), (b"\x00", 2 + 9))


# ============================================================ FTP / PTZ 5.7
class FtpAndPtzTests(unittest.TestCase):
    def test_0x9206_valid_gbk_strings_and_layout(self):
        body = ftp_upload()
        self.assertEqual(len(body), 63)
        res = decode(0x9206, body, base=12)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        expected = [
            ("服务器地址长度", 8, 1, 0), ("服务器地址", "addr0009", 8, 1), ("端口", 2121, 2, 9),
            ("用户名长度", 7, 1, 11), ("用户名", "tester1", 7, 12),
            ("密码长度", 8, 1, 19), ("密码（敏感，勿写入日志）", "testpass", 8, 20),
            ("文件上传路径长度", 9, 1, 28), ("文件上传路径", "录像/2026", 9, 29),
            ("逻辑通道号", 3, 1, 38), ("开始时间", "260101000000", 6, 39),
            ("结束时间", "260101010000", 6, 45), ("报警标志", "0x0000000000000005", 8, 51),
            ("音视频资源类型", 3, 1, 59), ("码流类型", 0, 1, 60),
            ("存储位置", 2, 1, 61), ("任务执行条件", 5, 1, 62),
        ]
        self.assertEqual(len(res.fields), len(expected))
        for f, (name, value, length, rel) in zip(res.fields, expected):
            self.assertEqual(f.name, name)
            self.assertEqual(f.value, value)
            self.assertEqual(f.length, length)
            self.assertEqual(f.offset, 12 + rel)
            self.assertEqual(f.raw, body[rel:rel + length])
        by = {f.name: f for f in res.fields}
        self.assertEqual(by["服务器地址"].raw, b"addr0009")
        self.assertEqual(by["服务器地址"].value, "addr0009")
        self.assertEqual(by["文件上传路径"].raw, "录像/2026".encode("gbk"))
        self.assertEqual(by["文件上传路径"].value, "录像/2026")
        for name in ("服务器地址", "用户名", "密码（敏感，勿写入日志）", "文件上传路径"):
            self.assertIn("GBK 严格解码", by[name].note)
        pwd_note = by["密码（敏感，勿写入日志）"].note
        for key in ("敏感", "请勿写入日志", "对外转发"):
            self.assertIn(key, pwd_note)
        self.assertIn("WIFI", by["任务执行条件"].note)
        self.assertIn("LAN", by["任务执行条件"].note)
        self.assertIn("3G/4G", by["任务执行条件"].note)
        self.assertIn("bit3～bit7", by["任务执行条件"].note)
        self.assertIn("视频或音视频", by["音视频资源类型"].note)
        self.assertIn("主码流或子码流", by["码流类型"].note)
        self.assertIn("主存储器或灾备存储器", by["存储位置"].note)
        self.assertEqual(sum(f.length for f in res.fields), len(body))
        self.assertIn("表12", by["报警标志"].note)
        self.assertIn("表18", by["报警标志"].note)
        self.assertIn("不拆位", by["报警标志"].note)

    def test_0x9206_minimum_zero_lengths_and_task_bits(self):
        body = ftp_upload(addr=b"", port=0, user=b"", pwd=b"", path=b"", channel=0,
                          start="000000000000", end="000000000000", alarm=b"\x00" * 8,
                          rtype=0, stream=0, storage=0, task=0)
        self.assertEqual(len(body), 31)
        res = decode(0x9206, body, base=0)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual(len(res.fields), 17)
        self.assertEqual([f.offset for f in res.fields],
                         [0, 1, 1, 3, 4, 4, 5, 5, 6, 6, 7, 13, 19, 27, 28, 29, 30])
        exact = {f.name: f for f in res.fields}
        for name in ("服务器地址", "用户名", "密码（敏感，勿写入日志）", "文件上传路径"):
            f = exact[name]
            self.assertEqual((f.raw, f.value, f.length), (b"", "", 0))

        for task in (0, 1, 2, 4, 7, 5):
            r = decode(0x9206, ftp_upload(task=task), base=3)
            self.assertEqual(r.status, BODY_FULL, task)
            self.assertEqual(r.diagnostics, [], task)
            self.assertEqual(r.fields[16].value, task)
        for task in (8, 0x10, 0x20, 0x40, 0x80, 0x87, 0xFF):
            r = decode(0x9206, ftp_upload(task=task), base=3)
            self.assertEqual(r.status, BODY_FULL, task)
            warns = warnings_of(r)
            self.assertEqual([(d.code, d.start) for d in warns], [(RESERVED_BIT, 3 + 62)], task)
            self.assertEqual(r.fields[16].value, task)
            self.assertIn("未定义位 bit3～bit7 非零", r.fields[16].note)
            self.assertIn(f"0x{task & 0xF8:02X}", r.fields[16].note)
            self.assertEqual(warns[0].end, 3 + 63)

    def test_0x9206_strings_are_strict_gbk(self):
        cases = [
            ("服务器地址", dict(addr=b"\xff\xfe"), 1),
            ("用户名", dict(user=b"\xff\xfe"), 12),
            ("密码（敏感，勿写入日志）", dict(pwd=b"\xff\xfe"), 20),
            ("文件上传路径", dict(path=b"\xff\xfe"), 29),
        ]
        for expected_name, kwargs, rel in cases:
            with self.subTest(expected_name):
                body = ftp_upload(**kwargs)
                res = decode(0x9206, body, base=5)
                self.assertEqual(res.status, BODY_PARTIAL)
                errs = errors_of(res)
                self.assertEqual([d.code for d in errs], [INVALID_ENCODING])
                self.assertEqual(errs[0].start, 5 + rel)
                self.assertEqual(len(res.fields), 17)
                failed = res.fields[[i for i, f in enumerate(res.fields)
                                     if "解码失败" in f.name and f.name.startswith(expected_name)][0]]
                self.assertIn("解码失败，保留原始字节", failed.name)
                self.assertEqual(failed.raw, b"\xff\xfe")
                self.assertEqual(failed.value, "FF FE")
                # Other strings still decode as GBK; the TLV layout is intact.
                normal = {f.name: f for f in res.fields}
                if expected_name != "服务器地址":
                    self.assertEqual(normal["服务器地址"].value, "addr0009")
                if expected_name != "用户名":
                    self.assertEqual(normal["用户名"].value, "tester1")
                if expected_name != "密码（敏感，勿写入日志）":
                    self.assertEqual(normal["密码（敏感，勿写入日志）"].value, "testpass")
                if expected_name != "文件上传路径":
                    self.assertEqual(normal["文件上传路径"].value, "录像/2026")
                self.assertEqual(res.fields[14].value, 0)
                self.assertEqual(res.fields[15].value, 2)
                self.assertEqual(res.fields[16].value, 5)

    def test_0x9206_strict_length_check_prevents_string_misdecode(self):
        good = ftp_upload()
        # (body, expected error code, hint)
        cases = [
            (good[:-1], BODY_TRUNCATED, "缺 1 字节"),
            (good + b"\x00", BODY_TRAILING_BYTES, "多 1 字节"),
            (b"", BODY_TRUNCATED, "最短 31"),
            (b"\x00" * 30, BODY_TRUNCATED, "最短 31"),
            (bytes([60]) + good[1:], BODY_TRUNCATED, "k=60"),
            (good[:19] + bytes([60]) + good[20:], BODY_TRUNCATED, "m=60"),  # password length
            (good[:28] + bytes([8]) + good[29:], BODY_TRAILING_BYTES, "n=8"),
            (good[:0] + bytes([9]) + good[1:], BODY_TRUNCATED, "k=9"),
        ]
        for body, code, hint in cases:
            res = decode(0x9206, body, base=5)
            self.assertEqual(res.status, BODY_PARTIAL, hint)
            self.assertEqual(codes(res, "error"), [code], hint)
            if body:
                self.assertEqual(len(res.fields), 1, hint)
                self.assertEqual(res.fields[0].name, "错误后未继续解析的字节")
                self.assertEqual(res.fields[0].raw, body)
                self.assertEqual(res.fields[0].offset, 5)
            else:
                self.assertEqual(res.fields, [], hint)
            self.assertEqual(errors_of(res)[0].start, 5)
            names = [f.name for f in res.fields]
            for sensitive in ("密码", "用户名", "服务器地址", "文件上传路径"):
                self.assertNotIn(sensitive, "".join(names), hint)
            self.assertIn(hint, errors_of(res)[0].message)

    def test_0x9206_enums_and_invalid_tail_bcd(self):
        for value, label in enumerate(["音视频", "音频", "视频", "视频或音视频"]):
            r = decode(0x9206, ftp_upload(rtype=value))
            self.assertEqual(r.status, BODY_FULL, value)
            self.assertEqual(r.diagnostics, [], value)
            self.assertIn(label, r.fields[13].note)
        for value, label in enumerate(["主码流或子码流", "主码流", "子码流"]):
            r = decode(0x9206, ftp_upload(stream=value))
            self.assertEqual(r.status, BODY_FULL, value)
            self.assertEqual(r.diagnostics, [], value)
            self.assertIn(label, r.fields[14].note)
        for value, label in enumerate(["主存储器或灾备存储器", "主存储器", "灾备存储器"]):
            r = decode(0x9206, ftp_upload(storage=value))
            self.assertEqual(r.status, BODY_FULL, value)
            self.assertEqual(r.diagnostics, [], value)
            self.assertIn(label, r.fields[15].note)

        res = decode(0x9206, ftp_upload(rtype=5, stream=3, storage=3), base=7)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(res)],
                         [(UNKNOWN_ENUM, 7 + 59), (UNKNOWN_ENUM, 7 + 60), (UNKNOWN_ENUM, 7 + 61)])
        self.assertEqual([res.fields[i].value for i in (13, 14, 15)], [5, 3, 3])

        body_bad = bytearray(ftp_upload())
        body_bad[39] = 0x0A  # first byte of start time
        res_bad = decode(0x9206, bytes(body_bad), base=2)
        self.assertEqual(res_bad.status, BODY_PARTIAL)
        self.assertEqual(codes(res_bad, "error"), [INVALID_BCD])
        start_field = named_field(res_bad, "开始时间")
        self.assertEqual(start_field.raw, b"\x0a\x01\x01\x00\x00\x00")
        self.assertEqual(res_bad.fields[-1].name, "错误后未继续解析的字节")
        self.assertEqual(res_bad.fields[-1].raw, bytes(body_bad)[45:])
        self.assertEqual(errors_of(res_bad)[0].start, 2 + 39)

    def test_0x1206_and_0x9207_result_controls(self):
        res = decode(0x1206, bytes([0x01, 0x02, 1]), base=4)
        self.assertEqual(res.status, BODY_FULL)
        self.assertEqual(res.diagnostics, [])
        self.assertEqual([(f.name, f.value, f.offset, f.length) for f in res.fields],
                         [("应答流水号", 258, 4, 2), ("结果", 1, 6, 1)])
        self.assertIn("0：成功", res.fields[1].note)
        self.assertIn("1：失败", res.fields[1].note)
        for value, label in ((0, "成功"), (1, "失败")):
            r = decode(0x1206, bytes([0, 1, value]))
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(r.diagnostics, [])
            self.assertIn(label, r.fields[1].note)
            self.assertEqual(r.fields[1].value, value)
        r_unknown = decode(0x1206, bytes([0, 1, 2]), base=5)
        self.assertEqual(r_unknown.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(r_unknown)], [(UNKNOWN_ENUM, 5 + 2)])
        self.assertEqual(r_unknown.fields[1].value, 2)
        for cut, count in ((0, 0), (1, 1), (2, 1)):
            r = decode(0x1206, bytes([0, 1, 1])[:cut], base=1)
            self.assertEqual(r.status, BODY_PARTIAL, cut)
            self.assertEqual(codes(r, "error"), [BODY_TRUNCATED], cut)
            self.assertEqual(len(r.fields), count, cut)
            if cut == 1:
                self.assertEqual(r.fields[0].name, "错误后未继续解析的字节")
        r_tail = decode(0x1206, bytes([0, 1, 1, 9]), base=1)
        self.assertEqual(r_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(r_tail), [BODY_TRAILING_BYTES])
        self.assertEqual((r_tail.fields[-1].raw, r_tail.fields[-1].offset), (b"\x09", 1 + 3))

        res7 = decode(0x9207, bytes([0x01, 0x02, 0]), base=4)
        self.assertEqual(res7.status, BODY_FULL)
        self.assertEqual(res7.diagnostics, [])
        self.assertEqual([(f.name, f.value, f.offset) for f in res7.fields],
                         [("应答流水号", 258, 4), ("上传控制", 0, 6)])
        self.assertIn("0：暂停", res7.fields[1].note)
        for value, label in ((0, "暂停"), (1, "继续"), (2, "取消")):
            r = decode(0x9207, bytes([0, 1, value]))
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(r.diagnostics, [])
            self.assertIn(label, r.fields[1].note)
        r_unknown = decode(0x9207, bytes([0, 1, 3]), base=5)
        self.assertEqual(r_unknown.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(r_unknown)], [(UNKNOWN_ENUM, 5 + 2)])
        self.assertEqual(r_unknown.fields[1].value, 3)
        for cut in (0, 1, 2):
            r = decode(0x9207, bytes([0, 1, 0])[:cut], base=1)
            self.assertEqual(r.status, BODY_PARTIAL, cut)
            self.assertEqual(codes(r, "error"), [BODY_TRUNCATED], cut)
            self.assertEqual(len(r.fields), 0 if cut == 0 else 1, cut)
        r_tail = decode(0x9207, bytes([0, 1, 0, 9]), base=1)
        self.assertEqual(r_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(r_tail), [BODY_TRAILING_BYTES])
        self.assertEqual((r_tail.fields[-1].raw, r_tail.fields[-1].offset), (b"\x09", 1 + 3))

    def test_0x9301_direction_speed_boundaries_and_unknown(self):
        labels = ["停止", "上", "下", "左", "右"]
        for direction, label in enumerate(labels):
            r = decode(0x9301, bytes([1, direction, 255]), base=8)
            self.assertEqual(r.status, BODY_FULL, direction)
            self.assertEqual(r.diagnostics, [], direction)
            self.assertEqual([f.name for f in r.fields], ["逻辑通道号", "方向", "速度"])
            self.assertEqual([f.value for f in r.fields], [1, direction, 255])
            self.assertEqual([f.offset for f in r.fields], [8, 9, 10])
            self.assertIn(label, r.fields[1].note)
            self.assertIn("0～255", r.fields[2].note)
        for speed in (0, 1, 128, 254, 255):
            r = decode(0x9301, bytes([0, 0, speed]))
            self.assertEqual(r.status, BODY_FULL)
            self.assertEqual(r.diagnostics, [])
            self.assertEqual(r.fields[2].value, speed)
        r = decode(0x9301, bytes([1, 5, 0]), base=3)
        self.assertEqual(r.status, BODY_FULL)
        self.assertEqual([(d.code, d.start) for d in warnings_of(r)], [(UNKNOWN_ENUM, 3 + 1)])
        self.assertEqual(r.fields[1].value, 5)
        self.assertIn("4：右", r.fields[1].note)
        for cut in (0, 1, 2):
            rr = decode(0x9301, bytes([1, 4, 255])[:cut], base=2)
            self.assertEqual(rr.status, BODY_PARTIAL, cut)
            self.assertEqual(codes(rr, "error"), [BODY_TRUNCATED], cut)
            self.assertEqual(len(rr.fields), cut)
        rr_tail = decode(0x9301, bytes([1, 4, 255, 0]), base=2)
        self.assertEqual(rr_tail.status, BODY_PARTIAL)
        self.assertEqual(codes(rr_tail), [BODY_TRAILING_BYTES])
        self.assertEqual((rr_tail.fields[-1].raw, rr_tail.fields[-1].offset), (b"\x00", 2 + 3))

    def test_0x9302_to_0x9306_focus_aperture_wiper_ir_zoom(self):
        table = {
            0x9302: ("焦距调整方向", ["焦距调大", "焦距调小"]),
            0x9303: ("光圈调整方式", ["调大", "调小"]),
            0x9304: ("启停标识", ["停止", "启动"]),
            0x9305: ("启停标识", ["停止", "启动"]),
            0x9306: ("变倍控制", ["调大", "调小"]),
        }
        for mid, (field_name, labels) in table.items():
            with self.subTest(mid=hex(mid)):
                for control, label in enumerate(labels):
                    r = decode(mid, bytes([2, control]), base=8)
                    self.assertEqual(r.status, BODY_FULL)
                    self.assertEqual(r.diagnostics, [])
                    self.assertEqual([f.name for f in r.fields], ["逻辑通道号", field_name])
                    self.assertEqual([f.value for f in r.fields], [2, control])
                    self.assertEqual([f.offset for f in r.fields], [8, 9])
                    self.assertEqual([f.length for f in r.fields], [1, 1])
                    self.assertIn("BYTE", r.fields[1].note)
                    for i, text in enumerate(labels):
                        self.assertIn(f"{i}：{text}", r.fields[1].note)

                r_unknown = decode(mid, bytes([2, 2]), base=8)
                self.assertEqual(r_unknown.status, BODY_FULL)
                self.assertEqual([(d.code, d.start) for d in warnings_of(r_unknown)],
                                 [(UNKNOWN_ENUM, 8 + 1)])
                self.assertEqual(r_unknown.fields[1].value, 2)

                for cut in (0, 1):
                    rr = decode(mid, bytes([2, 0])[:cut], base=3)
                    self.assertEqual(rr.status, BODY_PARTIAL, cut)
                    self.assertEqual(codes(rr, "error"), [BODY_TRUNCATED], cut)
                    self.assertEqual(len(rr.fields), cut)
                    self.assertEqual(codes(rr, "error"), [BODY_TRUNCATED])
                rr_tail = decode(mid, bytes([2, 0, 0]), base=3)
                self.assertEqual(rr_tail.status, BODY_PARTIAL)
                self.assertEqual(codes(rr_tail), [BODY_TRAILING_BYTES])
                self.assertEqual((rr_tail.fields[-1].raw, rr_tail.fields[-1].offset), (b"\x00", 3 + 2))


# ======================================================= hook: 0x0200 TLV
class TlvHookTests(unittest.TestCase):
    ALARM_BITS = {
        0: "视频信号丢失报警", 1: "视频信号遮挡报警", 2: "存储单元故障报警",
        3: "其他视频设备故障报警", 4: "客车超员报警", 5: "异常驾驶行为报警",
        6: "特殊报警录像达到存储阈值报警",
    }

    def call(self, tag, value, offset=0x30, cursor=None):
        cur = BodyCursor(b"", base=0) if cursor is None else cursor
        out = decode_extra_tlv(tag, value, cur, offset=offset)
        return out, cur

    def test_unlisted_tags_return_none_without_side_effects(self):
        for tag in (0x00, 0x01, 0x12, 0x13, 0x19, 0x20, 0x7F, 0xFF):
            out, cur = self.call(tag, b"\x00\x00\x00\x00")
            self.assertIsNone(out, hex(tag))
            self.assertEqual(cur.diagnostics, [])
            self.assertEqual(cur.fields, [])
            self.assertEqual(cur.pos, 0)

    def test_0x14_video_alarm_dword_bits(self):
        value = bytes.fromhex("00000021")
        out, cur = self.call(0x14, value, offset=0x30)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual(len(out), 1)
        root = out[0]
        self.assertEqual((root.name, root.raw, root.value, root.offset, root.length),
                         ("视频相关报警", value, 0x21, 0x30, 4))
        self.assertEqual(len(root.children), 7)
        for bit, label in self.ALARM_BITS.items():
            c = root.children[bit]
            self.assertEqual(c.name, f"bit{bit} {label}")
            self.assertEqual(c.value, 1 if bit in (0, 5) else 0)
            self.assertEqual(c.offset, 0x30)
            self.assertEqual(c.raw, b"")
            self.assertEqual(c.length, 0)
        self.assertIn("置位报警：视频信号丢失报警、异常驾驶行为报警", root.note)
        self.assertIn("bit7～bit31 预留", root.note)
        self.assertIn("收到应答后清零", root.children[6].note)
        self.assertIn("标志维持至报警条件解除", root.children[0].note)
        for bit, label in self.ALARM_BITS.items():
            r, c = self.call(0x14, (1 << bit).to_bytes(4, "big"), offset=0)
            self.assertEqual(c.diagnostics, [], bit)
            self.assertEqual(r[0].value, 1 << bit)
            self.assertEqual(r[0].children[bit].value, 1, bit)
            self.assertEqual(sum(ch.value for ch in r[0].children), 1, bit)
            self.assertIn(f"置位报警：{label}", r[0].note)
        zero, cur_z = self.call(0x14, b"\x00\x00\x00\x00")
        self.assertEqual(cur_z.diagnostics, [])
        self.assertEqual(zero[0].value, 0)
        self.assertEqual([c.value for c in zero[0].children], [0] * 7)
        self.assertIn("置位报警：无", zero[0].note)

    def test_0x14_reserved_bits_warn_and_keep_raw(self):
        value = bytes.fromhex("80000001")
        out, cur = self.call(0x14, value, offset=0x30)
        root = out[0]
        self.assertEqual(root.value, 0x80000001)
        self.assertEqual(root.raw, value)
        self.assertEqual(root.children[0].value, 1)
        self.assertEqual([c.value for c in root.children[1:]], [0] * 6)
        self.assertEqual([(d.code, d.severity, d.start, d.end) for d in cur.diagnostics],
                         [(RESERVED_BIT, "warning", 0x30, 0x34)])
        self.assertIn("0x80000000", cur.diagnostics[0].message)
        self.assertIn("预留位 bit7～bit31 非零：0x80000000", root.note)
        self.assertIn("保留原值", root.note)
        # bit7 alone is reserved and must warn too.
        _, cur7 = self.call(0x14, b"\x00\x00\x00\x80")
        self.assertEqual([d.code for d in cur7.diagnostics], [RESERVED_BIT])

    def test_0x14_wrong_length_returns_raw_field_with_pending_note(self):
        for bad in (b"", b"\x21", b"\x00\x00\x21", b"\x00\x00\x00\x00\x00"):
            out, cur = self.call(0x14, bad, offset=0x40)
            self.assertEqual(len(out), 1)
            root = out[0]
            self.assertEqual(root.name, "视频相关报警")
            self.assertEqual(root.raw, bad)
            self.assertEqual(root.offset, 0x40)
            self.assertIsNone(root.value)
            self.assertEqual(root.children, [])
            self.assertIn("长度", root.note)
            self.assertIn("4", root.note)
            self.assertIn(f"实得 {len(bad)} 字节", root.note)
            self.assertEqual([(d.code, d.severity, d.start, d.end) for d in cur.diagnostics],
                             [(PENDING_CONFIRMATION, "warning", 0x40, 0x40 + len(bad))])

    def test_0x15_and_0x16_channel_bitmaps_only_set_bits_become_children(self):
        out, cur = self.call(0x15, bytes.fromhex("00000005"), offset=0x30)
        self.assertEqual(cur.diagnostics, [])
        root = out[0]
        self.assertEqual((root.name, root.value, root.offset), ("视频信号丢失报警状态", 5, 0x30))
        self.assertEqual([c.name for c in root.children],
                         ["第1逻辑通道视频信号丢失", "第3逻辑通道视频信号丢失"])
        self.assertTrue(all(c.value == 1 and c.offset == 0x30 and c.raw == b"" for c in root.children))
        for key in ("bit0～bit31", "第1～32个逻辑通道", "第1～32", "置位通道：第1逻辑通道、第3逻辑通道"):
            self.assertIn(key, root.note)

        zero, cur_z = self.call(0x15, b"\x00\x00\x00\x00")
        self.assertEqual(cur_z.diagnostics, [])
        self.assertEqual(zero[0].children, [])
        self.assertEqual(zero[0].value, 0)
        self.assertIn("无（全 0）", zero[0].note)

        top, cur_t = self.call(0x15, bytes.fromhex("80000000"))
        self.assertEqual(cur_t.diagnostics, [])
        self.assertEqual([c.name for c in top[0].children], ["第32逻辑通道视频信号丢失"])

        occ, cur_o = self.call(0x16, bytes.fromhex("80000001"), offset=0x44)
        self.assertEqual(cur_o.diagnostics, [])
        root_o = occ[0]
        self.assertEqual((root_o.name, root_o.value, root_o.offset),
                         ("视频信号遮挡报警状态", 0x80000001, 0x44))
        self.assertEqual([c.name for c in root_o.children],
                         ["第1逻辑通道视频信号遮挡", "第32逻辑通道视频信号遮挡"])
        self.assertIn("发生视频信号遮挡", root_o.note)
        self.assertNotIn("丢失", root_o.note)
        zero_o, _ = self.call(0x16, b"\x00\x00\x00\x00")
        self.assertEqual(zero_o[0].children, [])

        for tag, name in ((0x15, "视频信号丢失报警状态"), (0x16, "视频信号遮挡报警状态")):
            for bad in (b"\x00", b"\x00\x00\x00"):
                out_b, cur_b = self.call(tag, bad, offset=0x20)
                root_b = out_b[0]
                self.assertEqual((root_b.name, root_b.raw, root_b.offset, root_b.value),
                                 (name, bad, 0x20, None))
                self.assertEqual(root_b.children, [])
                self.assertIn("4", root_b.note)
                self.assertIn(f"实得 {len(bad)} 字节", root_b.note)
                self.assertEqual([d.code for d in cur_b.diagnostics], [PENDING_CONFIRMATION])

    def test_0x17_storage_fault_bitmap(self):
        out, cur = self.call(0x17, bytes.fromhex("1005"), offset=0x30)
        self.assertEqual(cur.diagnostics, [])
        root = out[0]
        self.assertEqual((root.name, root.value, root.offset, root.length),
                         ("存储器故障报警状态", 0x1005, 0x30, 2))
        self.assertEqual([c.name for c in root.children],
                         ["第1主存储器故障", "第3主存储器故障", "第1灾备存储装置故障"])
        self.assertTrue(all(c.value == 1 and c.offset == 0x30 and c.length == 0 for c in root.children))
        for key in ("bit0～bit11", "第1～12个主存储器", "bit12～bit15", "第1～4个灾备存储装置",
                    "置位项：第1主存储器、第3主存储器、第1灾备存储装置"):
            self.assertIn(key, root.note)

        zero, _ = self.call(0x17, b"\x00\x00")
        self.assertEqual(zero[0].children, [])
        self.assertIn("无（全 0）", zero[0].note)
        high, _ = self.call(0x17, bytes.fromhex("8000"))
        self.assertEqual([c.name for c in high[0].children], ["第4灾备存储装置故障"])
        all_main, _ = self.call(0x17, bytes.fromhex("0FFF"))
        self.assertEqual([c.name for c in all_main[0].children],
                         [f"第{n}主存储器故障" for n in range(1, 13)])
        no_reserved_warn, cur_all = self.call(0x17, bytes.fromhex("FFFF"))
        self.assertEqual(cur_all.diagnostics, [])
        self.assertEqual(len(no_reserved_warn[0].children), 16)
        for bad in (b"", b"\x05", b"\x00\x00\x00"):
            out_b, cur_b = self.call(0x17, bad, offset=0x21)
            self.assertEqual((out_b[0].raw, out_b[0].offset, out_b[0].value, out_b[0].children),
                             (bad, 0x21, None, []))
            self.assertIn("2", out_b[0].note)
            self.assertIn(f"实得 {len(bad)} 字节", out_b[0].note)
            self.assertEqual([d.code for d in cur_b.diagnostics], [PENDING_CONFIRMATION])

    def test_0x18_length_conflict_is_never_silently_resolved(self):
        for value in (b"\x00\x01", b"\x00\x01\x32", b"\x00\x01\x32\x00", b""):
            out, cur = self.call(0x18, value, offset=0x40)
            self.assertEqual(len(out), 1)
            root = out[0]
            self.assertEqual(root.name, "异常驾驶行为报警详细描述")
            self.assertEqual(root.raw, value)
            self.assertEqual(root.offset, 0x40)
            self.assertIsNone(root.value)
            self.assertEqual(root.children, [])
            note = root.note
            for key in ("歧义", "表12", "表14", "2 字节", "WORD", "3 字节", "BYTE",
                        "疲劳程度", "疲劳", "打电话", "抽烟", "待标准确认", "不静默"):
                self.assertIn(key, note)
            # No decision for either 2-byte or 3-byte layout.
            self.assertNotIn("已按", note)
            self.assertEqual([(d.code, d.severity, d.start, d.end) for d in cur.diagnostics],
                             [(PENDING_CONFIRMATION, "warning", 0x40, 0x40 + len(value))])
            self.assertEqual(errors_of(cur), [])

    def test_offset_none_and_cursor_is_not_advanced_or_written(self):
        out, cur = self.call(0x15, b"\x00\x00\x00\x01", offset=None)
        self.assertIsNone(out[0].offset)
        self.assertEqual(out[0].raw, b"\x00\x00\x00\x01")
        self.assertEqual(out[0].children[0].name, "第1逻辑通道视频信号丢失")
        self.assertIsNone(out[0].children[0].offset)
        out18, cur18 = self.call(0x18, b"\x00\x01", offset=None)
        self.assertIsNone(out18[0].offset)
        self.assertEqual(cur18.diagnostics[0].start, None)
        self.assertEqual(cur18.diagnostics[0].end, None)

        cur = BodyCursor(b"\xaa\xbb\xcc", base=5)
        cur.pos = 1
        out14, c14 = self.call(0x14, bytes.fromhex("00000001"), offset=0x30, cursor=cur)
        self.assertEqual(cur.pos, 1)
        self.assertEqual(cur.fields, [])
        self.assertEqual(cur.diagnostics, [])
        out18, c18 = self.call(0x18, b"\x00\x01", offset=0x50, cursor=cur)
        self.assertEqual(cur.pos, 1)
        self.assertEqual(cur.fields, [])
        self.assertEqual([d.code for d in cur.diagnostics], [PENDING_CONFIRMATION])
        self.assertEqual(len(c14.fields), 0)


# ================================================== hook: 0x8103 params
class ParamHookTests(unittest.TestCase):
    VIDEO_ALARM_NAMES = TlvHookTests.ALARM_BITS

    def call(self, pid, value, offset=0x50, cursor=None):
        cur = BodyCursor(b"", base=0) if cursor is None else cursor
        out = decode_extra_parameter(pid, value, cur, offset=offset)
        return out, cur

    @staticmethod
    def body_0075(enc=2, res=5, kf=50, fps=25, br=2048,
                  senc=1, sres=3, skf=100, sfps=15, sbr=1024,
                  osd=0x0043, audio_out=1) -> bytes:
        rt = bytes([enc, res]) + kf.to_bytes(2, "big") + bytes([fps]) + br.to_bytes(4, "big")
        st = bytes([senc, sres]) + skf.to_bytes(2, "big") + bytes([sfps]) + sbr.to_bytes(4, "big")
        return rt + st + osd.to_bytes(2, "big") + bytes([audio_out])

    @staticmethod
    def entry_0077(ch, enc, res, kf, fps, br, senc, sres, skf, sfps, sbr, osd) -> bytes:
        return (bytes([ch, enc, res]) + kf.to_bytes(2, "big") + bytes([fps]) + br.to_bytes(4, "big")
                + bytes([senc, sres]) + skf.to_bytes(2, "big") + bytes([sfps]) + sbr.to_bytes(4, "big")
                + osd.to_bytes(2, "big"))

    @staticmethod
    def schedule(times, enable=0x0F) -> bytes:
        assert len(times) == 8
        return bytes([enable]) + b"".join(bytes.fromhex(t) for t in times)

    def test_unknown_param_ids_including_0x0078_return_none(self):
        for pid in (0x0001, 0x0074, 0x0078, 0x007D, 0x007E, 0x007F, 0x0080, 0x0100, 0x1075):
            out, cur = self.call(pid, b"\x00" * 21)
            self.assertIsNone(out, hex(pid))
            self.assertEqual(cur.diagnostics, [])
            self.assertEqual(cur.fields, [])
            self.assertEqual(cur.pos, 0)

    def test_0075_valid_all_fields_offsets_and_notes(self):
        value = self.body_0075()
        self.assertEqual(len(value), 21)
        root, cur = self.call(0x0075, value, offset=0x50)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual(root.name, "音视频参数设置")
        self.assertEqual(root.raw, value)
        self.assertEqual(root.offset, 0x50)
        self.assertEqual(root.length, 21)
        self.assertIn("表2", root.note)
        expected = [
            ("实时流编码模式", 2, 0, 1), ("实时流分辨率", 5, 1, 1),
            ("实时流关键帧间隔", 50, 2, 2), ("实时流目标帧率", 25, 4, 1),
            ("实时流目标码率", 2048, 5, 4), ("存储流编码模式", 1, 9, 1),
            ("存储流分辨率", 3, 10, 1), ("存储流关键帧间隔", 100, 11, 2),
            ("存储流目标帧率", 15, 13, 1), ("存储流目标码率", 1024, 14, 4),
            ("OSD 字幕叠加设置", 0x0043, 18, 2), ("是否启用音频输出", 1, 20, 1),
        ]
        self.assertEqual(len(root.children), len(expected))
        for c, (name, val, rel, length) in zip(root.children, expected):
            self.assertEqual(c.name, name)
            self.assertEqual(c.value, val)
            self.assertEqual(c.offset, 0x50 + rel)
            self.assertEqual(c.length, length)
            self.assertEqual(c.raw, value[rel:rel + length])
        by = {c.name: c for c in root.children}
        self.assertIn("0：CBR（固定码率）", by["实时流编码模式"].note)
        self.assertIn("1：VBR（可变码率）", by["实时流编码模式"].note)
        self.assertIn("2：ABR（平均码率）", by["实时流编码模式"].note)
        self.assertIn("100～127：自定义", by["实时流编码模式"].note)
        self.assertIn("5：720P", by["实时流分辨率"].note)
        self.assertIn("6：1080P", by["实时流分辨率"].note)
        self.assertIn("100～127：自定义", by["实时流分辨率"].note)
        self.assertIn("1～1000 帧", by["实时流关键帧间隔"].note)
        self.assertIn("1～120 帧/秒", by["实时流目标帧率"].note)
        self.assertIn("kbps", by["实时流目标码率"].note)
        self.assertIn("3：D1", by["存储流分辨率"].note)
        osd_note = by["OSD 字幕叠加设置"].note
        for key in ("bit0 日期和时间", "bit1 车牌号码", "bit2 逻辑通道号", "bit3 经纬度",
                    "bit4 行驶记录速度", "bit5 卫星定位速度", "bit6 连续驾驶时间",
                    "bit7～bit10 保留", "bit11～bit15 自定义",
                    "当前置位：bit0 日期和时间、bit1 车牌号码、bit6 连续驾驶时间"):
            self.assertIn(key, osd_note)
        self.assertIn("0：不支持", by["是否启用音频输出"].note)
        self.assertIn("1：支持", by["是否启用音频输出"].note)

    def test_0075_enum_ranges_and_reserved_bits(self):
        # Custom code range 100..127 is accepted for both encode mode and resolution.
        root, cur = self.call(0x0075, self.body_0075(enc=100, res=127, senc=127, sres=100))
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual([c.value for c in root.children[:2]] + [c.value for c in root.children[5:7]],
                         [100, 127, 127, 100])
        # Out-of-enum encode/resolution values warn, raw retained.
        root, cur = self.call(0x0075, self.body_0075(enc=3, res=7, senc=128, sres=255), offset=0x40)
        self.assertEqual([(d.code, d.start) for d in cur.diagnostics],
                         [(UNKNOWN_ENUM, 0x40), (UNKNOWN_ENUM, 0x40 + 1),
                          (UNKNOWN_ENUM, 0x40 + 9), (UNKNOWN_ENUM, 0x40 + 10)])
        self.assertEqual([c.value for c in root.children[:2]] + [c.value for c in root.children[5:7]],
                         [3, 7, 128, 255])
        for enc in (3, 99, 128, 255):
            _, c = self.call(0x0075, self.body_0075(enc=enc))
            self.assertEqual(codes(c), [UNKNOWN_ENUM], enc)
            self.assertEqual(c.diagnostics[0].start, 0x50)
        for res in (7, 99, 128, 255):
            _, c = self.call(0x0075, self.body_0075(res=res))
            self.assertEqual(codes(c), [UNKNOWN_ENUM], res)
            self.assertEqual(c.diagnostics[0].start, 0x50 + 1)
        # Audio output enum.
        _, c = self.call(0x0075, self.body_0075(audio_out=2), offset=0x51)
        self.assertEqual([(d.code, d.start) for d in c.diagnostics], [(UNKNOWN_ENUM, 0x51 + 20)])
        r, _ = self.call(0x0075, self.body_0075(audio_out=2))
        self.assertEqual(r.children[-1].value, 2)
        self.assertIn("1：支持", r.children[-1].note)

        # Range bounds are notes only, never unknown-enum diagnostics.
        for kwargs, expected_rel in (
            (dict(kf=0), [(2, "1～1000")]), (dict(kf=1001), [(2, "1～1000")]),
            (dict(fps=0), [(3, "1～120")]), (dict(fps=121), [(3, "1～120")]),
            (dict(skf=0), [(7, "1～1000")]), (dict(skf=1001), [(7, "1～1000")]),
            (dict(sfps=0), [(8, "1～120")]), (dict(sfps=121), [(8, "1～120")]),
        ):
            root, cur = self.call(0x0075, self.body_0075(**kwargs))
            self.assertEqual(cur.diagnostics, [], kwargs)
            for idx, rng in expected_rel:
                self.assertIn("超出原文范围", root.children[idx].note, kwargs)
                self.assertIn(rng, root.children[idx].note, kwargs)
                self.assertIn("仅附注", root.children[idx].note, kwargs)
        ok, cur_ok = self.call(0x0075, self.body_0075(kf=1, fps=1, skf=1000, sfps=120))
        self.assertEqual(cur_ok.diagnostics, [])
        for idx in (2, 3, 7, 8):
            self.assertNotIn("超出原文范围", ok.children[idx].note)

        # OSD reserved bits 7..10 warn; custom bits 11..15 are allowed.
        root, cur = self.call(0x0075, self.body_0075(osd=0x0780), offset=0x50)
        self.assertEqual([(d.code, d.start, d.end) for d in cur.diagnostics],
                         [(RESERVED_BIT, 0x50 + 18, 0x50 + 20)])
        self.assertEqual(root.children[10].value, 0x0780)
        self.assertIn("保留位 bit7～bit10 非零：0x0780", root.children[10].note)
        self.assertIn("当前置位：无（未叠加任何项）", root.children[10].note)
        root_c, cur_c = self.call(0x0075, self.body_0075(osd=0xF800))
        self.assertEqual(cur_c.diagnostics, [])
        self.assertIn("自定义 bit11", root_c.children[10].note)
        self.assertIn("自定义 bit15", root_c.children[10].note)
        self.assertNotIn("保留位", root_c.children[10].note)

    def test_0075_bad_length_returns_raw_without_children(self):
        for bad in (b"", b"\x00" * 20, b"\x00" * 22, b"\x00" * 30):
            root, cur = self.call(0x0075, bad, offset=0x33)
            self.assertEqual(root.name, "音视频参数设置")
            self.assertEqual(root.raw, bad)
            self.assertEqual(root.offset, 0x33)
            self.assertIsNone(root.value)
            self.assertEqual(root.children, [])
            self.assertIn("长度不一致", root.note)
            self.assertIn("21", root.note)
            self.assertIn(f"实得 {len(bad)} 字节", root.note)
            self.assertIn("仅保留原始字节", root.note)
            self.assertEqual(cur.diagnostics, [])

    def test_0076_valid_channel_alignment_table(self):
        value = (bytes([1, 1, 2])
                 + bytes([1, 1, 0, 1]) + bytes([2, 2, 1, 0])
                 + bytes([3, 0, 2, 1]) + bytes([0, 5, 2, 0]))
        self.assertEqual(len(value), 3 + 4 * 4)
        root, cur = self.call(0x0076, value, offset=0x50)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual(root.name, "音视频通道列表设置")
        self.assertEqual((root.raw, root.offset, root.length), (value, 0x50, len(value)))
        self.assertEqual(len(root.children), 7)
        counts = root.children[:3]
        self.assertEqual([c.name for c in counts], ["音视频通道总数", "音频通道总数", "视频通道总数"])
        self.assertEqual([c.value for c in counts], [1, 1, 2])
        self.assertEqual([c.offset for c in counts], [0x50, 0x51, 0x52])
        self.assertIn("l", counts[0].note)
        self.assertIn("m", counts[1].note)
        self.assertIn("n", counts[2].note)

        expected_groups = [
            (1, 1, 0, 1), (2, 2, 1, 0), (3, 0, 2, 1), (0, 5, 2, 0),
        ]
        for i, (phys, logical, ctype, ptz) in enumerate(expected_groups):
            g = root.children[3 + i]
            self.assertEqual(g.name, f"通道对照[{i + 1}]")
            self.assertEqual(g.offset, 0x50 + 3 + 4 * i)
            self.assertEqual(g.length, 4)
            self.assertEqual(g.raw, bytes([phys, logical, ctype, ptz]))
            self.assertEqual([c.name for c in g.children],
                             ["物理通道号", "逻辑通道号", "通道类型", "是否连接云台"])
            self.assertEqual([c.value for c in g.children], [phys, logical, ctype, ptz])
            self.assertEqual([c.offset - g.offset for c in g.children], [0, 1, 2, 3])
            self.assertTrue(all(c.length == 1 for c in g.children))

        g1, g2, g3, g4 = (root.children[3 + i] for i in range(4))
        self.assertIn("0：音视频", g1.children[2].note)
        self.assertIn("1：音频", g2.children[2].note)
        self.assertIn("2：视频", g3.children[2].note)
        self.assertIn("0：未连接；1：连接", g1.children[3].note)
        self.assertIn("有效", g1.children[3].note)
        # Audio channel: PTZ field is invalid, raw 0 shown, no warning.
        self.assertIn("无效", g2.children[3].note)
        self.assertIn("音频", g2.children[3].note)
        # Logical channel 0 is only a raw value here: never "all channels".
        self.assertEqual(g3.children[1].value, 0)
        self.assertIn("不做该推断", g3.children[1].note)
        self.assertIn("不套用", g3.children[1].note)
        self.assertNotIn("0 表示所有通道", g3.children[1].note)
        # Physical channel 0 is outside "from 1" but only annotated.
        self.assertEqual(g4.children[0].value, 0)
        self.assertIn("从 1 开始", g4.children[0].note)
        self.assertIn("实得 0", g4.children[0].note)
        self.assertIn("不硬拒", g4.children[0].note)
        self.assertIn("视频", g4.children[2].note)

    def test_0076_unknown_enums_and_wrong_lengths(self):
        # Entry 1: unknown channel type; entry 2: invalid PTZ value for AV type;
        # entry 3: audio channel with arbitrary PTZ byte (field invalid, no warn).
        value = (bytes([3, 0, 0])
                 + bytes([1, 1, 5, 1]) + bytes([2, 2, 0, 2]) + bytes([3, 3, 1, 9]))
        root, cur = self.call(0x0076, value, offset=0x40)
        self.assertEqual([(d.code, d.start) for d in cur.diagnostics],
                         [(UNKNOWN_ENUM, 0x40 + 3 + 2), (UNKNOWN_ENUM, 0x40 + 7 + 3)])
        groups = root.children[3:]
        self.assertEqual(len(groups), 3)
        self.assertEqual([g.children[2].value for g in groups], [5, 0, 1])
        self.assertEqual([g.children[3].value for g in groups], [1, 2, 9])
        self.assertIn("0：音视频", groups[0].children[2].note)
        self.assertIn("0：未连接；1：连接", groups[1].children[3].note)
        self.assertIn("无效", groups[2].children[3].note)
        self.assertNotIn("0：未连接", groups[2].children[3].note)

        zero_counts, cur_z = self.call(0x0076, b"\x00\x00\x00", offset=0x10)
        self.assertEqual(cur_z.diagnostics, [])
        self.assertEqual([c.value for c in zero_counts.children], [0, 0, 0])
        self.assertEqual(zero_counts.offset, 0x10)

        bad_values = [
            b"", b"\x01\x01", bytes([1, 1, 1]) + bytes(11),  # expected 15, got 14
            bytes([1, 1, 1]) + bytes(13),                    # expected 15, got 16
            bytes([0, 0, 0, 0]),                              # expected 3, got 4
            bytes([255, 255, 255]),                           # huge declared count
        ]
        for bad in bad_values:
            r, c = self.call(0x0076, bad, offset=0x22)
            self.assertEqual(r.name, "音视频通道列表设置")
            self.assertEqual(r.raw, bad)
            self.assertEqual(r.offset, 0x22)
            self.assertIsNone(r.value)
            self.assertEqual(r.children, [])
            self.assertIn("长度不一致", r.note)
            self.assertIn("仅保留原始字节", r.note)
            self.assertIn(f"实得 {len(bad)} 字节", r.note)
            self.assertEqual(c.diagnostics, [])

    def test_0077_valid_entries_and_offsets(self):
        e1 = self.entry_0077(1, 0, 3, 50, 25, 2048, 2, 4, 100, 15, 1024, 0x0001)
        e2 = self.entry_0077(2, 1, 6, 1000, 120, 0xFFFFFFFF, 0, 5, 1, 1, 0, 0x0000)
        value = bytes([2]) + e1 + e2
        self.assertEqual(len(value), 43)
        root, cur = self.call(0x0077, value, offset=0x50)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual(root.name, "单独视频通道参数设置")
        self.assertEqual((root.raw, root.offset, root.length), (value, 0x50, 43))
        self.assertEqual(len(root.children), 3)
        count = root.children[0]
        self.assertEqual((count.name, count.value, count.offset), ("需单独设置视频参数的通道数量", 2, 0x50))
        names = ["逻辑通道号", "实时流编码模式", "实时流分辨率", "实时流关键帧间隔",
                 "实时流目标帧率", "实时流目标码率", "存储流编码模式", "存储流分辨率",
                 "存储流关键帧间隔", "存储流目标帧率", "存储流目标码率", "OSD 字幕叠加设置"]
        rels = [0, 1, 2, 3, 5, 6, 10, 11, 12, 14, 15, 19]
        lengths = [1, 1, 1, 2, 1, 4, 1, 1, 2, 1, 4, 2]
        vals1 = [1, 0, 3, 50, 25, 2048, 2, 4, 100, 15, 1024, 0x0001]
        vals2 = [2, 1, 6, 1000, 120, 0xFFFFFFFF, 0, 5, 1, 1, 0, 0x0000]
        for index, (group, raw, vals) in enumerate(((root.children[1], e1, vals1),
                                                     (root.children[2], e2, vals2))):
            self.assertEqual(group.name, f"单独通道视频参数[{index + 1}]")
            self.assertEqual(group.raw, raw)
            self.assertEqual(group.offset, 0x50 + 1 + 21 * index)
            self.assertEqual(group.length, 21)
            self.assertEqual([c.name for c in group.children], names)
            self.assertEqual([c.value for c in group.children], vals)
            self.assertEqual([c.offset - group.offset for c in group.children], rels)
            self.assertEqual([c.length for c in group.children], lengths)
            for c, rel, length in zip(group.children, rels, lengths):
                self.assertEqual(c.raw, raw[rel:rel + length])
        g1, g2 = root.children[1], root.children[2]
        self.assertEqual(g1.children[0].value, 1)
        by1 = {c.name: c for c in g1.children}
        self.assertIn("0：CBR（固定码率）", by1["实时流编码模式"].note)
        self.assertIn("3：D1", by1["实时流分辨率"].note)
        self.assertIn("1～1000 帧", by1["实时流关键帧间隔"].note)
        self.assertIn("1～120 帧/秒", by1["实时流目标帧率"].note)
        self.assertIn("kbps", by1["实时流目标码率"].note)
        self.assertIn("2：ABR（平均码率）", by1["存储流编码模式"].note)
        self.assertIn("4：WD1", by1["存储流分辨率"].note)
        self.assertIn("当前置位：bit0 日期和时间", by1["OSD 字幕叠加设置"].note)
        by2 = {c.name: c for c in g2.children}
        self.assertEqual(by2["实时流目标码率"].value, 0xFFFFFFFF)
        self.assertEqual(by2["实时流分辨率"].value, 6)
        self.assertIn("6：1080P", by2["实时流分辨率"].note)
        self.assertIn("当前置位：无（未叠加任何项）", by2["OSD 字幕叠加设置"].note)
        self.assertNotIn("超出原文范围", by2["实时流关键帧间隔"].note)
        self.assertNotIn("超出原文范围", by2["实时流目标帧率"].note)

    def test_0077_unknown_enums_ranges_and_osd_reserved(self):
        entry = self.entry_0077(0, 50, 8, 0, 121, 0, 100, 127, 1001, 0, 0, 0x0880)
        value = bytes([1]) + entry
        root, cur = self.call(0x0077, value, offset=0x30)
        warns = [(d.code, d.start) for d in cur.diagnostics]
        # RT enc @ value+2, RT res @ value+3, OSD reserved @ value+20.
        self.assertEqual(warns, [(UNKNOWN_ENUM, 0x30 + 2), (UNKNOWN_ENUM, 0x30 + 3),
                                 (RESERVED_BIT, 0x30 + 20)])
        group = root.children[1]
        by = {c.name: c for c in group.children}
        self.assertEqual([by[n].value for n in ("实时流编码模式", "实时流分辨率",
                                                "实时流关键帧间隔", "实时流目标帧率",
                                                "存储流编码模式", "存储流分辨率",
                                                "存储流关键帧间隔", "存储流目标帧率",
                                                "OSD 字幕叠加设置")],
                         [50, 8, 0, 121, 100, 127, 1001, 0, 0x0880])
        self.assertIn("超出原文范围 1～1000", by["实时流关键帧间隔"].note)
        self.assertIn("仅附注", by["实时流关键帧间隔"].note)
        self.assertIn("超出原文范围 1～120", by["实时流目标帧率"].note)
        self.assertIn("超出原文范围 1～1000", by["存储流关键帧间隔"].note)
        self.assertIn("超出原文范围 1～120", by["存储流目标帧率"].note)
        self.assertIn("100～127：自定义", by["存储流编码模式"].note)
        self.assertNotIn("超出原文范围", by["存储流编码模式"].note)
        osd = by["OSD 字幕叠加设置"]
        self.assertIn("保留位 bit7～bit10 非零：0x0080", osd.note)
        self.assertIn("当前置位：自定义 bit11", osd.note)
        # Logical channel 0 is not promoted to "all channels" in this table.
        self.assertEqual(by["逻辑通道号"].value, 0)
        self.assertIn("不做该推断", by["逻辑通道号"].note)
        self.assertNotIn("0 表示所有通道", by["逻辑通道号"].note)

        zero_n, cur_z = self.call(0x0077, b"\x00", offset=0x10)
        self.assertEqual(cur_z.diagnostics, [])
        self.assertEqual([c.name for c in zero_n.children], ["需单独设置视频参数的通道数量"])
        self.assertEqual(zero_n.children[0].value, 0)
        self.assertEqual(zero_n.offset, 0x10)

        bad_values = [b"", b"\x00\x00", b"\x01" + bytes(20), b"\x01" + bytes(22),
                      bytes([255]) + bytes(3)]
        for bad in bad_values:
            r, c = self.call(0x0077, bad, offset=0x23)
            self.assertEqual(r.name, "单独视频通道参数设置")
            self.assertEqual((r.raw, r.offset, r.value, r.children), (bad, 0x23, None, []))
            self.assertIn("长度不一致", r.note)
            self.assertIn("仅保留原始字节", r.note)
            self.assertIn(f"实得 {len(bad)} 字节", r.note)
            self.assertEqual(c.diagnostics, [])

    def test_0079_valid_boundaries_and_bad_lengths(self):
        root, cur = self.call(0x0079, bytes([20, 5, 1]), offset=0x50)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual(root.name, "特殊报警录像参数设置")
        self.assertEqual((root.raw, root.offset, root.length), (b"\x14\x05\x01", 0x50, 3))
        self.assertEqual([c.name for c in root.children],
                         ["特殊报警录像存储阈值", "特殊报警录像持续时间", "特殊报警标识起始时间"])
        self.assertEqual([c.value for c in root.children], [20, 5, 1])
        self.assertEqual([c.offset for c in root.children], [0x50, 0x51, 0x52])
        for key in ("1～99", "默认值 20", "%"):
            self.assertIn(key, root.children[0].note)
        for key in ("分钟（min）", "默认值 5", "最长持续时间"):
            self.assertIn(key, root.children[1].note)
        for key in ("分钟（min）", "默认值 1", "特殊报警发生前"):
            self.assertIn(key, root.children[2].note)
        self.assertNotIn("超出原文范围", root.children[0].note)

        ok, cur_ok = self.call(0x0079, bytes([1, 0, 0]))
        self.assertEqual(cur_ok.diagnostics, [])
        self.assertNotIn("超出原文范围", ok.children[0].note)
        ok99, cur99 = self.call(0x0079, bytes([99, 255, 255]))
        self.assertEqual(cur99.diagnostics, [])
        self.assertNotIn("超出原文范围", ok99.children[0].note)

        for bad_threshold in (0, 100, 255):
            r, c = self.call(0x0079, bytes([bad_threshold, 5, 1]))
            self.assertEqual(c.diagnostics, [])
            self.assertEqual(r.children[0].value, bad_threshold)
            self.assertIn("超出原文范围 1～99", r.children[0].note)
            self.assertIn("仅附注", r.children[0].note)
            self.assertNotIn("超出原文范围", r.children[1].note)

        for bad in (b"", b"\x14\x05", b"\x14\x05\x01\x00"):
            r, c = self.call(0x0079, bad, offset=0x11)
            self.assertEqual(r.name, "特殊报警录像参数设置")
            self.assertEqual((r.raw, r.offset, r.value, r.children), (bad, 0x11, None, []))
            self.assertIn("长度不一致", r.note)
            self.assertIn("3 字节", r.note)
            self.assertIn(f"实得 {len(bad)} 字节", r.note)
            self.assertEqual(c.diagnostics, [])

    def test_007a_mask_words_children_and_reserved(self):
        root, cur = self.call(0x007A, bytes.fromhex("00000021"), offset=0x50)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual(root.name, "视频相关报警屏蔽字")
        self.assertEqual((root.raw, root.offset, root.value), (bytes.fromhex("00000021"), 0x50, "0x00000021"))
        self.assertEqual(len(root.children), 7)
        for bit, label in self.VIDEO_ALARM_NAMES.items():
            c = root.children[bit]
            self.assertEqual((c.name, c.value, c.offset, c.raw, c.length),
                             (f"bit{bit} {label}", 1 if bit in (0, 5) else 0, 0x50, b"", 0))
        self.assertIn("已屏蔽：视频信号丢失报警、异常驾驶行为报警", root.note)
        self.assertIn("相应位为 1 则相应类型的报警被屏蔽", root.note)
        self.assertIn("bit7～bit31 为表13 预留位", root.note)
        self.assertNotIn("保留位 bit7", root.note)

        zero, cur_z = self.call(0x007A, b"\x00\x00\x00\x00")
        self.assertEqual(cur_z.diagnostics, [])
        self.assertEqual(zero.value, "0x00000000")
        self.assertEqual([c.value for c in zero.children], [0] * 7)
        self.assertIn("已屏蔽：无", zero.note)

        resv, cur_r = self.call(0x007A, bytes.fromhex("80000001"), offset=0x30)
        self.assertEqual([(d.code, d.severity, d.start, d.end) for d in cur_r.diagnostics],
                         [(RESERVED_BIT, "warning", 0x30, 0x34)])
        self.assertEqual(resv.value, "0x80000001")
        self.assertEqual(resv.children[0].value, 1)
        self.assertIn("保留位 bit7～bit31 非零：0x80000000", resv.note)
        self.assertIn("已屏蔽：视频信号丢失报警", resv.note)

        for bad in (b"", b"\x00\x00\x21", b"\x00" * 5):
            r, c = self.call(0x007A, bad, offset=0x12)
            self.assertEqual(r.name, "视频相关报警屏蔽字")
            self.assertEqual((r.raw, r.offset, r.value, r.children), (bad, 0x12, None, []))
            self.assertIn("长度不一致", r.note)
            self.assertIn("4 字节", r.note)
            self.assertIn(f"实得 {len(bad)} 字节", r.note)
            self.assertEqual(c.diagnostics, [])

    def test_007b_image_analysis_parameters_and_bad_lengths(self):
        root, cur = self.call(0x007B, bytes([45, 80]), offset=0x50)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual(root.name, "图像分析报警参数设置")
        self.assertEqual((root.raw, root.offset, root.length), (b"\x2d\x50", 0x50, 2))
        self.assertEqual([c.name for c in root.children], ["车辆核载人数", "疲劳程度阈值"])
        self.assertEqual([c.value for c in root.children], [45, 80])
        self.assertEqual([c.offset for c in root.children], [0x50, 0x51])
        self.assertIn("核定载客人数", root.children[0].note)
        self.assertIn("超过时产生报警", root.children[0].note)
        self.assertIn("疲劳驾驶报警阈值", root.children[1].note)
        self.assertIn("超过时产生报警", root.children[1].note)
        for vals in (bytes([0, 0]), bytes([255, 255])):
            r, c = self.call(0x007B, vals)
            self.assertEqual(c.diagnostics, [])
            self.assertEqual([ch.value for ch in r.children], list(vals))
        for bad in (b"", b"\x2d", b"\x2d\x50\x00"):
            r, c = self.call(0x007B, bad, offset=0x13)
            self.assertEqual(r.name, "图像分析报警参数设置")
            self.assertEqual((r.raw, r.offset, r.value, r.children), (bad, 0x13, None, []))
            self.assertIn("长度不一致", r.note)
            self.assertIn("2 字节", r.note)
            self.assertIn(f"实得 {len(bad)} 字节", r.note)
            self.assertEqual(c.diagnostics, [])

    def test_007c_valid_wakeup_schedule_offsets(self):
        value = bytes([0x03, 0x05, 0x55]) + self.schedule(
            ["0630", "0730", "0800", "0900", "1200", "1300", "1800", "1900"], enable=0x05)
        self.assertEqual(len(value), 20)
        root, cur = self.call(0x007C, value, offset=0x50)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual(root.name, "终端休眠唤醒模式设置")
        self.assertEqual((root.raw, root.offset, root.length), (value, 0x50, 20))
        self.assertEqual([c.name for c in root.children],
                         ["休眠唤醒模式", "唤醒条件类型", "定时唤醒日设置", "日定时唤醒参数列表"])
        mode, cond, days, group = root.children
        self.assertEqual([mode.value, cond.value, days.value], [0x03, 0x05, 0x55])
        self.assertEqual([mode.offset, cond.offset, days.offset, group.offset],
                         [0x50, 0x51, 0x52, 0x53])
        self.assertEqual([mode.length, cond.length, days.length, group.length], [1, 1, 1, 17])
        self.assertIn("当前置位：条件唤醒、定时唤醒", mode.note)
        for key in ("bit0 条件唤醒", "bit1 定时唤醒", "bit2 手动唤醒", "bit3～bit7 报批稿未定义"):
            self.assertIn(key, mode.note)
        self.assertIn("当前置位：紧急报警、车辆开门", cond.note)
        for key in ("bit0 紧急报警", "bit1 碰撞侧翻报警", "bit2 车辆开门", "休眠唤醒模式 bit0"):
            self.assertIn(key, cond.note)
        self.assertIn("当前置位：周一、周三、周五、周日", days.note)
        for key in ("bit0 周一", "bit1 周二", "bit2 周三", "bit3 周四", "bit4 周五", "bit5 周六", "bit6 周日", "bit7 报批稿未定义"):
            self.assertIn(key, days.note)
        self.assertEqual(group.name, "日定时唤醒参数列表")
        self.assertEqual(group.raw, value[3:])
        self.assertEqual(group.length, 17)
        self.assertEqual([c.name for c in group.children], [
            "定时唤醒启用标志", "时间段1唤醒时间", "时间段1关闭时间",
            "时间段2唤醒时间", "时间段2关闭时间", "时间段3唤醒时间", "时间段3关闭时间",
            "时间段4唤醒时间", "时间段4关闭时间",
        ])
        self.assertEqual([c.value for c in group.children], [
            0x05, "0630", "0730", "0800", "0900", "1200", "1300", "1800", "1900",
        ])
        self.assertEqual([c.offset - group.offset for c in group.children], [0, 1, 3, 5, 7, 9, 11, 13, 15])
        self.assertEqual([c.length for c in group.children], [1, 2, 2, 2, 2, 2, 2, 2, 2])
        for key in ("bit0 时间段1唤醒时间启用", "bit1 时间段2唤醒时间启用",
                    "bit2 时间段3唤醒时间启用", "bit3 时间段4唤醒时间启用",
                    "当前启用：时间段1、时间段3"):
            self.assertIn(key, group.children[0].note)
        for i, name in enumerate(["时间段1唤醒时间", "时间段1关闭时间"], start=1):
            note = group.children[i].note
            self.assertIn("BCD[2]", note)
            self.assertIn("HHMM", note)
            self.assertIn("00:00～23:59", note)
            self.assertNotIn("超出原文范围", note)
        self.assertIn("各时间段应不重叠", group.note)
        self.assertIn("不做重叠判定", group.note)

    def test_007c_zero_values_and_conditional_field_soft_note(self):
        zero = bytes(20)
        root, cur = self.call(0x007C, zero)
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual([c.value for c in root.children[:3]], [0, 0, 0])
        self.assertIn("未设置任何唤醒模式", root.children[0].note)
        self.assertIn("实得 0，一致", root.children[1].note)
        self.assertIn("未设置任何唤醒模式", root.children[0].note)
        self.assertEqual([c.value for c in root.children[3].children],
                         [0, "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000"])
        self.assertIn("当前启用：无", root.children[3].children[0].note)

        # Conditional-wake bit is 0 but condition bits are non-zero: the draft
        # says this field should be 0; note only, never a warning or rejection.
        value = bytes([0x00, 0x01, 0x00]) + self.schedule(["0000"] * 8, enable=0)
        root, cur = self.call(0x007C, value, offset=0x40)
        self.assertEqual(cur.diagnostics, [])
        cond = root.children[1]
        self.assertEqual(cond.value, 1)
        self.assertIn("仅提示、不硬拒", cond.note)
        self.assertIn("实得 0x01", cond.note)
        self.assertIn("原文要求此字段置 0", cond.note)

        # When conditional wake is enabled, no mismatch note is appended.
        value_on = bytes([0x01, 0x01, 0x00]) + self.schedule(["0000"] * 8, enable=0)
        root_on, cur_on = self.call(0x007C, value_on)
        self.assertEqual(cur_on.diagnostics, [])
        self.assertEqual(root_on.children[1].value, 1)
        self.assertNotIn("仅提示、不硬拒", root_on.children[1].note)
        self.assertNotIn("实得 0x01", root_on.children[1].note)

    def test_007c_undefined_bits_warn_with_offsets(self):
        value = bytes([0x81, 0x08, 0x80]) + self.schedule(["0000"] * 8, enable=0x10)
        root, cur = self.call(0x007C, value, offset=0x40)
        self.assertEqual([(d.code, d.severity, d.start, d.end) for d in cur.diagnostics],
                         [(RESERVED_BIT, "warning", 0x40, 0x41),
                          (RESERVED_BIT, "warning", 0x41, 0x42),
                          (RESERVED_BIT, "warning", 0x42, 0x43),
                          (RESERVED_BIT, "warning", 0x43, 0x44)])
        self.assertEqual(errors_of(cur), [])
        self.assertEqual([c.value for c in root.children[:3]], [0x81, 0x08, 0x80])
        self.assertIn("未定义位 bit3～bit7 非零：0x80", root.children[0].note)
        self.assertIn("未定义位 bit3～bit7 非零：0x08", root.children[1].note)
        self.assertIn("未定义位 bit7 非零：0x80", root.children[2].note)
        self.assertIn("未定义位 bit4～bit7 非零：0x10", root.children[3].children[0].note)
        self.assertEqual(root.children[3].children[0].value, 0x10)

    def test_007c_bcd_warnings_and_out_of_range_times(self):
        # t1 wake invalid nibble; t1 close minute 60; t2 wake 24:60; rest valid.
        times = ["0A30", "0060", "2460", "2359", "0000", "1200", "1800", "1900"]
        value = bytes([0x03, 0x05, 0x01]) + self.schedule(times, enable=0x0F)
        root, cur = self.call(0x007C, value, offset=0x30)
        self.assertEqual([(d.code, d.severity, d.start, d.end) for d in cur.diagnostics],
                         [(INVALID_BCD, "warning", 0x30 + 4, 0x30 + 6)])
        self.assertEqual(errors_of(cur), [])
        sub = root.children[3].children
        self.assertEqual(sub[1].value, "0A 30")
        self.assertEqual(sub[1].raw, b"\x0a\x30")
        self.assertIn("非十进制 BCD 半字节", sub[1].note)
        self.assertIn("保留原始字节", sub[1].note)
        self.assertEqual(sub[2].value, "0060")
        self.assertIn("实得 0060 超出原文范围 00:00～23:59", sub[2].note)
        self.assertIn("仅附注", sub[2].note)
        self.assertEqual(sub[3].value, "2460")
        self.assertIn("实得 2460 超出原文范围 00:00～23:59", sub[3].note)
        self.assertEqual(sub[4].value, "2359")
        self.assertNotIn("超出原文范围", sub[4].note)
        self.assertEqual(sub[8].value, "1900")
        self.assertNotIn("超出原文范围", sub[8].note)

    def test_007c_bad_lengths(self):
        for bad in (b"", bytes(19), bytes(21), bytes(40)):
            r, c = self.call(0x007C, bad, offset=0x14)
            self.assertEqual(r.name, "终端休眠唤醒模式设置")
            self.assertEqual((r.raw, r.offset, r.value, r.children), (bad, 0x14, None, []))
            self.assertIn("长度不一致", r.note)
            self.assertIn("20 字节", r.note)
            self.assertIn(f"实得 {len(bad)} 字节", r.note)
            self.assertEqual(c.diagnostics, [])

    def test_offset_none_and_cursor_is_not_advanced_or_written(self):
        root, cur = self.call(0x0079, bytes([20, 5, 1]), offset=None)
        self.assertIsNone(root.offset)
        self.assertEqual([c.offset for c in root.children], [None, None, None])
        self.assertEqual(root.raw, bytes([20, 5, 1]))
        self.assertEqual(cur.diagnostics, [])

        cur = BodyCursor(b"\xaa\xbb", base=7)
        cur.pos = 1
        root75, c75 = self.call(0x0075, self.body_0075(), offset=0x50, cursor=cur)
        self.assertEqual(cur.pos, 1)
        self.assertEqual(cur.fields, [])
        self.assertEqual(cur.diagnostics, [])
        self.assertEqual([c.offset for c in root75.children[:3]], [0x50, 0x51, 0x52])

        bad_bcd = bytes([0x03, 0x05, 0x01]) + self.schedule(["0A30"] + ["0000"] * 7)
        root_b, c_b = self.call(0x007C, bad_bcd, offset=0x60, cursor=cur)
        self.assertEqual(cur.pos, 1)
        self.assertEqual(cur.fields, [])
        self.assertEqual([(d.code, d.severity) for d in cur.diagnostics],
                         [(INVALID_BCD, "warning")])
        self.assertEqual(root_b.offset, 0x60)


# ============================================================ engine wiring
def _xor(data: bytes) -> int:
    value = 0
    for byte in data:
        value ^= byte
    return value


def _escape(data: bytes) -> bytes:
    out = bytearray()
    for byte in data:
        if byte == 0x7E:
            out += b"\x7d\x02"
        elif byte == 0x7D:
            out += b"\x7d\x01"
        else:
            out.append(byte)
    return bytes(out)


def frame808(message_id: int, body: bytes = b"", version: str = "2013") -> bytes:
    """Minimal synthetic JT808 frame builder local to this test module."""
    attrs = len(body) & 0x03FF
    if version == "2019":
        attrs |= 0x4000
        head = (message_id.to_bytes(2, "big") + attrs.to_bytes(2, "big") + b"\x01"
                + bytes.fromhex("01234567890123456789"))
    else:
        head = (message_id.to_bytes(2, "big") + attrs.to_bytes(2, "big")
                + bytes.fromhex("012345678901"))
    content = head + (1).to_bytes(2, "big") + body
    return b"\x7e" + _escape(content + bytes([_xor(content)])) + b"\x7e"


class EngineWiringTests(unittest.TestCase):
    def test_engine_profile_gating_and_reference_declaration(self):
        from msgcheck.engine import decode_body_for, decode_sources
        from msgcheck.inputs import InputSource

        direct = decode_body_for(message_id=0x9105, schema_version="2013",
                                 body=b"\x01\x05", profile=PROFILE)
        self.assertIsNotNone(direct)
        self.assertEqual(direct.name, "报批稿参考·实时音视频传输状态通知")
        self.assertEqual(direct.status, BODY_FULL)
        self.assertIsNone(decode_body_for(message_id=0x9105, schema_version="2013",
                                          body=b"\x01\x05", profile="core"))
        # Core messages are never redirected to the extension table: 0x8103
        # stays the core "设置终端参数" decoder in both profiles.
        for chosen in ("core", PROFILE):
            core_8103 = decode_body_for(message_id=0x8103, schema_version="2013",
                                        body=b"\x00", profile=chosen)
            self.assertIsNotNone(core_8103)
            self.assertEqual(core_8103.name, "设置终端参数")
            self.assertNotIn("报批稿参考", core_8103.name)

        src = InputSource(name="synthetic", data=frame808(0x9105, b"\x01\x05"))
        report = decode_sources([src], protocol="jt808", version="auto", profile=PROFILE)
        self.assertEqual(len(report.frames), 1)
        frame = report.frames[0]
        self.assertEqual(frame.integrity, "pass")
        self.assertEqual(frame.body_status, BODY_FULL)
        self.assertEqual(frame.schema_profile, PROFILE)
        self.assertEqual(frame.message_name, "报批稿参考·实时音视频传输状态通知")
        self.assertTrue(any(d.code == REFERENCE_ONLY and d.severity == "info"
                            for d in frame.diagnostics))
        self.assertEqual([(f.name, f.value) for f in frame.fields[-2:]],
                         [("逻辑通道号", 1), ("丢包率", 5)])

        core_report = decode_sources([src], protocol="jt808", version="auto", profile="core")
        self.assertEqual(len(core_report.frames), 1)
        core_frame = core_report.frames[0]
        self.assertEqual(core_frame.integrity, "pass")
        self.assertEqual(core_frame.body_status, BODY_UNSUPPORTED)
        self.assertTrue(any(d.code == UNSUPPORTED_MESSAGE for d in core_frame.diagnostics))
        self.assertFalse(any(d.code == REFERENCE_ONLY for d in core_frame.diagnostics))
        self.assertEqual(core_frame.schema_profile, "core")

    def test_engine_2019_envelope_combination_is_labelled(self):
        from msgcheck.engine import decode_sources
        from msgcheck.inputs import InputSource

        src = InputSource(name="synthetic", data=frame808(0x9105, b"\x01\x05", version="2019"))
        report = decode_sources([src], protocol="jt808", version="auto", profile=PROFILE)
        self.assertEqual(len(report.frames), 1)
        frame = report.frames[0]
        self.assertEqual(frame.integrity, "pass")
        self.assertEqual(frame.body_status, BODY_FULL)
        self.assertEqual(frame.message_name, "报批稿参考·实时音视频传输状态通知")
        self.assertTrue(any(d.code == REFERENCE_ONLY for d in frame.diagnostics))
        self.assertTrue(any(d.code == "SCHEMA_EXPERIMENTAL_ENVELOPE_COMBINATION"
                            for d in frame.diagnostics))
        self.assertEqual([(f.name, f.value) for f in frame.fields[-2:]],
                         [("逻辑通道号", 1), ("丢包率", 5)])


if __name__ == "__main__":
    unittest.main()
