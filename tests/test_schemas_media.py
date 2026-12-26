"""Schema-level tests for JT/T 808 multimedia/camera message bodies.

Every body and payload below is synthetic and built independently in this
file from int.to_bytes / bytes.fromhex; no production encoder is reused to
produce the inputs, and no real capture or vendor data is involved.
"""
import unittest

from msgcheck.diagnostics import (
    BODY_TRAILING_BYTES, BODY_TRUNCATED, INVALID_BCD, OPAQUE_PAYLOAD,
    PENDING_CONFIRMATION, SOURCE_ERRATUM, UNKNOWN_ENUM,
)
from msgcheck.jt808.schemas._base import decode_schema
from msgcheck.jt808.schemas.media import SCHEMAS

VERSIONS = ("2013", "2019")
MEDIA_IDS = (
    0x0800, 0x0801, 0x0802, 0x0805, 0x8800,
    0x8801, 0x8802, 0x8803, 0x8804, 0x8805,
)
EXPECTED_NAMES = {
    0x0800: "多媒体事件信息上传",
    0x0801: "多媒体数据上传",
    0x0802: "存储多媒体数据检索应答",
    0x0805: "摄像头立即拍摄命令应答",
    0x8800: "多媒体数据上传应答",
    0x8801: "摄像头立即拍摄命令",
    0x8802: "存储多媒体数据检索",
    0x8803: "存储多媒体数据上传命令",
    0x8804: "录音开始命令",
    0x8805: "单条存储多媒体数据检索上传命令",
}
SCHEMA = {(s.version, s.message_id): s for s in SCHEMAS}

# Synthetic fixtures.  POSITION_28 is deliberately not a valid position
# report (the schema keeps the 28-byte 0x0200 basic body opaque as a unit).
POSITION_28 = bytes(range(0x00, 0x1C))
POSITION_28_B = bytes(range(0x64, 0x80))
SMALL_PAYLOAD = b"\x10\x20\x7e\x7d\x00\xff\x80\x55"

EVENT_0800_LABELS = {
    0: "平台下发指令", 1: "定时动作", 2: "抢劫报警触发",
    3: "碰撞侧翻报警触发", 4: "门开拍照", 5: "门关拍照",
    6: "车门由开变关", 7: "定距拍照",
}
EVENT_0801_LABELS = {
    0: "平台下发指令", 1: "定时动作", 2: "抢劫报警触发",
    3: "碰撞侧翻报警触发",
}
EVENT_0801_2019_EXTRA = {4: "打开车门", 5: "关闭车门"}
RESOLUTION_SNIPPETS = {
    0x01: "320×240", 0x02: "640×480", 0x03: "800×600",
    0x04: "1024×768", 0x05: "176×144", 0x06: "352×288",
    0x07: "704×288", 0x08: "704×576",
}


# ------------------------------------------------------------------ builders
def u8(value):
    return bytes([value])


def u16(value):
    return value.to_bytes(2, "big")


def u32(value):
    return value.to_bytes(4, "big")


def make_0800(mid=0x11223344, mtype=0, fmt=1, event=2, channel=3):
    return u32(mid) + u8(mtype) + u8(fmt) + u8(event) + u8(channel)


def make_0801(mid=0x11223344, mtype=0, fmt=1, event=1, channel=3,
              pos=POSITION_28, payload=SMALL_PAYLOAD):
    return (u32(mid) + u8(mtype) + u8(fmt) + u8(event) + u8(channel)
            + pos + payload)


def make_8800(mid=0x11223344, count=None, ids=()):
    body = u32(mid)
    if count is not None:
        body += u8(count) + b"".join(u16(x) for x in ids)
    return body


def make_8801(channel=2, command=3, interval=10, save=1, resolution=6,
              quality=8, brightness=128, contrast=64, saturation=64,
              chroma=64):
    return b"".join((
        u8(channel), u16(command), u16(interval), u8(save), u8(resolution),
        u8(quality), u8(brightness), u8(contrast), u8(saturation), u8(chroma),
    ))


def make_0805(serial=0x1234, result=0, ids=(), count=None):
    body = u16(serial) + u8(result)
    if result == 0:
        n = len(ids) if count is None else count
        body += u16(n) + b"".join(u32(x) for x in ids)
    return body


def make_8802(mtype=0, channel=0, event=1,
              start="250101123000", end="250101235959"):
    return (u8(mtype) + u8(channel) + u8(event)
            + bytes.fromhex(start) + bytes.fromhex(end))


def make_item(mid=0x11223344, mtype=0, channel=0, event=0, pos=POSITION_28):
    return u32(mid) + u8(mtype) + u8(channel) + u8(event) + pos


def make_0802(serial=0x1234, items=()):
    return u16(serial) + u16(len(items)) + b"".join(items)


def make_8803(mtype=1, channel=0, event=2,
              start="250101000000", end="260101235959", delete=1):
    return (u8(mtype) + u8(channel) + u8(event)
            + bytes.fromhex(start) + bytes.fromhex(end) + u8(delete))


def make_8804(command=1, seconds=30, save=1, rate=2):
    return u8(command) + u16(seconds) + u8(save) + u8(rate)


def make_8805(mid=0x11223344, delete=1):
    return u32(mid) + u8(delete)


def sample_body(mid):
    """A clean, fully valid body for one message ID (valid in both versions)."""
    if mid == 0x0800:
        return make_0800()
    if mid == 0x0801:
        return make_0801()
    if mid == 0x0802:
        return make_0802(items=(
            make_item(),
            make_item(mid=2, mtype=2, channel=255, event=3, pos=POSITION_28_B),
        ))
    if mid == 0x0805:
        return make_0805(ids=(0x01020304, 0xA0B0C0D0))
    if mid == 0x8800:
        return make_8800()
    if mid == 0x8801:
        return make_8801()
    if mid == 0x8802:
        return make_8802()
    if mid == 0x8803:
        return make_8803()
    if mid == 0x8804:
        return make_8804()
    if mid == 0x8805:
        return make_8805()
    raise AssertionError(f"no sample for 0x{mid:04X}")


# ------------------------------------------------------------------- helpers
def decode(mid, version, body, *, profile="core", base_offset=0):
    schema_obj = SCHEMA[(version, mid)]
    return decode_schema(schema_obj, body, version=version, profile=profile,
                         message_id=mid, base_offset=base_offset)


def codes(result):
    return [d.code for d in result.diagnostics]


def errors(result):
    return [d for d in result.diagnostics if d.severity == "error"]


def warnings(result):
    return [d for d in result.diagnostics if d.severity == "warning"]


def infos(result):
    return [d for d in result.diagnostics if d.severity == "info"]


def walk_fields(fields):
    for field in fields:
        yield field
        yield from walk_fields(field.children)


class MediaTestBase(unittest.TestCase):
    def assert_partition(self, fields, data, start=0):
        """Fields cover data contiguously with exact raw bytes and offsets."""
        cursor = start
        for field in fields:
            self.assertEqual(field.offset, cursor,
                             f"offset of {field.name!r}")
            self.assertEqual(field.length, len(field.raw),
                             f"length of {field.name!r}")
            cursor += len(field.raw)
        self.assertEqual(cursor, start + len(data))
        self.assertEqual(b"".join(f.raw for f in fields), data)

    def assert_clean(self, result):
        self.assertEqual(result.status, "full")
        self.assertEqual(errors(result), [])
        self.assertEqual(warnings(result), [])

    def assert_only_warning(self, result, code, start, end=None):
        found = warnings(result)
        self.assertEqual(len(found), 1,
                         [d.to_dict() for d in result.diagnostics])
        self.assertEqual(found[0].code, code)
        self.assertEqual(found[0].start, start)
        if end is not None:
            self.assertEqual(found[0].end, end)
        return found[0]

    def assert_one_unknown(self, result, start, end):
        warning = self.assert_only_warning(result, UNKNOWN_ENUM, start, end)
        self.assertEqual(result.status, "full")
        self.assertEqual(errors(result), [])
        self.assertIn("保留原值", warning.message)
        return warning

    def assert_truncated_cuts(self, mid, version, body, cuts):
        for cut in cuts:
            with self.subTest(version=version, mid=f"0x{mid:04X}", cut=cut):
                piece = body[:cut]
                result = decode(mid, version, piece)
                self.assertEqual(result.status, "partial")
                self.assertIn(BODY_TRUNCATED, codes(result))
                self.assertTrue(any(d.code == BODY_TRUNCATED and
                                    d.severity == "error"
                                    for d in result.diagnostics))
                # Failed readers lose nothing: every input byte is still
                # represented by decoded fields or the error remainder.
                self.assert_partition(result.fields, piece)

    def assert_truncated_all_cuts(self, mid, version, body):
        self.assert_truncated_cuts(mid, version, body, range(len(body)))


# ============================================================== registration
class RegistrationTests(MediaTestBase):
    def test_twenty_entries_exactly_two_versions_per_id(self):
        self.assertEqual(len(SCHEMAS), 20)
        keys = [(s.version, s.message_id) for s in SCHEMAS]
        self.assertEqual(len(set(keys)), len(keys), "duplicate registration")
        for version in VERSIONS:
            for mid in MEDIA_IDS:
                self.assertIn((version, mid), SCHEMA)
        for schema_obj in SCHEMAS:
            self.assertIn(schema_obj.version, VERSIONS)
            self.assertIn(schema_obj.message_id, MEDIA_IDS)
            self.assertTrue(callable(schema_obj.decoder))

    def test_names_match_original_clause_titles(self):
        for version in VERSIONS:
            for mid, name in EXPECTED_NAMES.items():
                with self.subTest(version=version, mid=f"0x{mid:04X}"):
                    self.assertEqual(SCHEMA[(version, mid)].name, name)


# ========================================================== all-message sweep
class AllMessagesTests(MediaTestBase):
    def test_every_id_both_versions_valid_full(self):
        for version in VERSIONS:
            for mid in MEDIA_IDS:
                body = sample_body(mid)
                with self.subTest(version=version, mid=f"0x{mid:04X}"):
                    result = decode(mid, version, body)
                    self.assertEqual(result.name, EXPECTED_NAMES[mid])
                    self.assert_clean(result)
                    self.assert_partition(result.fields, body)
                    self.assertEqual(result.fields[0].offset, 0)

    def test_every_id_both_versions_respects_base_offset(self):
        for version in VERSIONS:
            for mid in MEDIA_IDS:
                body = sample_body(mid)
                with self.subTest(version=version, mid=f"0x{mid:04X}"):
                    result = decode(mid, version, body, base_offset=17)
                    self.assert_clean(result)
                    self.assert_partition(result.fields, body, start=17)
                    for field in walk_fields(result.fields):
                        self.assertGreaterEqual(field.offset, 17)
                        self.assertEqual(field.length, len(field.raw))
                    for diag in result.diagnostics:
                        if diag.start is not None:
                            self.assertGreaterEqual(diag.start, 17)

    def test_notes_are_chinese_and_raw_is_never_dropped(self):
        for version in VERSIONS:
            for mid in MEDIA_IDS:
                body = sample_body(mid)
                with self.subTest(version=version, mid=f"0x{mid:04X}"):
                    result = decode(mid, version, body)
                    self.assert_partition(result.fields, body)
                    for field in walk_fields(result.fields):
                        self.assertEqual(field.raw, body[
                            field.offset:field.offset + field.length])
                        # Every field carries an annotation.  Notes are in
                        # Chinese except standard codec labels and the one
                        # 2019 0x0801 format note (表72 prints only
                        # 0:JPEG ... 4:WMV without "其他保留").
                        self.assertTrue(field.note, field.name)
                        if not any("\u4e00" <= ch <= "\u9fff"
                                   for ch in field.note):
                            self.assertEqual(
                                (version, mid, field.name),
                                ("2019", 0x0801, "多媒体格式编码"))
                            self.assertEqual(
                                field.note,
                                "0：JPEG；1：TIF；2：MP3；3：WAV；4：WMV")


# =================================================================== 0x0800
class Message0800Tests(MediaTestBase):
    NAMES = ["多媒体数据ID", "多媒体类型", "多媒体格式编码", "事件项编码", "通道ID"]

    def test_valid_event_codes_0_to_7_both_versions(self):
        for version in VERSIONS:
            for event in range(8):
                body = make_0800(event=event)
                with self.subTest(version=version, event=event):
                    result = decode(0x0800, version, body)
                    self.assert_clean(result)
                    self.assertEqual([f.name for f in result.fields], self.NAMES)
                    self.assertEqual([f.value for f in result.fields],
                                     [0x11223344, 0, 1, event, 3])
                    self.assertEqual([f.offset for f in result.fields],
                                     [0, 4, 5, 6, 7])
                    self.assertIn(EVENT_0800_LABELS[event],
                                  result.fields[3].note)
                    self.assert_partition(result.fields, body)
        # Event 6 wording follows each printing; both accept codes 0-7.
        note_2013 = decode(0x0800, "2013", make_0800(event=6)).fields[3].note
        note_2019 = decode(0x0800, "2019", make_0800(event=6)).fields[3].note
        self.assertIn("时速", note_2013)
        self.assertIn("车速", note_2019)
        self.assertNotEqual(note_2013, note_2019)

    def test_media_type_boundaries(self):
        for version in VERSIONS:
            for mtype in (0, 1, 2):
                result = decode(0x0800, version, make_0800(mtype=mtype))
                with self.subTest(version=version, mtype=mtype):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[1].value, mtype)
                    self.assertIn(("图像", "音频", "视频")[mtype],
                                  result.fields[1].note)
            for mtype in (3, 255):
                body = make_0800(mtype=mtype)
                with self.subTest(version=version, mtype=mtype):
                    result = decode(0x0800, version, body)
                    self.assert_one_unknown(result, 4, 5)
                    self.assertEqual(result.fields[1].value, mtype)
                    self.assertEqual(result.fields[1].raw, u8(mtype))
                    self.assertIn("未知取值", result.fields[1].note)
                    self.assertIn("保留原值", result.fields[1].note)
                    self.assert_partition(result.fields, body)

    def test_media_format_boundaries(self):
        snippets = {0: "JPEG", 1: "TIF", 2: "MP3", 3: "WAV", 4: "WMV"}
        for version in VERSIONS:
            for fmt in range(5):
                result = decode(0x0800, version, make_0800(fmt=fmt))
                with self.subTest(version=version, fmt=fmt):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[2].value, fmt)
                    self.assertIn(snippets[fmt], result.fields[2].note)
                    # 2013 表80 and 2019 表71 both print "其他保留".
                    self.assertIn("其他取值保留", result.fields[2].note)
            for fmt in (5, 255):
                body = make_0800(fmt=fmt)
                with self.subTest(version=version, fmt=fmt):
                    result = decode(0x0800, version, body)
                    self.assert_one_unknown(result, 5, 6)
                    self.assertEqual(result.fields[2].value, fmt)
                    self.assertEqual(result.fields[2].raw, u8(fmt))
                    self.assertIn("保留原值", result.fields[2].note)
                    self.assert_partition(result.fields, body)

    def test_event_boundaries_0_to_7_valid_others_warn(self):
        for version in VERSIONS:
            for event in (8, 255):
                body = make_0800(event=event)
                with self.subTest(version=version, event=event):
                    result = decode(0x0800, version, body)
                    self.assert_one_unknown(result, 6, 7)
                    self.assertEqual(result.fields[3].value, event)
                    self.assertEqual(result.fields[3].raw, u8(event))
                    self.assertIn("未知取值", result.fields[3].note)
                    self.assertIn("保留原值", result.fields[3].note)
                    self.assertIn("7：定距拍照", result.fields[3].note)
                    self.assert_partition(result.fields, body)

    def test_media_id_zero_warns_but_full_and_max_valid(self):
        for version in VERSIONS:
            body = make_0800(mid=0)
            result = decode(0x0800, version, body)
            with self.subTest(version=version, case="zero"):
                self.assert_one_unknown(result, 0, 4)
                self.assertEqual(result.fields[0].value, 0)
                self.assertEqual(result.fields[0].raw, b"\x00\x00\x00\x00")
                self.assertIn("原文要求 >0", result.fields[0].note)
                self.assertIn("保留原值", result.fields[0].note)
                self.assert_partition(result.fields, body)
            for valid_mid in (1, 0xFFFFFFFF):
                with self.subTest(version=version, mid=valid_mid):
                    body = make_0800(mid=valid_mid)
                    result = decode(0x0800, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[0].value, valid_mid)
                    self.assertEqual(result.fields[0].raw, u32(valid_mid))

    def test_channel_accepts_any_byte_without_warning(self):
        for version in VERSIONS:
            for channel in (0, 1, 255):
                body = make_0800(channel=channel)
                with self.subTest(version=version, channel=channel):
                    result = decode(0x0800, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[4].value, channel)
                    self.assertEqual(result.fields[4].raw, u8(channel))

    def test_truncation_all_cuts(self):
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x0800, version, make_0800())

    def test_trailing_bytes_partial_warning(self):
        for version in VERSIONS:
            body = make_0800() + b"\xEE"
            with self.subTest(version=version):
                result = decode(0x0800, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [BODY_TRAILING_BYTES])
                self.assertEqual(result.fields[-1].raw, b"\xEE")
                self.assertEqual(result.fields[-1].offset, 8)
                self.assert_partition(result.fields, body)

    def test_base_offset_absolute_positions(self):
        body = make_0800(mid=0, event=8)
        result = decode(0x0800, "2019", body, base_offset=12)
        self.assertEqual(result.status, "full")
        self.assertEqual([f.offset for f in result.fields],
                         [12, 16, 17, 18, 19])
        warns = warnings(result)
        self.assertEqual([(d.code, d.start, d.end) for d in warns], [
            (UNKNOWN_ENUM, 12, 16),
            (UNKNOWN_ENUM, 18, 19),
        ])
        self.assert_partition(result.fields, body, start=12)


# =================================================================== 0x0801
class Message0801Tests(MediaTestBase):
    NAMES = ["多媒体ID", "多媒体类型", "多媒体格式编码", "事件项编码",
             "通道ID", "位置基本信息", "多媒体数据包"]

    def test_valid_both_versions_full(self):
        for version in VERSIONS:
            body = make_0801()
            with self.subTest(version=version):
                result = decode(0x0801, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields], self.NAMES)
                self.assertEqual([f.value for f in result.fields[:5]],
                                 [0x11223344, 0, 1, 1, 3])
                self.assertEqual([f.offset for f in result.fields],
                                 [0, 4, 5, 6, 7, 8, 36])
                self.assertEqual([f.length for f in result.fields],
                                 [4, 1, 1, 1, 1, 28, len(SMALL_PAYLOAD)])
                self.assertEqual(result.fields[5].raw, POSITION_28)
                self.assertEqual(result.fields[5].length, 28)
                self.assertIn("0x0200", result.fields[5].note)
                self.assertIn("28", result.fields[5].note)
                self.assertIn("不含附加 TLV", result.fields[5].note)
                self.assertEqual(result.fields[6].raw, SMALL_PAYLOAD)
                self.assertIn("不透明", result.fields[6].note)
                self.assertEqual([d.code for d in result.diagnostics],
                                 [OPAQUE_PAYLOAD])
                info = result.diagnostics[0]
                self.assertEqual(info.severity, "info")
                self.assertEqual((info.start, info.end),
                                 (36, 36 + len(SMALL_PAYLOAD)))
                self.assert_partition(result.fields, body)

    def test_payload_is_opaque_binary_safe_and_not_parsed(self):
        payload = bytes(range(256)) + b"\x7e\x7d\x7e\x7d"
        for version in VERSIONS:
            body = make_0801(payload=payload)
            with self.subTest(version=version):
                result = decode(0x0801, version, body)
                self.assert_clean(result)
                self.assertEqual(len(result.fields), 7)
                self.assertEqual(result.fields[6].raw, payload)
                self.assertEqual(result.fields[6].offset, 36)
                self.assertEqual(result.fields[6].length, len(payload))
                self.assertEqual([d.code for d in infos(result)],
                                 [OPAQUE_PAYLOAD])
                self.assertEqual((infos(result)[0].start,
                                  infos(result)[0].end),
                                 (36, 36 + len(payload)))
                self.assert_partition(result.fields, body)

    def test_large_payload_is_kept_whole(self):
        payload = bytes(((i * 37 + 11) & 0xFF) for i in range(2048))
        for version in VERSIONS:
            body = make_0801(payload=payload)
            with self.subTest(version=version):
                self.assertEqual(len(body), 36 + 2048)
                result = decode(0x0801, version, body)
                self.assert_clean(result)
                self.assertEqual(result.fields[6].raw, payload)
                self.assertEqual(result.fields[6].length, 2048)
                self.assertEqual(result.fields[6].offset, 36)
                self.assertEqual(result.fields[6].value, None)
                self.assert_partition(result.fields, body)

    def test_minimum_36_bytes_full_with_empty_payload(self):
        body = make_0801(payload=b"")
        self.assertEqual(len(body), 36)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0801, version, body)
                self.assert_clean(result)
                self.assertEqual(len(result.fields), 7)
                payload_field = result.fields[6]
                self.assertEqual(payload_field.name, "多媒体数据包")
                self.assertEqual(payload_field.raw, b"")
                self.assertEqual(payload_field.length, 0)
                self.assertEqual(payload_field.offset, 36)
                self.assertEqual([d.code for d in infos(result)],
                                 [OPAQUE_PAYLOAD])
                self.assertIn("0 字节", infos(result)[0].message)
                self.assert_partition(result.fields, body)

    def test_35_bytes_truncated_at_position_body(self):
        body = make_0801(payload=b"")[:35]
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0801, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual([d.code for d in errors(result)],
                                 [BODY_TRUNCATED])
                self.assertEqual(errors(result)[0].start, 8)
                self.assertNotIn(OPAQUE_PAYLOAD, codes(result))
                self.assertEqual([f.name for f in result.fields[:5]],
                                 self.NAMES[:5])
                self.assertEqual(result.fields[-1].raw, body[8:])
                self.assertEqual(result.fields[-1].offset, 8)
                self.assertEqual(len(result.fields[-1].raw), 27)
                self.assert_partition(result.fields, body)

    def test_truncation_all_cuts_below_36(self):
        fixed = make_0801()[:36]
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x0801, version, fixed)

    def test_2013_events_only_0_to_3(self):
        for event in range(4):
            result = decode(0x0801, "2013", make_0801(event=event))
            with self.subTest(event=event):
                self.assert_clean(result)
                self.assertEqual(result.fields[3].value, event)
                self.assertIn(EVENT_0801_LABELS[event],
                              result.fields[3].note)
        for event in (4, 5, 6, 255):
            body = make_0801(event=event)
            result = decode(0x0801, "2013", body)
            with self.subTest(event=event):
                self.assert_one_unknown(result, 6, 7)
                self.assertEqual(result.fields[3].value, event)
                self.assertEqual(result.fields[3].raw, u8(event))
                self.assertIn("未知取值", result.fields[3].note)
                self.assertIn("保留原值", result.fields[3].note)
                self.assertIn("3：碰撞侧翻报警触发", result.fields[3].note)
                self.assertNotIn("打开车门", result.fields[3].note)
                self.assertNotIn("关闭车门", result.fields[3].note)
                self.assert_partition(result.fields, body)

    def test_2019_adds_open_and_close_door_events(self):
        for event in range(6):
            body = make_0801(event=event)
            result = decode(0x0801, "2019", body)
            with self.subTest(event=event):
                self.assert_clean(result)
                self.assertEqual(result.fields[3].value, event)
                if event in EVENT_0801_2019_EXTRA:
                    self.assertIn(EVENT_0801_2019_EXTRA[event],
                                  result.fields[3].note)
                else:
                    self.assertIn(EVENT_0801_LABELS[event],
                                  result.fields[3].note)
        for event in (6, 7, 255):
            body = make_0801(event=event)
            result = decode(0x0801, "2019", body)
            with self.subTest(event=event, invalid=True):
                self.assert_one_unknown(result, 6, 7)
                self.assertEqual(result.fields[3].value, event)
                self.assert_partition(result.fields, body)
        # Same wire bytes: 4/5 are unknown in 2013, valid in 2019.
        for event in (4, 5):
            body = make_0801(event=event)
            with self.subTest(cross_version_event=event):
                old = decode(0x0801, "2013", body)
                new = decode(0x0801, "2019", body)
                self.assertEqual(old.status, "full")
                self.assertEqual(new.status, "full")
                self.assertEqual([d.code for d in warnings(old)],
                                 [UNKNOWN_ENUM])
                self.assertEqual(warnings(new), [])
                self.assertEqual(old.fields[3].value, event)
                self.assertEqual(new.fields[3].value, event)
                self.assertIn("打开车门" if event == 4 else "关闭车门",
                              new.fields[3].note)

    def test_unknown_values_warn_but_keep_body_and_payload(self):
        for version in VERSIONS:
            body = make_0801(mid=0, mtype=3, fmt=5, event=2, payload=b"\xAA")
            with self.subTest(version=version):
                result = decode(0x0801, version, body)
                self.assertEqual(result.status, "full")
                self.assertEqual(errors(result), [])
                warns = warnings(result)
                self.assertEqual([d.code for d in warns],
                                 [UNKNOWN_ENUM, UNKNOWN_ENUM, UNKNOWN_ENUM])
                self.assertEqual([(d.start, d.end) for d in warns],
                                 [(0, 4), (4, 5), (5, 6)])
                self.assertEqual([f.value for f in result.fields[:5]],
                                 [0, 3, 5, 2, 3])
                self.assertEqual([f.raw for f in result.fields[:5]],
                                 [b"\x00\x00\x00\x00", b"\x03", b"\x05",
                                  b"\x02", b"\x03"])
                self.assertEqual(result.fields[6].raw, b"\xAA")
                for field in result.fields[:3]:
                    self.assertIn("保留原值", field.note)
                self.assert_partition(result.fields, body)

    def test_format_reserved_note_follows_each_printing(self):
        # 2013 表81 prints "其他保留" for 多媒体格式编码; 2019 表72 lists
        # only 0-4 and has no such phrase, so the 2019 note stays literal.
        old = decode(0x0801, "2013", make_0801(fmt=4))
        new = decode(0x0801, "2019", make_0801(fmt=4))
        self.assert_clean(old)
        self.assert_clean(new)
        self.assertIn("其他取值保留", old.fields[2].note)
        self.assertEqual(new.fields[2].note,
                         "0：JPEG；1：TIF；2：MP3；3：WAV；4：WMV")
        self.assertNotIn("其他取值保留", new.fields[2].note)
        # Unknown formats still warn and retain their value in both versions.
        for version in VERSIONS:
            body = make_0801(fmt=5)
            result = decode(0x0801, version, body)
            with self.subTest(version=version, fmt=5):
                self.assert_one_unknown(result, 5, 6)
                self.assertEqual(result.fields[2].value, 5)
                self.assertEqual(result.fields[2].raw, b"\x05")
                self.assertIn("未知取值", result.fields[2].note)
                self.assertIn("保留原值", result.fields[2].note)
                self.assert_partition(result.fields, body)

    def test_channel_accepts_any_byte_without_warning(self):
        for version in VERSIONS:
            for channel in (0, 1, 255):
                result = decode(0x0801, version,
                                make_0801(channel=channel, payload=b""))
                with self.subTest(version=version, channel=channel):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[4].value, channel)
                    self.assertEqual(result.fields[4].raw, u8(channel))

    def test_base_offset_in_new_header(self):
        body = make_0801(mid=0, payload=SMALL_PAYLOAD)
        result = decode(0x0801, "2019", body, base_offset=17)
        self.assertEqual(result.status, "full")
        self.assertEqual(result.fields[0].offset, 17)
        self.assertEqual(result.fields[5].offset, 17 + 8)
        self.assertEqual(result.fields[6].offset, 17 + 36)
        self.assert_one_unknown(result, 17, 21)
        info = infos(result)[0]
        self.assertEqual(info.code, OPAQUE_PAYLOAD)
        self.assertEqual((info.start, info.end),
                         (17 + 36, 17 + 36 + len(SMALL_PAYLOAD)))
        self.assert_partition(result.fields, body, start=17)


# =================================================================== 0x8800
class Message8800Tests(MediaTestBase):
    def test_id_only_four_bytes_full_both_versions(self):
        for version in VERSIONS:
            body = make_8800()
            with self.subTest(version=version):
                result = decode(0x8800, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields], ["多媒体ID"])
                self.assertEqual(result.fields[0].value, 0x11223344)
                self.assertIn("如收到全部数据包则没有后续字段",
                              result.fields[0].note)
                self.assert_partition(result.fields, body)

    # ---------------------------------------------------------------- 2013
    def test_2013_zero_count_is_full_with_empty_list(self):
        body = make_8800(count=0)
        self.assertEqual(len(body), 5)
        result = decode(0x8800, "2013", body)
        self.assert_clean(result)
        self.assertEqual([f.name for f in result.fields],
                         ["多媒体ID", "重传包总数", "重传包ID列表"])
        self.assertEqual([f.value for f in result.fields],
                         [0x11223344, 0, []])
        self.assertEqual([f.raw for f in result.fields],
                         [u32(0x11223344), b"\x00", b""])
        self.assertEqual([f.offset for f in result.fields], [0, 4, 5])
        self.assertEqual([f.length for f in result.fields], [4, 1, 0])
        self.assertIn("n=0", result.fields[2].note)
        self.assert_partition(result.fields, body)

    def test_2013_retransmission_ids_decoded_as_u16(self):
        ids = (2, 5, 300)
        body = make_8800(count=3, ids=ids)
        self.assertEqual(len(body), 11)
        result = decode(0x8800, "2013", body)
        self.assert_clean(result)
        self.assertEqual(result.fields[1].value, 3)
        listing = result.fields[2]
        self.assertEqual(listing.value, list(ids))
        self.assertEqual(listing.raw,
                         b"\x00\x02\x00\x05\x01\x2c")
        self.assertEqual(listing.offset, 5)
        self.assertEqual(listing.length, 6)
        self.assertIn("BYTE[2*n]", listing.note)
        self.assertIn("2 字节", listing.note)
        self.assert_partition(result.fields, body)

    def test_2013_does_not_import_2019_125_item_cap(self):
        # 2013 表82 only bounds n by BYTE and the list by BYTE[2*n]; the
        # "不超过125项" sentence appears only in 2019 表73.  n=200 is
        # structurally complete 2013 data and stays warning-free here.
        ids = tuple(range(1, 201))
        body = make_8800(count=200, ids=ids)
        self.assertEqual(len(body), 4 + 1 + 400)
        result = decode(0x8800, "2013", body)
        self.assert_clean(result)
        self.assertEqual(result.fields[1].value, 200)
        self.assertEqual(result.fields[2].value, list(ids))
        self.assertEqual(result.fields[2].length, 400)
        self.assertEqual(warnings(result), [])
        self.assert_partition(result.fields, body)

    def test_2013_id_zero_warns_but_remains_full(self):
        body = make_8800(mid=0, count=1, ids=(9,))
        result = decode(0x8800, "2013", body)
        self.assert_one_unknown(result, 0, 4)
        self.assertEqual(result.fields[0].value, 0)
        self.assertEqual(result.fields[0].raw, u32(0))
        self.assertEqual(result.fields[2].value, [9])
        self.assert_partition(result.fields, body)

    def test_2013_truncated_id_or_list(self):
        body = make_8800(count=2, ids=(1, 2))       # len 9
        # cut 4 is the valid ID-only form and is deliberately skipped.
        cuts = list(range(0, 4)) + list(range(5, 9))
        self.assert_truncated_cuts(0x8800, "2013", body, cuts)

    def test_2013_truncated_list_details(self):
        body = make_8800(count=2, ids=(1, 2))[:8]   # count=2, 3 list bytes
        result = decode(0x8800, "2013", body)
        self.assertEqual(result.status, "partial")
        self.assertEqual(len(errors(result)), 1)
        error = errors(result)[0]
        self.assertEqual(error.code, BODY_TRUNCATED)
        self.assertEqual(error.start, 5)
        self.assertIn("重传包ID列表", error.message)
        self.assertIn("需要 4 字节", error.message)
        self.assertIn("仅剩 3 字节", error.message)
        self.assertEqual([f.name for f in result.fields],
                         ["多媒体ID", "重传包总数", "错误后未继续解析的字节"])
        self.assertEqual(result.fields[1].value, 2)
        self.assertEqual(result.fields[2].raw, b"\x00\x01\x00")
        self.assertNotIn("重传包ID列表",
                         [f.name for f in result.fields])
        self.assert_partition(result.fields, body)

    def test_2013_trailing_after_list_or_count_is_partial(self):
        for extra in (b"\xEE", b"\xEE\xFF"):
            body = make_8800(count=1, ids=(7,)) + extra
            result = decode(0x8800, "2013", body)
            with self.subTest(extra=extra.hex()):
                self.assertEqual(result.status, "partial")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [BODY_TRAILING_BYTES])
                self.assertEqual(result.fields[2].value, [7])
                self.assertEqual(result.fields[-1].raw, extra)
                self.assertEqual(result.fields[-1].offset, 7)
                self.assertEqual(warnings(result)[0].start, 7)
                self.assert_partition(result.fields, body)
        # n=0 with bytes after the count is also trailing, not a list.
        body = make_8800(count=0) + b"\xAA\xBB"
        result = decode(0x8800, "2013", body)
        self.assertEqual(result.status, "partial")
        self.assertEqual(errors(result), [])
        self.assertEqual([d.code for d in warnings(result)],
                         [BODY_TRAILING_BYTES])
        self.assertEqual(result.fields[2].value, [])
        self.assertEqual(result.fields[-1].raw, b"\xAA\xBB")
        self.assertEqual(result.fields[-1].offset, 5)
        self.assert_partition(result.fields, body)

    # ---------------------------------------------------------------- 2019
    def test_2019_longer_than_id_is_pending_from_offset_4(self):
        tails = {
            "count_only_01": b"\x01",
            "count_only_00": b"\x00",
            "2013_style_one_id": b"\x01\x00\x02",
            "2013_style_two_ids": b"\x02\x00\x02\x00\x05",
            "byte_style_two_ids": b"\x02\x02\x05",
            "long": b"\x7f" + bytes(range(1, 21)),
            "all_ff": b"\xff" * 6,
        }
        for name, tail in tails.items():
            body = make_8800() + tail
            with self.subTest(tail=name):
                result = decode(0x8800, "2019", body)
                self.assertEqual(result.status, "partial")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [PENDING_CONFIRMATION])
                self.assertEqual([f.name for f in result.fields],
                                 ["多媒体ID", "待确认部分（原始字节）"])
                self.assertEqual(result.fields[0].raw, u32(0x11223344))
                self.assertEqual(result.fields[0].value, 0x11223344)
                self.assertEqual(result.fields[1].offset, 4)
                self.assertEqual(result.fields[1].raw, tail)
                names = [f.name for f in result.fields]
                self.assertNotIn("重传包总数", names)
                self.assertNotIn("重传包ID列表", names)
                self.assert_partition(result.fields, body)

    def test_2019_never_silently_applies_2013_list_layout(self):
        ids = (2, 5)
        body = make_8800(count=2, ids=ids)
        old = decode(0x8800, "2013", body)
        new = decode(0x8800, "2019", body)
        self.assertEqual(old.status, "full")
        self.assertEqual(old.fields[2].value, list(ids))
        self.assertEqual(new.status, "partial")
        self.assertEqual(errors(new), [])
        self.assertEqual([d.code for d in warnings(new)],
                         [PENDING_CONFIRMATION])
        self.assertEqual(len(new.fields), 2)
        self.assertEqual(new.fields[0].raw, body[:4])
        self.assertEqual(new.fields[1].offset, 4)
        self.assertEqual(new.fields[1].raw, body[4:])
        self.assertNotIn("重传包ID列表", [f.name for f in new.fields])
        self.assert_partition(new.fields, body)

    def test_2019_pending_respects_base_offset(self):
        tail = b"\x01\x00\x02"
        body = make_8800() + tail
        result = decode(0x8800, "2019", body, base_offset=17)
        self.assertEqual(result.status, "partial")
        self.assertEqual([d.code for d in warnings(result)],
                         [PENDING_CONFIRMATION])
        self.assertEqual([f.offset for f in result.fields], [17, 21])
        self.assertEqual(result.fields[0].raw, body[:4])
        self.assertEqual(result.fields[1].raw, tail)
        self.assert_partition(result.fields, body, start=17)

    def test_2019_four_byte_id_zero_still_full_with_warning(self):
        body = make_8800(mid=0)
        result = decode(0x8800, "2019", body)
        self.assert_one_unknown(result, 0, 4)
        self.assertEqual(result.fields[0].value, 0)
        self.assertEqual(result.fields[0].raw, u32(0))
        self.assertEqual(len(result.fields), 1)
        self.assert_partition(result.fields, body)

    def test_2019_short_id_is_truncated_not_pending(self):
        body = make_8800()
        for cut in range(4):
            with self.subTest(cut=cut):
                result = decode(0x8800, "2019", body[:cut])
                self.assertEqual(result.status, "partial")
                self.assertEqual([d.code for d in errors(result)],
                                 [BODY_TRUNCATED])
                self.assertNotIn(PENDING_CONFIRMATION, codes(result))
                self.assert_partition(result.fields, body[:cut])
        self.assert_truncated_cuts(0x8800, "2019", body, range(4))


# =================================================================== 0x8801
class Message8801Tests(MediaTestBase):
    NAMES = ["通道ID", "拍摄命令", "拍照间隔/录像时间", "保存标志", "分辨率",
             "图像/视频质量", "亮度", "对比度", "饱和度", "色度"]

    def test_valid_defaults_both_versions_full(self):
        for version in VERSIONS:
            body = make_8801()
            with self.subTest(version=version):
                result = decode(0x8801, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields], self.NAMES)
                self.assertEqual([f.value for f in result.fields],
                                 [2, 3, 10, 1, 6, 8, 128, 64, 64, 64])
                self.assertEqual([f.offset for f in result.fields],
                                 [0, 1, 3, 5, 6, 7, 8, 9, 10, 11])
                self.assertEqual([f.length for f in result.fields],
                                 [1, 2, 2, 1, 1, 1, 1, 1, 1, 1])
                notes = [f.note for f in result.fields]
                self.assertIn(">0", notes[0])
                self.assertIn("拍照张数", notes[1])
                self.assertIn("3 张", notes[1])
                self.assertIn("秒", notes[2])
                self.assertIn("最小间隔", notes[2])
                self.assertIn("保存", notes[3])
                self.assertIn("352×288", notes[4])
                self.assertIn("终端不支持", notes[4])
                self.assertIn("1～10", notes[5])
                self.assertIn("质量损失最小", notes[5])
                self.assertIn("0～255", notes[6])
                self.assertIn("0～127", notes[7])
                self.assertIn("0～127", notes[8])
                self.assertIn("0～255", notes[9])
                self.assert_partition(result.fields, body)

    def test_camera_command_word_boundaries(self):
        for version in VERSIONS:
            cases = (
                (0, "停止拍摄"),
                (0xFFFF, "录像"),
                (1, "拍照张数"),
                (3, "拍照张数"),
                (0xFFFE, "拍照张数"),
            )
            for command, snippet in cases:
                body = make_8801(command=command)
                with self.subTest(version=version, command=command):
                    result = decode(0x8801, version, body)
                    self.assert_clean(result)
                    field = result.fields[1]
                    self.assertEqual(field.value, command)
                    self.assertEqual(field.raw, u16(command))
                    self.assertIn(snippet, field.note)
                    if snippet == "拍照张数":
                        self.assertIn(f"{command} 张", field.note)
                    self.assert_partition(result.fields, body)

    def test_interval_word_boundaries(self):
        for version in VERSIONS:
            for interval in (0, 1, 30, 0xFFFF):
                body = make_8801(interval=interval)
                with self.subTest(version=version, interval=interval):
                    result = decode(0x8801, version, body)
                    self.assert_clean(result)
                    field = result.fields[2]
                    self.assertEqual(field.value, interval)
                    self.assertEqual(field.raw, u16(interval))
                    self.assertIn("秒", field.note)
                    self.assertIn("0 表示按最小间隔拍照或一直录像",
                                  field.note)

    def test_save_flag_enum(self):
        for version in VERSIONS:
            for save, snippet in ((0, "实时上传"), (1, "保存")):
                result = decode(0x8801, version, make_8801(save=save))
                with self.subTest(version=version, save=save):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[3].value, save)
                    self.assertIn(snippet, result.fields[3].note)
            for save in (2, 255):
                body = make_8801(save=save)
                result = decode(0x8801, version, body)
                with self.subTest(version=version, save=save):
                    self.assert_one_unknown(result, 5, 6)
                    self.assertEqual(result.fields[3].value, save)
                    self.assertEqual(result.fields[3].raw, u8(save))
                    self.assertIn("未知取值", result.fields[3].note)
                    self.assertIn("保留原值", result.fields[3].note)
                    self.assert_partition(result.fields, body)

    def test_resolution_2013_valid_1_to_8(self):
        for value, snippet in RESOLUTION_SNIPPETS.items():
            body = make_8801(resolution=value)
            result = decode(0x8801, "2013", body)
            with self.subTest(resolution=value):
                self.assert_clean(result)
                field = result.fields[4]
                self.assertEqual(field.value, value)
                self.assertEqual(field.raw, u8(value))
                self.assertIn(snippet, field.note)
                self.assertIn("终端不支持", field.note)
                self.assertNotIn("未知取值", field.note)
                self.assertNotIn("最低分辨率", field.note)
                self.assertNotIn("最高分辨率", field.note)
                self.assert_partition(result.fields, body)

    def test_resolution_2013_rejects_2019_reserved_values_and_unknowns(self):
        for value in (0x00, 0x09, 0x7F, 0xFE, 0xFF):
            body = make_8801(resolution=value)
            result = decode(0x8801, "2013", body)
            with self.subTest(resolution=value):
                self.assert_one_unknown(result, 6, 7)
                field = result.fields[4]
                self.assertEqual(field.value, value)
                self.assertEqual(field.raw, u8(value))
                self.assertIn("未知取值", field.note)
                self.assertIn("保留原值", field.note)
                self.assertNotIn("最低分辨率", field.note)
                self.assertNotIn("最高分辨率", field.note)
                self.assert_partition(result.fields, body)

    def test_resolution_2019_valid_0x00_to_0x08_and_0xff(self):
        for value in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                      0xFF):
            body = make_8801(resolution=value)
            result = decode(0x8801, "2019", body)
            with self.subTest(resolution=value):
                self.assert_clean(result)
                field = result.fields[4]
                self.assertEqual(field.value, value)
                self.assertEqual(field.raw, u8(value))
                self.assertIn("终端不支持", field.note)
                self.assertNotIn("未知取值", field.note)
                # The note lists the complete 2019 enum, so 0x00/0xFF are
                # present as defined options; no warning means the supplied
                # value itself was accepted.
                self.assertIn("0x00：最低分辨率", field.note)
                self.assertIn("0xFF：最高分辨率", field.note)
                if 0x01 <= value <= 0x08:
                    self.assertIn(RESOLUTION_SNIPPETS[value], field.note)
                self.assert_partition(result.fields, body)

    def test_resolution_2019_rejects_undefined_values(self):
        for value in (0x09, 0x7F, 0xFE):
            body = make_8801(resolution=value)
            result = decode(0x8801, "2019", body)
            with self.subTest(resolution=value):
                self.assert_one_unknown(result, 6, 7)
                field = result.fields[4]
                self.assertEqual(field.value, value)
                self.assertEqual(field.raw, u8(value))
                self.assertIn("未知取值", field.note)
                self.assertIn("保留原值", field.note)
                self.assert_partition(result.fields, body)

    def test_version_difference_for_resolution_0x00_and_0xff(self):
        for value in (0x00, 0xFF):
            body = make_8801(resolution=value)
            with self.subTest(resolution=value):
                old = decode(0x8801, "2013", body)
                new = decode(0x8801, "2019", body)
                self.assertEqual(old.status, "full")
                self.assertEqual(new.status, "full")
                self.assertEqual([d.code for d in warnings(old)],
                                 [UNKNOWN_ENUM])
                self.assertEqual(warnings(new), [])
                self.assertEqual(old.fields[4].value, value)
                self.assertEqual(new.fields[4].value, value)
                self.assertEqual(old.fields[4].raw, new.fields[4].raw)

    def test_channel_zero_warns_one_and_255_are_valid(self):
        for version in VERSIONS:
            result = decode(0x8801, version, make_8801(channel=0))
            with self.subTest(version=version, channel=0):
                self.assert_one_unknown(result, 0, 1)
                self.assertEqual(result.fields[0].value, 0)
                self.assertEqual(result.fields[0].raw, b"\x00")
                self.assertIn("原文要求 >0", result.fields[0].note)
                self.assertIn("保留原值", result.fields[0].note)
                self.assert_partition(result.fields, make_8801(channel=0))
            for channel in (1, 255):
                body = make_8801(channel=channel)
                with self.subTest(version=version, channel=channel):
                    result = decode(0x8801, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[0].value, channel)
                    self.assertEqual(result.fields[0].raw, u8(channel))

    def test_image_video_quality_range_1_to_10(self):
        for version in VERSIONS:
            for quality in range(1, 11):
                result = decode(0x8801, version, make_8801(quality=quality))
                with self.subTest(version=version, quality=quality):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[5].value, quality)
                    self.assertIn("1～10", result.fields[5].note)
            for quality in (0, 11, 255):
                body = make_8801(quality=quality)
                result = decode(0x8801, version, body)
                with self.subTest(version=version, quality=quality):
                    self.assert_one_unknown(result, 7, 8)
                    self.assertEqual(result.fields[5].value, quality)
                    self.assertEqual(result.fields[5].raw, u8(quality))
                    self.assertIn("超出原文取值范围 1～10，保留原值",
                                  result.fields[5].note)
                    self.assert_partition(result.fields, body)

    def test_brightness_and_chroma_accept_full_byte_range(self):
        for version in VERSIONS:
            for value in (0, 128, 255):
                body = make_8801(brightness=value, chroma=value)
                with self.subTest(version=version, value=value):
                    result = decode(0x8801, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[6].value, value)
                    self.assertEqual(result.fields[9].value, value)
                    self.assertEqual(result.fields[6].raw, u8(value))
                    self.assertEqual(result.fields[9].raw, u8(value))
                    self.assertIn("0～255", result.fields[6].note)
                    self.assertIn("0～255", result.fields[9].note)

    def test_contrast_and_saturation_range_0_to_127(self):
        for version in VERSIONS:
            for value in (0, 64, 127):
                body = make_8801(contrast=value, saturation=value)
                with self.subTest(version=version, valid=value):
                    result = decode(0x8801, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[7].value, value)
                    self.assertEqual(result.fields[8].value, value)
                    self.assertIn("0～127", result.fields[7].note)
                    self.assertIn("0～127", result.fields[8].note)
            for value in (128, 255):
                body = make_8801(contrast=value, saturation=64)
                result = decode(0x8801, version, body)
                with self.subTest(version=version, field="contrast", value=value):
                    self.assert_one_unknown(result, 9, 10)
                    self.assertEqual(result.fields[7].value, value)
                    self.assertEqual(result.fields[7].raw, u8(value))
                    self.assertIn("超出原文取值范围 0～127，保留原值",
                                  result.fields[7].note)
                    self.assertTrue(
                        warnings(result)[0].message.startswith("对比度="))
                    self.assert_partition(result.fields, body)
                body = make_8801(saturation=value)
                result = decode(0x8801, version, body)
                with self.subTest(version=version, field="saturation", value=value):
                    self.assert_one_unknown(result, 10, 11)
                    self.assertEqual(result.fields[8].value, value)
                    self.assertEqual(result.fields[8].raw, u8(value))
                    self.assertIn("超出原文取值范围 0～127，保留原值",
                                  result.fields[8].note)
                    self.assertTrue(
                        warnings(result)[0].message.startswith("饱和度="))
                    self.assert_partition(result.fields, body)

    def test_multiple_violations_warn_keep_values_and_stay_full(self):
        body = make_8801(channel=0, command=3, interval=10, save=2,
                         resolution=9, quality=0, brightness=255,
                         contrast=200, saturation=200, chroma=0)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x8801, version, body)
                self.assertEqual(result.status, "full")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [UNKNOWN_ENUM] * 6)
                self.assertEqual([(d.start, d.end) for d in warnings(result)],
                                 [(0, 1), (5, 6), (6, 7), (7, 8),
                                  (9, 10), (10, 11)])
                self.assertEqual([f.value for f in result.fields],
                                 [0, 3, 10, 2, 9, 0, 255, 200, 200, 0])
                self.assertEqual([f.raw for f in result.fields],
                                 [u8(0), u16(3), u16(10), u8(2), u8(9),
                                  u8(0), u8(255), u8(200), u8(200), u8(0)])
                self.assert_partition(result.fields, body)

    def test_truncation_all_cuts(self):
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x8801, version, make_8801())

    def test_trailing_bytes_partial_warning(self):
        for version in VERSIONS:
            body = make_8801() + b"\xAA"
            with self.subTest(version=version):
                result = decode(0x8801, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [BODY_TRAILING_BYTES])
                self.assertEqual([f.value for f in result.fields[:10]],
                                 [2, 3, 10, 1, 6, 8, 128, 64, 64, 64])
                self.assertEqual(result.fields[-1].raw, b"\xAA")
                self.assertEqual(result.fields[-1].offset, 12)
                self.assertEqual(warnings(result)[0].start, 12)
                self.assert_partition(result.fields, body)

    def test_base_offset_absolute_positions(self):
        body = make_8801(channel=0, resolution=9)
        result = decode(0x8801, "2019", body, base_offset=17)
        self.assertEqual(result.status, "full")
        self.assertEqual([f.offset for f in result.fields],
                         [17, 18, 20, 22, 23, 24, 25, 26, 27, 28])
        self.assertEqual([(d.start, d.end) for d in warnings(result)],
                         [(17, 18), (23, 24)])
        self.assert_partition(result.fields, body, start=17)


# =================================================================== 0x0805
class Message0805Tests(MediaTestBase):
    NAMES = ["应答流水号", "结果", "多媒体ID个数", "多媒体ID列表"]

    def test_result_zero_full_both_versions_with_erratum(self):
        ids = (0x01020304, 0xA0B0C0D0)
        body = make_0805(serial=0x1234, result=0, ids=ids)
        self.assertEqual(len(body), 13)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0805, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields], self.NAMES)
                self.assertEqual([f.value for f in result.fields],
                                 [0x1234, 0, 2, list(ids)])
                self.assertEqual([f.offset for f in result.fields],
                                 [0, 2, 3, 5])
                self.assertEqual([f.length for f in result.fields],
                                 [2, 1, 2, 8])
                self.assertEqual(result.fields[1].raw, b"\x00")
                self.assertEqual(result.fields[2].raw, b"\x00\x02")
                self.assertEqual(result.fields[3].raw,
                                 bytes.fromhex("01020304A0B0C0D0"))
                self.assertIn("流水号", result.fields[0].note)
                self.assertIn("成功", result.fields[1].note)
                self.assertIn("拍摄成功", result.fields[2].note)
                self.assertIn("BYTE[4*n]", result.fields[3].note)
                self.assertEqual([d.code for d in result.diagnostics],
                                 [SOURCE_ERRATUM])
                info = result.diagnostics[0]
                self.assertEqual(info.severity, "info")
                self.assertEqual((info.start, info.end), (5, 13))
                self.assert_partition(result.fields, body)

    def test_erratum_message_cites_each_table_and_unique_offset_5(self):
        body = make_0805(ids=(1,))
        old = decode(0x0805, "2013", body)
        new = decode(0x0805, "2019", body)
        old_info = infos(old)[0]
        new_info = infos(new)[0]
        self.assertEqual(old_info.code, SOURCE_ERRATUM)
        self.assertEqual(new_info.code, SOURCE_ERRATUM)
        self.assertIn("表84", old_info.message)
        self.assertIn("表75", new_info.message)
        for text in (old_info.message, new_info.message):
            self.assertIn("4", text)
            self.assertIn("@5", text)
            self.assertIn("重叠", text)
            self.assertIn("BYTE[4*n]", text)
        # The count really is the WORD at bytes 3..4 and the list starts at 5.
        self.assertEqual(old.fields[2].offset, 3)
        self.assertEqual(old.fields[2].raw, b"\x00\x01")
        self.assertEqual(old.fields[3].offset, 5)
        self.assertEqual(old.fields[3].raw, u32(1))

    def test_large_unsigned_ids_are_big_endian(self):
        ids = (0x80000000, 0xFFFFFFFF, 1)
        body = make_0805(ids=ids)
        for version in VERSIONS:
            result = decode(0x0805, version, body)
            with self.subTest(version=version):
                self.assert_clean(result)
                self.assertEqual(result.fields[2].value, 3)
                self.assertEqual(result.fields[3].value, list(ids))
                self.assertEqual(result.fields[3].raw,
                                 bytes.fromhex("80000000FFFFFFFF00000001"))
                self.assert_partition(result.fields, body)

    def test_count_zero_empty_list_is_full(self):
        body = make_0805(serial=0x1234, result=0, ids=())
        self.assertEqual(len(body), 5)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0805, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields], self.NAMES)
                self.assertEqual([f.value for f in result.fields],
                                 [0x1234, 0, 0, []])
                self.assertEqual([f.offset for f in result.fields],
                                 [0, 2, 3, 5])
                self.assertEqual([f.length for f in result.fields],
                                 [2, 1, 2, 0])
                self.assertEqual(result.fields[3].raw, b"")
                info = infos(result)[0]
                self.assertEqual(info.code, SOURCE_ERRATUM)
                self.assertEqual((info.start, info.end), (5, 5))
                self.assert_partition(result.fields, body)

    def test_nonzero_result_only_three_bytes_is_full(self):
        for version in VERSIONS:
            for result, snippet in ((1, "失败"), (2, "通道不支持")):
                body = make_0805(result=result)
                self.assertEqual(len(body), 3)
                with self.subTest(version=version, result=result):
                    decoded = decode(0x0805, version, body)
                    self.assert_clean(decoded)
                    self.assertEqual([f.name for f in decoded.fields],
                                     ["应答流水号", "结果"])
                    self.assertEqual([f.value for f in decoded.fields],
                                     [0x1234, result])
                    self.assertEqual(decoded.fields[1].raw, u8(result))
                    self.assertIn(snippet, decoded.fields[1].note)
                    self.assertNotIn(SOURCE_ERRATUM, codes(decoded))
                    self.assert_partition(decoded.fields, body)

    def test_unknown_result_warns_but_stays_full_at_three_bytes(self):
        for version in VERSIONS:
            for result in (3, 255):
                body = make_0805(result=result)
                with self.subTest(version=version, result=result):
                    decoded = decode(0x0805, version, body)
                    self.assert_one_unknown(decoded, 2, 3)
                    self.assertEqual(decoded.fields[1].value, result)
                    self.assertEqual(decoded.fields[1].raw, u8(result))
                    self.assertIn("未知取值", decoded.fields[1].note)
                    self.assertIn("保留原值", decoded.fields[1].note)
                    self.assertNotIn(SOURCE_ERRATUM, codes(decoded))
                    self.assertEqual(len(decoded.fields), 2)
                    self.assert_partition(decoded.fields, body)

    def test_nonzero_result_with_extra_bytes_is_partial_trailing(self):
        extras = b"\x00\x01\x00\x00\x00\x02"
        for version in VERSIONS:
            for result in (1, 2):
                body = u16(0x1234) + u8(result) + extras
                with self.subTest(version=version, result=result):
                    decoded = decode(0x0805, version, body)
                    self.assertEqual(decoded.status, "partial")
                    self.assertEqual(errors(decoded), [])
                    self.assertEqual([d.code for d in warnings(decoded)],
                                     [BODY_TRAILING_BYTES])
                    self.assertEqual(warnings(decoded)[0].start, 3)
                    self.assertEqual(len(decoded.fields), 3)
                    self.assertEqual([f.name for f in decoded.fields[:2]],
                                     ["应答流水号", "结果"])
                    self.assertEqual(decoded.fields[0].value, 0x1234)
                    self.assertEqual(decoded.fields[1].value, result)
                    self.assertEqual(decoded.fields[2].raw, extras)
                    self.assertEqual(decoded.fields[2].offset, 3)
                    self.assertNotIn(SOURCE_ERRATUM, codes(decoded))
                    self.assertNotIn("多媒体ID个数",
                                     [f.name for f in decoded.fields])
                    self.assert_partition(decoded.fields, body)

    def test_unknown_result_with_extra_bytes_partial_two_warnings(self):
        extras = b"\x00\x01\x00\x00\x00\x02"
        for version in VERSIONS:
            body = u16(0x1234) + u8(3) + extras
            with self.subTest(version=version):
                decoded = decode(0x0805, version, body)
                self.assertEqual(decoded.status, "partial")
                self.assertEqual(errors(decoded), [])
                self.assertEqual([d.code for d in warnings(decoded)],
                                 [UNKNOWN_ENUM, BODY_TRAILING_BYTES])
                self.assertEqual(decoded.fields[1].value, 3)
                self.assertEqual(decoded.fields[2].raw, extras)
                self.assertEqual(decoded.fields[2].offset, 3)
                self.assertNotIn(SOURCE_ERRATUM, codes(decoded))
                self.assert_partition(decoded.fields, body)

    def test_result_zero_requires_count_and_list(self):
        cases = (
            # body, field count, error start, erratum infos
            (b"\x12\x34\x00", 2, 3, 0),
            (b"\x12\x34\x00\x00", 3, 3, 0),
            (b"\x12\x34\x00\x00\x01", 3, 5, 1),
            (b"\x12\x34\x00\x00\x01\xAA", 4, 5, 1),
            (b"\x12\x34\x00\x00\x01\xAA\xBB\xCC", 4, 5, 1),
        )
        for version in VERSIONS:
            for body, nfields, error_start, n_erratum in cases:
                with self.subTest(version=version, body=body.hex()):
                    decoded = decode(0x0805, version, body)
                    self.assertEqual(decoded.status, "partial")
                    self.assertEqual(len(errors(decoded)), 1)
                    self.assertEqual(errors(decoded)[0].code, BODY_TRUNCATED)
                    self.assertEqual(errors(decoded)[0].start, error_start)
                    self.assertEqual(len(decoded.fields), nfields)
                    self.assertEqual(
                        len([d for d in infos(decoded)
                             if d.code == SOURCE_ERRATUM]),
                        n_erratum)
                    self.assertNotIn("多媒体ID列表",
                                     [f.name for f in decoded.fields])
                    self.assert_partition(decoded.fields, body)

    def test_result_zero_count_exceeds_supplied_list(self):
        body = u16(0x1234) + u8(0) + u16(2) + b"\x00\x00\x00\x01"   # 2 claimed, 1 given
        self.assertEqual(len(body), 9)
        for version in VERSIONS:
            with self.subTest(version=version):
                decoded = decode(0x0805, version, body)
                self.assertEqual(decoded.status, "partial")
                self.assertEqual([d.code for d in errors(decoded)],
                                 [BODY_TRUNCATED])
                self.assertEqual(errors(decoded)[0].start, 5)
                self.assertEqual(decoded.fields[2].value, 2)
                self.assertEqual([f.name for f in decoded.fields],
                                 ["应答流水号", "结果", "多媒体ID个数",
                                  "错误后未继续解析的字节"])
                self.assertEqual(decoded.fields[-1].raw, b"\x00\x00\x00\x01")
                self.assertEqual(decoded.fields[-1].offset, 5)
                info = infos(decoded)[0]
                self.assertEqual(info.code, SOURCE_ERRATUM)
                self.assertEqual((info.start, info.end), (5, 13))
                self.assert_partition(decoded.fields, body)

    def test_result_zero_trailing_after_list_is_partial(self):
        for version in VERSIONS:
            body = make_0805(ids=(0x11223344,)) + b"\xEE\xFF"
            with self.subTest(version=version):
                decoded = decode(0x0805, version, body)
                self.assertEqual(decoded.status, "partial")
                self.assertEqual(errors(decoded), [])
                self.assertEqual([d.code for d in warnings(decoded)],
                                 [BODY_TRAILING_BYTES])
                self.assertEqual(warnings(decoded)[0].start, 9)
                self.assertEqual(len(decoded.fields), 5)
                self.assertEqual(decoded.fields[2].value, 1)
                self.assertEqual(decoded.fields[3].value, [0x11223344])
                self.assertEqual(decoded.fields[3].offset, 5)
                self.assertEqual(decoded.fields[4].raw, b"\xEE\xFF")
                self.assertEqual(decoded.fields[4].offset, 9)
                info = infos(decoded)[0]
                self.assertEqual((info.start, info.end), (5, 9))
                self.assert_partition(decoded.fields, body)

    def test_count_zero_with_extra_bytes_is_partial_trailing(self):
        for version in VERSIONS:
            body = make_0805(result=0, ids=()) + b"\x00\x01"
            with self.subTest(version=version):
                decoded = decode(0x0805, version, body)
                self.assertEqual(decoded.status, "partial")
                self.assertEqual(errors(decoded), [])
                self.assertEqual([d.code for d in warnings(decoded)],
                                 [BODY_TRAILING_BYTES])
                self.assertEqual(decoded.fields[2].value, 0)
                self.assertEqual(decoded.fields[3].value, [])
                self.assertEqual(decoded.fields[3].raw, b"")
                self.assertEqual(decoded.fields[4].raw, b"\x00\x01")
                self.assertEqual(decoded.fields[4].offset, 5)
                self.assertEqual([d.code for d in infos(decoded)],
                                 [SOURCE_ERRATUM])
                self.assert_partition(decoded.fields, body)

    def test_result_zero_truncation_all_cuts(self):
        body = make_0805(ids=(0x01020304, 0xA0B0C0D0))
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x0805, version, body)

    def test_base_offset_absolute_positions(self):
        body = make_0805(ids=(1,))
        decoded = decode(0x0805, "2019", body, base_offset=17)
        self.assertEqual(decoded.status, "full")
        self.assertEqual([f.offset for f in decoded.fields],
                         [17, 19, 20, 22])
        info = infos(decoded)[0]
        self.assertEqual(info.code, SOURCE_ERRATUM)
        self.assertEqual((info.start, info.end), (22, 26))
        self.assert_partition(decoded.fields, body, start=17)


# =================================================================== 0x8802
class Message8802Tests(MediaTestBase):
    NAMES = ["多媒体类型", "通道ID", "事件项编码", "起始时间", "结束时间"]

    def test_valid_time_range_both_versions_full(self):
        body = make_8802(mtype=2, channel=3, event=3,
                         start="250101123000", end="251231235959")
        self.assertEqual(len(body), 15)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x8802, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields], self.NAMES)
                # BCD values stay as the 12 digits returned by the shared
                # reader (YYMMDDhhmmss); the note gives the YY-MM-DD-...
                # grouping, matching the other message families.
                self.assertEqual([f.value for f in result.fields],
                                 [2, 3, 3, "250101123000",
                                  "251231235959"])
                self.assertEqual([f.raw for f in result.fields],
                                 [b"\x02", b"\x03", b"\x03",
                                  bytes.fromhex("250101123000"),
                                  bytes.fromhex("251231235959")])
                self.assertEqual([f.offset for f in result.fields],
                                 [0, 1, 2, 3, 9])
                self.assertEqual([f.length for f in result.fields],
                                 [1, 1, 1, 6, 6])
                self.assertIn("所有通道", result.fields[1].note)
                for field in result.fields[3:]:
                    self.assertIn("BCD[6]", field.note)
                    self.assertIn("YY-MM-DD-hh-mm-ss", field.note)
                    self.assertIn("不限", field.note)
                self.assert_partition(result.fields, body)

    def test_all_zero_times_mean_no_time_limit(self):
        body = make_8802(start="000000000000", end="000000000000")
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x8802, version, body)
                self.assert_clean(result)
                self.assertEqual(result.fields[3].value,
                                 "000000000000")
                self.assertEqual(result.fields[4].value,
                                 "000000000000")
                self.assertEqual(result.fields[3].raw, b"\x00" * 6)
                self.assertEqual(result.fields[4].raw, b"\x00" * 6)
                for field in result.fields[3:]:
                    self.assertIn("全 0", field.note)
                    self.assertIn("不限", field.note)
                self.assertEqual(warnings(result), [])
                self.assert_partition(result.fields, body)

    def test_channel_zero_and_other_values_never_warn(self):
        for version in VERSIONS:
            for channel in (0, 1, 128, 255):
                body = make_8802(channel=channel)
                with self.subTest(version=version, channel=channel):
                    result = decode(0x8802, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[1].value, channel)
                    self.assertEqual(result.fields[1].raw, u8(channel))
                    self.assertIn("所有通道", result.fields[1].note)

    def test_media_type_enum_boundaries(self):
        for version in VERSIONS:
            for mtype in (0, 1, 2):
                result = decode(0x8802, version, make_8802(mtype=mtype))
                with self.subTest(version=version, valid=mtype):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[0].value, mtype)
            for mtype in (3, 255):
                body = make_8802(mtype=mtype)
                result = decode(0x8802, version, body)
                with self.subTest(version=version, invalid=mtype):
                    self.assert_one_unknown(result, 0, 1)
                    self.assertEqual(result.fields[0].value, mtype)
                    self.assertEqual(result.fields[0].raw, u8(mtype))
                    self.assertIn("保留原值", result.fields[0].note)
                    self.assertEqual(
                        result.fields[0].raw == u8(mtype), True)
                    self.assertEqual(result.fields[1].value, 0)
                    self.assert_partition(result.fields, body)

    def test_event_enum_boundaries(self):
        for version in VERSIONS:
            for event in range(4):
                result = decode(0x8802, version, make_8802(event=event))
                with self.subTest(version=version, valid=event):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[2].value, event)
                    self.assertIn("碰撞侧翻报警触发",
                                  result.fields[2].note)
            for event in (4, 255):
                body = make_8802(event=event)
                result = decode(0x8802, version, body)
                with self.subTest(version=version, invalid=event):
                    self.assert_one_unknown(result, 2, 3)
                    self.assertEqual(result.fields[2].value, event)
                    self.assertEqual(result.fields[2].raw, u8(event))
                    self.assertIn("未知取值", result.fields[2].note)
                    self.assertIn("保留原值", result.fields[2].note)
                    self.assert_partition(result.fields, body)

    def test_truncation_all_cuts(self):
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x8802, version, make_8802())

    def test_truncated_end_time_details(self):
        body = make_8802()[:14]
        result = decode(0x8802, "2019", body)
        self.assertEqual(result.status, "partial")
        self.assertEqual([d.code for d in errors(result)], [BODY_TRUNCATED])
        self.assertEqual(errors(result)[0].start, 9)
        self.assertEqual(result.fields[3].value, "250101123000")
        self.assertEqual(result.fields[-1].name, "错误后未继续解析的字节")
        self.assertEqual(result.fields[-1].raw, body[9:])
        self.assertEqual(result.fields[-1].offset, 9)
        self.assert_partition(result.fields, body)

    def test_invalid_bcd_warns_as_error_and_keeps_raw(self):
        for version in VERSIONS:
            # Bad nibble in the start time at offset 3.
            bad_start = (u8(0) + u8(0) + u8(0)
                         + bytes.fromhex("2512A1120000")
                         + bytes.fromhex("251231235959"))
            with self.subTest(version=version, field="start"):
                result = decode(0x8802, version, bad_start)
                self.assertEqual(result.status, "partial")
                self.assertEqual(len(errors(result)), 1)
                error = errors(result)[0]
                self.assertEqual(error.code, INVALID_BCD)
                self.assertEqual(error.start, 3)
                self.assertEqual(result.fields[3].name, "起始时间")
                self.assertEqual(result.fields[3].raw,
                                 bytes.fromhex("2512A1120000"))
                # The BCD reader consumed the 6 bad bytes and then raised.
                # decode_with keeps everything from the reader position on
                # as raw "错误后未继续解析的字节": here that is the whole
                # end-time field, which is deliberately NOT decoded as a
                # business field ("结束时间").
                self.assertEqual([f.name for f in result.fields],
                                 ["多媒体类型", "通道ID", "事件项编码",
                                  "起始时间", "错误后未继续解析的字节"])
                self.assertNotIn("结束时间",
                                 [f.name for f in result.fields])
                self.assertEqual(result.fields[4].raw,
                                 bytes.fromhex("251231235959"))
                self.assertEqual(result.fields[4].offset, 9)
                self.assert_partition(result.fields, bad_start)
            # Bad nibble in the end time at offset 9; nothing follows it.
            bad_end = (u8(0) + u8(0) + u8(0)
                       + bytes.fromhex("250101120000")
                       + bytes.fromhex("25010112000A"))
            with self.subTest(version=version, field="end"):
                result = decode(0x8802, version, bad_end)
                self.assertEqual(result.status, "partial")
                self.assertEqual([d.code for d in errors(result)],
                                 [INVALID_BCD])
                self.assertEqual(errors(result)[0].start, 9)
                self.assertEqual([f.name for f in result.fields],
                                 ["多媒体类型", "通道ID", "事件项编码",
                                  "起始时间", "结束时间"])
                self.assertEqual(result.fields[4].raw,
                                 bytes.fromhex("25010112000A"))
                self.assert_partition(result.fields, bad_end)

    def test_trailing_bytes_partial_warning(self):
        for version in VERSIONS:
            for extra in (b"\xAA", b"\xAA\xBB"):
                body = make_8802() + extra
                with self.subTest(version=version, extra=extra.hex()):
                    result = decode(0x8802, version, body)
                    self.assertEqual(result.status, "partial")
                    self.assertEqual(errors(result), [])
                    self.assertEqual([d.code for d in warnings(result)],
                                     [BODY_TRAILING_BYTES])
                    self.assertEqual(result.fields[-1].raw, extra)
                    self.assertEqual(result.fields[-1].offset, 15)
                    self.assertEqual(warnings(result)[0].start, 15)
                    self.assertEqual(result.fields[0].value, 0)
                    self.assert_partition(result.fields, body)

    def test_base_offset_absolute_positions(self):
        body = make_8802(mtype=3, event=4)
        result = decode(0x8802, "2019", body, base_offset=17)
        self.assertEqual(result.status, "full")
        self.assertEqual([f.offset for f in result.fields],
                         [17, 18, 19, 20, 26])
        self.assertEqual([(d.start, d.end) for d in warnings(result)],
                         [(17, 18), (19, 20)])
        self.assert_partition(result.fields, body, start=17)


# =================================================================== 0x0802
class Message0802Tests(MediaTestBase):
    ITEM_NAMES = ["多媒体ID", "多媒体类型", "通道ID", "事件项编码",
                  "位置基本信息"]

    def test_zero_items_both_versions_full(self):
        body = u16(0xABCD) + u16(0)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0802, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields],
                                 ["应答流水号", "多媒体数据总项数"])
                self.assertEqual([f.value for f in result.fields],
                                 [0xABCD, 0])
                self.assertEqual([f.offset for f in result.fields], [0, 2])
                self.assertEqual([f.length for f in result.fields], [2, 2])
                self.assert_partition(result.fields, body)

    def test_two_items_full_structure_and_child_fields(self):
        items = (
            make_item(mid=0x01020304, mtype=0, channel=0, event=0,
                      pos=POSITION_28),
            make_item(mid=0xFFFFFFFF, mtype=2, channel=255, event=3,
                      pos=POSITION_28_B),
        )
        data = make_0802(serial=0x1234, items=items)
        self.assertEqual(len(data), 4 + 35 * 2)
        spec = (
            (0x01020304, 0, 0, 0, POSITION_28),
            (0xFFFFFFFF, 2, 255, 3, POSITION_28_B),
        )
        for version in VERSIONS:
            source = "2019 表77/78" if version == "2019" else "2013 表86/87"
            with self.subTest(version=version):
                result = decode(0x0802, version, data)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields],
                                 ["应答流水号", "多媒体数据总项数",
                                  "检索项[1]", "检索项[2]"])
                self.assertEqual([f.value for f in result.fields],
                                 [0x1234, 2, None, None])
                self.assertEqual([f.offset for f in result.fields],
                                 [0, 2, 4, 39])
                self.assertEqual([f.length for f in result.fields],
                                 [2, 2, 35, 35])
                self.assertEqual([f.raw for f in result.fields[2:]],
                                 list(items))
                for index, (parent, item_bytes, (mid, mtype, channel,
                                                 event, pos)) in enumerate(
                        zip(result.fields[2:], items, spec), 1):
                    self.assertEqual(parent.name, f"检索项[{index}]")
                    self.assertEqual(parent.offset, 4 + 35 * (index - 1))
                    self.assertIn("35 字节", parent.note)
                    self.assertIn(source, parent.note)
                    self.assertEqual(len(parent.children), 5)
                    self.assertEqual([c.name for c in parent.children],
                                     self.ITEM_NAMES)
                    base = parent.offset
                    self.assertEqual([c.offset for c in parent.children],
                                     [base, base + 4, base + 5, base + 6,
                                      base + 7])
                    self.assertEqual([c.length for c in parent.children],
                                     [4, 1, 1, 1, 28])
                    self.assertEqual([c.raw for c in parent.children],
                                     [u32(mid), u8(mtype), u8(channel),
                                      u8(event), pos])
                    self.assertEqual([c.value for c in parent.children],
                                     [mid, mtype, channel, event, None])
                    self.assert_partition(parent.children, parent.raw,
                                          start=parent.offset)
                    self.assertIn(">0", parent.children[0].note)
                    self.assertIn(("图像", "音频", "视频")[mtype],
                                  parent.children[1].note)
                    self.assertIn(
                        ("平台下发指令", "定时动作", "抢劫报警触发",
                         "碰撞侧翻报警触发")[event],
                        parent.children[3].note)
                    self.assertIn("0x0200",
                                  parent.children[4].note)
                    self.assertIn("28", parent.children[4].note)
                    self.assertIn("不含附加 TLV",
                                  parent.children[4].note)
                    if version == "2019":
                        # 2019 表78 prints "—" for this data type; the note
                        # discloses that the 28-byte width follows 0x0200.
                        self.assertIn("表78", parent.children[4].note)
                        self.assertIn("—", parent.children[4].note)
                    else:
                        self.assertIn("BYTE[28]",
                                      parent.children[4].note)
                self.assertEqual(infos(result), [])
                self.assert_partition(result.fields, data)

    def test_item_value_domains_warn_per_item_and_keep_values(self):
        item1 = make_item(mid=0, mtype=3, channel=0, event=4,
                          pos=POSITION_28)
        item2 = make_item(mid=0xFFFFFFFF, mtype=2, channel=255, event=3,
                          pos=POSITION_28_B)
        body = make_0802(items=(item1, item2))
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0802, version, body)
                self.assertEqual(result.status, "full")
                self.assertEqual(errors(result), [])
                warns = warnings(result)
                self.assertEqual([d.code for d in warns],
                                 [UNKNOWN_ENUM] * 3)
                self.assertEqual([(d.start, d.end) for d in warns],
                                 [(4, 8), (8, 9), (10, 11)])
                self.assertTrue(all(d.message.startswith("检索项[1]：")
                                    for d in warns))
                self.assertIn("多媒体ID=0", warns[0].message)
                self.assertIn("多媒体类型=3", warns[1].message)
                self.assertIn("事件项编码=4", warns[2].message)
                self.assertTrue(all("保留原值" in d.message for d in warns))
                first = result.fields[2]
                second = result.fields[3]
                self.assertEqual([c.value for c in first.children],
                                 [0, 3, 0, 4, None])
                self.assertEqual([c.raw for c in first.children],
                                 [u32(0), u8(3), u8(0), u8(4), POSITION_28])
                self.assertEqual([c.value for c in second.children],
                                 [0xFFFFFFFF, 2, 255, 3, None])
                self.assertEqual([c.raw for c in second.children],
                                 [u32(0xFFFFFFFF), u8(2), u8(255), u8(3),
                                  POSITION_28_B])
                for field in (first.children[0], first.children[1],
                              first.children[3]):
                    self.assertIn("保留原值", field.note)
                self.assert_partition(first.children, first.raw,
                                      start=first.offset)
                self.assert_partition(second.children, second.raw,
                                      start=second.offset)
                self.assert_partition(result.fields, body)

    def test_truncation_all_cuts(self):
        body = make_0802(items=(
            make_item(),
            make_item(mid=2, mtype=1, event=2, pos=POSITION_28_B),
        ))
        self.assertEqual(len(body), 74)
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x0802, version, body)

    def test_single_truncated_item_details(self):
        body = u16(0x1234) + u16(1) + make_item()[:34]
        self.assertEqual(len(body), 38)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0802, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual(len(errors(result)), 1)
                error = errors(result)[0]
                self.assertEqual(error.code, BODY_TRUNCATED)
                self.assertEqual(error.start, 4)
                self.assertIn("检索项[1]", error.message)
                self.assertIn("需要 35 字节", error.message)
                self.assertIn("仅剩 34 字节", error.message)
                self.assertEqual([f.name for f in result.fields],
                                 ["应答流水号", "多媒体数据总项数",
                                  "错误后未继续解析的字节"])
                self.assertEqual(result.fields[2].raw, body[4:])
                self.assertEqual(result.fields[2].offset, 4)
                self.assert_partition(result.fields, body)

    def test_single_item_zero_bytes_or_short_is_truncated(self):
        for version in VERSIONS:
            for body, expected_fields in (
                (u16(0x1234) + u16(1), 2),
                (u16(0x1234) + u16(1) + make_item()[:1], 3),
            ):
                with self.subTest(version=version, extra=len(body) - 4):
                    result = decode(0x0802, version, body)
                    self.assertEqual(result.status, "partial")
                    self.assertEqual([d.code for d in errors(result)],
                                     [BODY_TRUNCATED])
                    self.assertEqual(len(result.fields), expected_fields)
                    self.assertNotIn("检索项[1]",
                                     [f.name for f in result.fields])
                    self.assert_partition(result.fields, body)

    def test_declared_two_items_with_only_one_is_truncated(self):
        body = u16(0x1234) + u16(2) + make_item()
        self.assertEqual(len(body), 39)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0802, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual([d.code for d in errors(result)],
                                 [BODY_TRUNCATED])
                self.assertEqual(errors(result)[0].start, 39)
                self.assertIn("检索项[2]", errors(result)[0].message)
                self.assertEqual([f.name for f in result.fields],
                                 ["应答流水号", "多媒体数据总项数",
                                  "检索项[1]"])
                self.assertEqual(len(result.fields[2].children), 5)
                self.assert_partition(result.fields, body)

    def test_huge_declared_total_with_short_body(self):
        body = u16(0x1234) + u16(0xFFFF)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x0802, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual([d.code for d in errors(result)],
                                 [BODY_TRUNCATED])
                self.assertEqual(errors(result)[0].start, 4)
                self.assertIn("检索项[1]", errors(result)[0].message)
                self.assertEqual([f.name for f in result.fields],
                                 ["应答流水号", "多媒体数据总项数"])
                self.assertEqual(result.fields[1].value, 0xFFFF)
                self.assert_partition(result.fields, body)

    def test_trailing_bytes_after_exact_items_is_partial(self):
        for version in VERSIONS:
            for declared, items, extra_name in (
                (1, (make_item(),), "single_extra_byte"),
                (1, (make_item(), make_item(mid=2)), "extra_item_not_decoded"),
                (0, (), "items_when_total_zero"),
            ):
                raw = u16(0x1234) + u16(declared) + b"".join(items) + (
                    b"\xEE" if extra_name == "single_extra_byte" else b"")
                if extra_name == "items_when_total_zero":
                    raw = u16(0x1234) + u16(0) + make_item()
                if extra_name == "extra_item_not_decoded":
                    raw = u16(0x1234) + u16(1) + make_item() + make_item(mid=2)
                expected_tail = raw[4 + 35 * declared:]
                with self.subTest(version=version, case=extra_name):
                    result = decode(0x0802, version, raw)
                    self.assertEqual(result.status, "partial")
                    self.assertEqual(errors(result), [])
                    self.assertEqual([d.code for d in warnings(result)],
                                     [BODY_TRAILING_BYTES])
                    self.assertEqual(warnings(result)[0].start,
                                     4 + 35 * declared)
                    self.assertEqual(len(result.fields),
                                     2 + declared + 1)
                    self.assertEqual(result.fields[-1].name,
                                     "未归属的尾部字节")
                    self.assertEqual(result.fields[-1].raw, expected_tail)
                    self.assertEqual(result.fields[-1].offset,
                                     4 + 35 * declared)
                    self.assert_partition(result.fields, raw)

    def test_base_offset_nested_offsets_and_warning_positions(self):
        body = make_0802(items=(
            make_item(mid=0, mtype=0, channel=0, event=0),
            make_item(mid=2, mtype=1, channel=1, event=1),
        ))
        result = decode(0x0802, "2019", body, base_offset=17)
        self.assertEqual(result.status, "full")
        self.assertEqual(errors(result), [])
        self.assert_one_unknown(result, 21, 25)
        self.assertEqual(result.fields[0].offset, 17)
        self.assertEqual(result.fields[1].offset, 19)
        self.assertEqual([f.offset for f in result.fields[2:]], [21, 56])
        self.assertEqual([c.offset for c in result.fields[2].children],
                         [21, 25, 26, 27, 28])
        self.assertEqual([c.offset for c in result.fields[3].children],
                         [56, 60, 61, 62, 63])
        self.assertEqual(warnings(result)[0].message[:6], "检索项[1]")
        for parent in result.fields[2:]:
            self.assert_partition(parent.children, parent.raw,
                                  start=parent.offset)
        self.assert_partition(result.fields, body, start=17)


# =================================================================== 0x8803
class Message8803Tests(MediaTestBase):
    NAMES = ["多媒体类型", "通道ID", "事件项编码", "起始时间", "结束时间",
             "删除标志"]

    def test_valid_both_versions_full(self):
        body = make_8803(mtype=2, channel=0, event=3,
                         start="250101000000", end="251231235959",
                         delete=1)
        self.assertEqual(len(body), 16)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x8803, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields], self.NAMES)
                self.assertEqual([f.value for f in result.fields],
                                 [2, 0, 3, "250101000000",
                                  "251231235959", 1])
                self.assertEqual([f.offset for f in result.fields],
                                 [0, 1, 2, 3, 9, 15])
                self.assertEqual([f.length for f in result.fields],
                                 [1, 1, 1, 6, 6, 1])
                self.assertEqual(result.fields[1].raw, b"\x00")
                self.assertIn("删除", result.fields[5].note)
                for field in result.fields[3:5]:
                    self.assertIn("BCD[6]", field.note)
                    self.assertIn("YY-MM-DD-hh-mm-ss", field.note)
                if version == "2013":
                    self.assertIn("所有通道", result.fields[1].note)
                else:
                    self.assertIn("未注明", result.fields[1].note)
                self.assert_partition(result.fields, body)

    def test_channel_values_never_warn_in_either_version(self):
        for version in VERSIONS:
            for channel in (0, 1, 128, 255):
                body = make_8803(channel=channel)
                with self.subTest(version=version, channel=channel):
                    result = decode(0x8803, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[1].value, channel)
                    self.assertEqual(result.fields[1].raw, u8(channel))
                    if version == "2013" and channel == 0:
                        self.assertIn("所有通道", result.fields[1].note)
                    if version == "2019":
                        self.assertIn("未注明", result.fields[1].note)

    def test_media_type_enum_boundaries(self):
        for version in VERSIONS:
            for mtype in (0, 1, 2):
                result = decode(0x8803, version, make_8803(mtype=mtype))
                with self.subTest(version=version, valid=mtype):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[0].value, mtype)
            for mtype in (3, 255):
                body = make_8803(mtype=mtype)
                result = decode(0x8803, version, body)
                with self.subTest(version=version, invalid=mtype):
                    self.assert_one_unknown(result, 0, 1)
                    self.assertEqual(result.fields[0].value, mtype)
                    self.assertEqual(result.fields[0].raw, u8(mtype))
                    self.assertIn("保留原值", result.fields[0].note)
                    self.assert_partition(result.fields, body)

    def test_event_enum_boundaries(self):
        for version in VERSIONS:
            for event in range(4):
                result = decode(0x8803, version, make_8803(event=event))
                with self.subTest(version=version, valid=event):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[2].value, event)
            for event in (4, 255):
                body = make_8803(event=event)
                result = decode(0x8803, version, body)
                with self.subTest(version=version, invalid=event):
                    self.assert_one_unknown(result, 2, 3)
                    self.assertEqual(result.fields[2].value, event)
                    self.assertEqual(result.fields[2].raw, u8(event))
                    self.assertIn("未知取值", result.fields[2].note)
                    self.assertIn("保留原值", result.fields[2].note)
                    self.assert_partition(result.fields, body)

    def test_delete_flag_enum_boundaries(self):
        for version in VERSIONS:
            for delete, snippet in ((0, "保留"), (1, "删除")):
                result = decode(0x8803, version, make_8803(delete=delete))
                with self.subTest(version=version, delete=delete):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[5].value, delete)
                    self.assertEqual(result.fields[5].raw, u8(delete))
                    self.assertIn(snippet, result.fields[5].note)
            for delete in (2, 255):
                body = make_8803(delete=delete)
                result = decode(0x8803, version, body)
                with self.subTest(version=version, delete=delete):
                    self.assert_one_unknown(result, 15, 16)
                    self.assertEqual(result.fields[5].value, delete)
                    self.assertEqual(result.fields[5].raw, u8(delete))
                    self.assertIn("未知取值", result.fields[5].note)
                    self.assertIn("保留原值", result.fields[5].note)
                    self.assert_partition(result.fields, body)

    def test_truncation_all_cuts(self):
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x8803, version, make_8803())

    def test_invalid_bcd_in_start_or_end_time(self):
        for version in VERSIONS:
            bad_start = make_8803(start="2501010000A0")
            with self.subTest(version=version, field="start"):
                result = decode(0x8803, version, bad_start)
                self.assertEqual(result.status, "partial")
                self.assertEqual([d.code for d in errors(result)],
                                 [INVALID_BCD])
                self.assertEqual(errors(result)[0].start, 3)
                self.assertEqual([f.name for f in result.fields],
                                 ["多媒体类型", "通道ID", "事件项编码",
                                  "起始时间", "错误后未继续解析的字节"])
                self.assertEqual(result.fields[3].raw,
                                 bytes.fromhex("2501010000A0"))
                # The BCD reader consumed the 6 invalid bytes before
                # raising; the unparsed remainder starts at offset 9 and
                # holds the end time plus the delete flag.
                self.assertEqual(result.fields[4].raw,
                                 bytes.fromhex("260101235959") + b"\x01")
                self.assertEqual(result.fields[4].offset, 9)
                self.assert_partition(result.fields, bad_start)
            bad_end = make_8803(end="2601012359A9")
            with self.subTest(version=version, field="end"):
                result = decode(0x8803, version, bad_end)
                self.assertEqual(result.status, "partial")
                self.assertEqual([d.code for d in errors(result)],
                                 [INVALID_BCD])
                self.assertEqual(errors(result)[0].start, 9)
                self.assertEqual([f.name for f in result.fields],
                                 ["多媒体类型", "通道ID", "事件项编码",
                                  "起始时间", "结束时间",
                                  "错误后未继续解析的字节"])
                self.assertEqual(result.fields[4].raw,
                                 bytes.fromhex("2601012359A9"))
                # Only the delete flag after the bad end time is unparsed.
                self.assertEqual(result.fields[5].raw, b"\x01")
                self.assertEqual(result.fields[5].offset, 15)
                self.assert_partition(result.fields, bad_end)

    def test_trailing_bytes_partial_warning(self):
        for version in VERSIONS:
            body = make_8803() + b"\xAA"
            with self.subTest(version=version):
                result = decode(0x8803, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [BODY_TRAILING_BYTES])
                self.assertEqual(result.fields[-1].raw, b"\xAA")
                self.assertEqual(result.fields[-1].offset, 16)
                self.assertEqual(warnings(result)[0].start, 16)
                self.assertEqual(result.fields[5].value, 1)
                self.assert_partition(result.fields, body)

    def test_base_offset_absolute_positions(self):
        body = make_8803(mtype=3, event=4, delete=2)
        result = decode(0x8803, "2013", body, base_offset=17)
        self.assertEqual(result.status, "full")
        self.assertEqual([f.offset for f in result.fields],
                         [17, 18, 19, 20, 26, 32])
        self.assertEqual([(d.start, d.end) for d in warnings(result)],
                         [(17, 18), (19, 20), (32, 33)])
        self.assert_partition(result.fields, body, start=17)


# =================================================================== 0x8804
class Message8804Tests(MediaTestBase):
    NAMES = ["录音命令", "录音时间", "保存标志", "音频采样率"]

    def test_valid_both_versions_full(self):
        body = make_8804(command=1, seconds=30, save=1, rate=2)
        self.assertEqual(len(body), 5)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x8804, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields], self.NAMES)
                self.assertEqual([f.value for f in result.fields],
                                 [1, 30, 1, 2])
                self.assertEqual([f.raw for f in result.fields],
                                 [b"\x01", b"\x00\x1e", b"\x01", b"\x02"])
                self.assertEqual([f.offset for f in result.fields],
                                 [0, 1, 3, 4])
                self.assertEqual([f.length for f in result.fields],
                                 [1, 2, 1, 1])
                notes = [f.note for f in result.fields]
                self.assertIn("停止录音", notes[0])
                self.assertIn("开始录音", notes[0])
                self.assertIn("秒", notes[1])
                self.assertIn("一直录音", notes[1])
                self.assertIn("实时上传", notes[2])
                self.assertIn("保存", notes[2])
                self.assertIn("8K", notes[3])
                self.assertIn("32K", notes[3])
                self.assert_partition(result.fields, body)

    def test_recording_command_boundaries(self):
        for version in VERSIONS:
            for command, snippet in ((0, "停止录音"), (1, "开始录音")):
                result = decode(0x8804, version,
                                make_8804(command=command))
                with self.subTest(version=version, command=command):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[0].value, command)
                    self.assertEqual(result.fields[0].raw, u8(command))
                    self.assertIn(snippet, result.fields[0].note)
            for command in (2, 255):
                body = make_8804(command=command)
                result = decode(0x8804, version, body)
                with self.subTest(version=version, command=command):
                    self.assert_one_unknown(result, 0, 1)
                    self.assertEqual(result.fields[0].value, command)
                    self.assertEqual(result.fields[0].raw, u8(command))
                    self.assertIn("未知取值 0x%02X" % command,
                                  result.fields[0].note)
                    self.assertIn("保留原值", result.fields[0].note)
                    self.assert_partition(result.fields, body)

    def test_recording_time_word_boundaries(self):
        for version in VERSIONS:
            for seconds in (0, 1, 60, 0xFFFF):
                body = make_8804(seconds=seconds)
                with self.subTest(version=version, seconds=seconds):
                    result = decode(0x8804, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[1].value, seconds)
                    self.assertEqual(result.fields[1].raw, u16(seconds))
                    self.assertIn("0 表示一直录音",
                                  result.fields[1].note)

    def test_save_flag_boundaries(self):
        for version in VERSIONS:
            for save, snippet in ((0, "实时上传"), (1, "保存")):
                result = decode(0x8804, version, make_8804(save=save))
                with self.subTest(version=version, save=save):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[2].value, save)
                    self.assertIn(snippet, result.fields[2].note)
            for save in (2, 255):
                body = make_8804(save=save)
                result = decode(0x8804, version, body)
                with self.subTest(version=version, save=save):
                    self.assert_one_unknown(result, 3, 4)
                    self.assertEqual(result.fields[2].value, save)
                    self.assertEqual(result.fields[2].raw, u8(save))
                    self.assertIn("未知取值", result.fields[2].note)
                    self.assertIn("保留原值", result.fields[2].note)
                    self.assert_partition(result.fields, body)

    def test_sample_rate_boundaries(self):
        snippets = {0: "8K", 1: "11K", 2: "23K", 3: "32K"}
        for version in VERSIONS:
            for rate in range(4):
                body = make_8804(rate=rate)
                result = decode(0x8804, version, body)
                with self.subTest(version=version, rate=rate):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[3].value, rate)
                    self.assertEqual(result.fields[3].raw, u8(rate))
                    self.assertIn(snippets[rate], result.fields[3].note)
            for rate in (4, 255):
                body = make_8804(rate=rate)
                result = decode(0x8804, version, body)
                with self.subTest(version=version, rate=rate):
                    self.assert_one_unknown(result, 4, 5)
                    self.assertEqual(result.fields[3].value, rate)
                    self.assertEqual(result.fields[3].raw, u8(rate))
                    self.assertIn("未知取值", result.fields[3].note)
                    self.assertIn("保留原值", result.fields[3].note)
                    self.assert_partition(result.fields, body)

    def test_multiple_violations_keep_values_and_stay_full(self):
        body = make_8804(command=2, seconds=0xFFFF, save=2, rate=4)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x8804, version, body)
                self.assertEqual(result.status, "full")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [UNKNOWN_ENUM] * 3)
                self.assertEqual([(d.start, d.end) for d in warnings(result)],
                                 [(0, 1), (3, 4), (4, 5)])
                self.assertEqual([f.value for f in result.fields],
                                 [2, 0xFFFF, 2, 4])
                self.assert_partition(result.fields, body)

    def test_truncation_all_cuts(self):
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x8804, version, make_8804())

    def test_trailing_bytes_partial_warning(self):
        for version in VERSIONS:
            body = make_8804() + b"\xAA"
            with self.subTest(version=version):
                result = decode(0x8804, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [BODY_TRAILING_BYTES])
                self.assertEqual(result.fields[-1].raw, b"\xAA")
                self.assertEqual(result.fields[-1].offset, 5)
                self.assertEqual(warnings(result)[0].start, 5)
                self.assertEqual([f.value for f in result.fields[:4]],
                                 [1, 30, 1, 2])
                self.assert_partition(result.fields, body)

    def test_808_8804_layout_is_independent_of_profile(self):
        # 1078 reference profile does not remove or reshape base-808 8804;
        # the same 808 layout is decoded under both profile labels.
        for version in VERSIONS:
            body = make_8804(command=1, seconds=0, save=0, rate=3)
            with self.subTest(version=version):
                core = decode(0x8804, version, body, profile="core")
                draft = decode(0x8804, version, body,
                               profile="jt1078-signal")
                self.assert_clean(core)
                self.assert_clean(draft)
                self.assertEqual(core.name, "录音开始命令")
                self.assertEqual(draft.name, "录音开始命令")
                self.assertEqual(
                    [(f.name, f.raw, f.value, f.note, f.offset)
                     for f in core.fields],
                    [(f.name, f.raw, f.value, f.note, f.offset)
                     for f in draft.fields],
                )

    def test_base_offset_absolute_positions(self):
        body = make_8804(command=2, save=2, rate=4)
        result = decode(0x8804, "2019", body, base_offset=17)
        self.assertEqual(result.status, "full")
        self.assertEqual([f.offset for f in result.fields],
                         [17, 18, 20, 21])
        self.assertEqual([(d.start, d.end) for d in warnings(result)],
                         [(17, 18), (20, 21), (21, 22)])
        self.assert_partition(result.fields, body, start=17)


# =================================================================== 0x8805
class Message8805Tests(MediaTestBase):
    def test_valid_both_versions_full(self):
        body = make_8805(mid=0x01020304, delete=1)
        self.assertEqual(len(body), 5)
        for version in VERSIONS:
            with self.subTest(version=version):
                result = decode(0x8805, version, body)
                self.assert_clean(result)
                self.assertEqual([f.name for f in result.fields],
                                 ["多媒体ID", "删除标志"])
                self.assertEqual([f.value for f in result.fields],
                                 [0x01020304, 1])
                self.assertEqual([f.raw for f in result.fields],
                                 [u32(0x01020304), b"\x01"])
                self.assertEqual([f.offset for f in result.fields], [0, 4])
                self.assertEqual([f.length for f in result.fields], [4, 1])
                self.assertIn(">0", result.fields[0].note)
                self.assertIn("删除", result.fields[1].note)
                self.assert_partition(result.fields, body)

    def test_media_id_zero_warns_but_full_and_max_valid(self):
        for version in VERSIONS:
            body = make_8805(mid=0, delete=1)
            result = decode(0x8805, version, body)
            with self.subTest(version=version, mid=0):
                self.assert_one_unknown(result, 0, 4)
                self.assertEqual(result.fields[0].value, 0)
                self.assertEqual(result.fields[0].raw, u32(0))
                self.assertIn("原文要求 >0", result.fields[0].note)
                self.assertIn("保留原值", result.fields[0].note)
                self.assertEqual(result.fields[1].value, 1)
                self.assert_partition(result.fields, body)
            for valid_mid in (1, 0xFFFFFFFF):
                body = make_8805(mid=valid_mid, delete=1)
                with self.subTest(version=version, mid=valid_mid):
                    result = decode(0x8805, version, body)
                    self.assert_clean(result)
                    self.assertEqual(result.fields[0].value, valid_mid)
                    self.assertEqual(result.fields[0].raw, u32(valid_mid))
                    self.assert_partition(result.fields, body)

    def test_delete_flag_boundaries(self):
        for version in VERSIONS:
            for delete, snippet in ((0, "保留"), (1, "删除")):
                body = make_8805(delete=delete)
                result = decode(0x8805, version, body)
                with self.subTest(version=version, delete=delete):
                    self.assert_clean(result)
                    self.assertEqual(result.fields[1].value, delete)
                    self.assertEqual(result.fields[1].raw, u8(delete))
                    self.assertIn(snippet, result.fields[1].note)
            for delete in (2, 255):
                body = make_8805(delete=delete)
                result = decode(0x8805, version, body)
                with self.subTest(version=version, delete=delete):
                    self.assert_one_unknown(result, 4, 5)
                    self.assertEqual(result.fields[1].value, delete)
                    self.assertEqual(result.fields[1].raw, u8(delete))
                    self.assertIn("未知取值", result.fields[1].note)
                    self.assertIn("保留原值", result.fields[1].note)
                    self.assert_partition(result.fields, body)

    def test_truncation_all_cuts(self):
        for version in VERSIONS:
            self.assert_truncated_all_cuts(0x8805, version, make_8805())

    def test_trailing_bytes_partial_warning(self):
        for version in VERSIONS:
            body = make_8805() + b"\xAA"
            with self.subTest(version=version):
                result = decode(0x8805, version, body)
                self.assertEqual(result.status, "partial")
                self.assertEqual(errors(result), [])
                self.assertEqual([d.code for d in warnings(result)],
                                 [BODY_TRAILING_BYTES])
                self.assertEqual(result.fields[-1].raw, b"\xAA")
                self.assertEqual(result.fields[-1].offset, 5)
                self.assertEqual(warnings(result)[0].start, 5)
                self.assertEqual([f.value for f in result.fields[:2]],
                                 [0x11223344, 1])
                self.assert_partition(result.fields, body)

    def test_base_offset_absolute_positions(self):
        body = make_8805(mid=0, delete=2)
        result = decode(0x8805, "2013", body, base_offset=17)
        self.assertEqual(result.status, "full")
        self.assertEqual([f.offset for f in result.fields], [17, 21])
        self.assertEqual([(d.start, d.end) for d in warnings(result)],
                         [(17, 21), (21, 22)])
        self.assert_partition(result.fields, body, start=17)


if __name__ == "__main__":
    unittest.main()
