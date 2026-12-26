import unittest

from msgcheck.diagnostics import (
    AMBIGUOUS_PROTOCOL, CHECKSUM_MISMATCH, INVALID_BCD, INVALID_ESCAPE,
    LENGTH_MISMATCH, UNKNOWN_PROTOCOL_VERSION, VERSION_CONFLICT,
)
from msgcheck.engine import decode_sources
from msgcheck.inputs import load_text_source, load_raw_bytes
from msgcheck.samples import build_legacy_sample
from tests.builders import (
    ambiguous_legacy_jt808_heartbeat, escape_bytes, frame808, xor,
)


def decode_wire(wire, protocol="jt808", version="auto", profile="core"):
    src = load_raw_bytes("synthetic", wire)
    return decode_sources([src], protocol=protocol, version=version,
                          profile=profile)


class JT808FramingTests(unittest.TestCase):
    def test_old_and_new_heartbeat_headers(self):
        r = decode_wire(frame808(0x0002, b"", version="2013"))
        f = r.frames[0]
        self.assertEqual((f.envelope, f.integrity, f.message_id),
                         ("jt808-old", "pass", 0x0002))
        self.assertEqual(f.metadata["header_len"], 12)
        self.assertTrue(f.has_code("VERSION_OLD_HEADER_NOT_PROVEN_2013"))
        r2 = decode_wire(frame808(0x0002, b"", version="2019"))
        f2 = r2.frames[0]
        self.assertEqual((f2.envelope, f2.version, f2.integrity),
                         ("jt808-2019", "2019", "pass"))
        self.assertEqual(f2.metadata["header_len"], 17)
        self.assertEqual(f2.metadata["phone_raw_hex"], "01234567890123456789")

    def test_subpackage_header_lengths(self):
        r = decode_wire(frame808(0xE001, b"abc", total=2, index=1))
        self.assertEqual(r.frames[0].metadata["header_len"], 16)
        r2 = decode_wire(frame808(0xE001, b"abc", version="2019", total=2, index=1))
        self.assertEqual(r2.frames[0].metadata["header_len"], 21)
        self.assertEqual(r2.frames[0].integrity, "pass")

    def test_explicit_version_conflict_is_hard_error(self):
        r = decode_wire(frame808(0x0002, b"", version="2019"), version="2013")
        self.assertEqual(r.frames[0].integrity, "fail")
        self.assertTrue(r.frames[0].has_code(VERSION_CONFLICT))
        self.assertEqual(r.exit_code, 1)
        r2 = decode_wire(frame808(0x0002, b"", version="2013"), version="2019")
        self.assertEqual(r2.exit_code, 1)
        self.assertTrue(r2.frames[0].has_code(VERSION_CONFLICT))

    def test_unknown_protocol_version_not_decoded_as_2019(self):
        wire = frame808(0x0002, b"", version="2019", protocol_version=2)
        r = decode_wire(wire)
        f = r.frames[0]
        self.assertEqual(f.integrity, "pass")
        self.assertTrue(f.has_code(UNKNOWN_PROTOCOL_VERSION))
        self.assertEqual(f.body_status, "unsupported")
        self.assertEqual(r.exit_code, 3)

    def test_escape_roundtrip_body_and_checksum_bytes(self):
        body = b"\x7e\x7d\x7e\x7d\x00\xff"
        wire = frame808(0xE001, body)
        inner = wire[1:-1]
        self.assertIn(b"\x7d\x02", inner)
        self.assertIn(b"\x7d\x01", inner)
        f = decode_wire(wire).frames[0]
        self.assertEqual(f.integrity, "pass")
        decoded = f.decoded
        self.assertIn(body, decoded)
        # Find a message/body whose checksum itself is 0x7E or 0x7D.
        for wanted in (0x7E, 0x7D):
            found = None
            for x in range(256):
                w = frame808(0xE001, bytes([x]))
                if xor(w[1:-1].replace(b"\x7d\x02", b"\x7e").replace(b"\x7d\x01", b"\x7d")[:-1]) == wanted:
                    found = w
                    break
            self.assertIsNotNone(found)
            ff = decode_wire(found).frames[0]
            self.assertEqual(ff.integrity, "pass")
            self.assertEqual(ff.metadata["checksum_received"], wanted)
            self.assertIn(b"\x7d", found[1:-1])

    def test_invalid_escape_and_internal_unescaped_delimiter(self):
        wire = frame808(0xE001, b"\x7e")
        bad = wire.replace(b"\x7d\x02", b"\x7d\x05")
        f = decode_wire(bad).frames[0]
        self.assertEqual(f.integrity, "fail")
        self.assertTrue(f.has_code(INVALID_ESCAPE))
        # An unescaped 7E inside content really does split the wire candidates.
        raw = b"\x7e" + b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x7e\x00\x7e"
        rr = decode_wire(raw)
        self.assertFalse(any(x.integrity == "pass" for x in rr.frames))

    def test_length_and_checksum_mismatch(self):
        over = frame808(0xE001, b"\x01\x02", declared_body_length=1)
        f = decode_wire(over).frames[0]
        self.assertEqual(f.integrity, "fail")
        self.assertTrue(f.has_code(LENGTH_MISMATCH))
        bad = frame808(0xE001, b"\x01\x02", bad_checksum=True)
        f2 = decode_wire(bad).frames[0]
        self.assertEqual(f2.integrity, "fail")
        self.assertTrue(f2.has_code(CHECKSUM_MISMATCH))
        self.assertEqual(decode_wire(bad).exit_code, 1)

    def test_invalid_header_bcd(self):
        wire = frame808(0x0002, b"", version="2019")
        inner = bytearray(wire[1:-1])
        # No byte needs escaping for this heartbeats header; corrupt phone nibble.
        self.assertNotIn(b"\x7d", bytes(inner))
        inner[5] = 0xFA
        # Rebuild checksum over header+body (last byte is checksum).
        inner[-1] = xor(inner[:-1])
        bad = b"\x7e" + bytes(inner) + b"\x7e"
        f = decode_wire(bad).frames[0]
        self.assertEqual(f.integrity, "fail")
        self.assertTrue(f.has_code(INVALID_BCD))

    def test_noise_recovery_shared_delimiter_and_trailing_noise(self):
        a = frame808(0x0003, b"", serial=1)
        b = frame808(0x0002, b"", serial=2)
        chain = a[:-1] + b       # one shared 7E between f1 and f2
        r = decode_wire(b"\xaa\xbb" + chain + b"\xcc")
        passes = [f for f in r.frames if f.integrity == "pass"]
        self.assertEqual([f.message_id for f in passes], [0x0003, 0x0002])
        self.assertTrue(any(n.wire_start == 0 for n in r.noise))
        # Stray delimiter + truncated junk must not consume the following good frame.
        good = frame808(0x0002, b"", serial=9)
        damaged = b"\x7e\x01\x10\x00" + good
        r2 = decode_wire(damaged)
        self.assertTrue(any(f.integrity == "pass" and f.message_id == 0x0002
                            for f in r2.frames))

    def test_unclosed_frame_is_incomplete_not_fail(self):
        good = frame808(0x0002, b"")
        r = decode_wire(good[:-1])
        self.assertTrue(r.frames)
        self.assertTrue(all(f.integrity == "incomplete" for f in r.frames))
        self.assertEqual(r.exit_code, 3)


class AutoProtocolTests(unittest.TestCase):
    def test_auto_accepts_legacy_and_jt808_separately(self):
        legacy = build_legacy_sample()
        r = decode_sources([load_raw_bytes("legacy", legacy)], protocol="auto")
        self.assertEqual(len(r.frames), 1)
        self.assertEqual(r.frames[0].protocol, "legacy")
        self.assertEqual(r.frames[0].integrity, "pass")
        self.assertEqual(r.exit_code, 0)
        jt = frame808(0x0002, b"")
        r2 = decode_sources([load_raw_bytes("jt", jt)], protocol="auto")
        self.assertEqual(r2.frames[0].protocol, "jt808")
        self.assertEqual(r2.frames[0].integrity, "pass")

    def test_real_dual_interpretation_reports_ambiguity(self):
        wire = ambiguous_legacy_jt808_heartbeat()
        r = decode_sources([load_raw_bytes("dual", wire)], protocol="auto")
        self.assertEqual(len(r.frames), 1)
        self.assertEqual(r.frames[0].integrity, "ambiguous")
        self.assertTrue(r.frames[0].has_code(AMBIGUOUS_PROTOCOL))
        self.assertEqual(r.exit_code, 3)
        # Explicit selectors resolve it cleanly.
        rl = decode_sources([load_raw_bytes("dual", wire)], protocol="legacy")
        self.assertEqual(rl.frames[0].integrity, "pass")
        rj = decode_sources([load_raw_bytes("dual", wire)], protocol="jt808")
        self.assertEqual(rj.frames[0].integrity, "pass")
        self.assertEqual(rj.frames[0].message_id, 0x0105)

    def test_jt808_id_ending_05_is_not_misread_as_legacy_heartbeat(self):
        # Regression: old heartbeat branch only checked second byte == 0x05.
        for msg_id in (0x0705, 0xE005):
            wire = frame808(msg_id, b"")
            r = decode_sources([load_raw_bytes("jt05", wire)], protocol="auto")
            self.assertEqual(len(r.frames), 1)
            self.assertNotEqual(r.frames[0].integrity, "ambiguous")
            self.assertEqual(r.frames[0].protocol, "jt808")
            self.assertEqual(r.frames[0].integrity, "pass")

    def test_empty_or_garbage_is_exit_2(self):
        for raw in (b"", b"\x00\x01\x02\x03"):
            r = decode_sources([load_raw_bytes("x", raw)], protocol="auto")
            self.assertEqual(r.exit_code, 2)
            self.assertEqual(r.frames, [])


if __name__ == "__main__":
    unittest.main()
