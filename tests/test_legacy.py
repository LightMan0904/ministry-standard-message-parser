import unittest

from msgcheck.diagnostics import (
    CHECKSUM_MISMATCH, LEGACY_GZIP_RAW, LEGACY_HEARTBEAT_NO_CHECKSUM,
    MISSING_DELIMITER,
)
from msgcheck.engine import decode_sources
from msgcheck.inputs import load_raw_bytes
from msgcheck.render.text import render_text
from msgcheck.samples import build_legacy_sample
from tests.builders import xor


def decode(raw, protocol="legacy"):
    return decode_sources([load_raw_bytes("legacy-synthetic", raw)], protocol=protocol)


class LegacyRegressionTests(unittest.TestCase):
    def test_synthetic_valid_frame(self):
        raw = build_legacy_sample()
        self.assertEqual(len(raw), 99)
        r = decode(raw)
        f = r.frames[0]
        self.assertEqual(f.protocol, "legacy")
        self.assertEqual(f.integrity, "pass")
        self.assertEqual(f.body_status, "full")
        self.assertEqual(f.message_id, 0xF205)
        calc = f.metadata["checksum_calculated"]
        self.assertEqual(calc, f.metadata["checksum_received"])
        self.assertEqual(calc, xor(raw[2:-3]))
        self.assertEqual(r.exit_code, 0)

    def test_one_payload_bit_flips_checksum_failure(self):
        raw = bytearray(build_legacy_sample())
        raw[30] ^= 0x01
        r = decode(bytes(raw))
        self.assertEqual(r.exit_code, 1)
        f = r.frames[0]
        self.assertEqual(f.integrity, "fail")
        self.assertTrue(f.has_code(CHECKSUM_MISMATCH))
        self.assertTrue(f.has_code("LEGACY_CHECKSUM_ALTERNATIVE_MATCH"))

    def test_missing_leading_or_trailing_delimiter(self):
        raw = build_legacy_sample()
        for wire in (raw[1:], raw[:-1], raw[1:-1]):
            r = decode(wire)
            f = r.frames[0]
            self.assertEqual(f.integrity, "pass", wire[:4])
            self.assertTrue(f.has_code(MISSING_DELIMITER))
            self.assertEqual(r.exit_code, 0)

    def test_stray_7e_does_not_swallow_following_valid_frame(self):
        raw = build_legacy_sample()
        r = decode(b"\x7e\x00" + raw)
        self.assertTrue(any(f.integrity == "pass" and f.message_id == 0xF205
                            for f in r.frames))
        self.assertTrue(any(f.integrity == "fail" for f in r.frames))
        self.assertEqual(r.exit_code, 1)

    def test_truncated_tail(self):
        raw = build_legacy_sample()
        r = decode(raw[:-5])
        self.assertEqual(r.exit_code, 1)
        self.assertEqual(r.frames[0].integrity, "fail")

    def test_heartbeat_no_checksum(self):
        r = decode(bytes.fromhex("7E01053031047E"))
        f = r.frames[0]
        self.assertEqual(f.integrity, "pass")
        self.assertEqual(f.body_status, "full")
        self.assertTrue(f.has_code(LEGACY_HEARTBEAT_NO_CHECKSUM))
        self.assertEqual(r.exit_code, 0)

    def test_gzip_marker_remains_raw_and_explained(self):
        raw = bytearray(build_legacy_sample())
        raw[10] = 0x08
        raw[96] = xor(bytes(raw[2:96]))
        r = decode(bytes(raw))
        f = r.frames[0]
        self.assertEqual(f.integrity, "pass")
        self.assertTrue(f.has_code(LEGACY_GZIP_RAW))
        self.assertTrue(f.metadata["gzip_marked"])
        self.assertEqual(r.exit_code, 0)

    def test_neutral_raw_opcode_display_without_business_dictionary(self):
        r = decode(build_legacy_sample())
        text = render_text(r, full=True)
        self.assertEqual(r.frames[0].message_name, "私有格式命令/反馈包")
        self.assertIn("原始命令字 F205", text)
        command_field = next(f for f in r.frames[0].fields if f.name == "命令字")
        self.assertTrue(command_field.note.startswith("原始命令字"))
        # All 80 synthetic payload bytes are shown under --full.
        payload = ("SYNTHETIC_DEMO_DATA_ONLY_" * 4)[:80]
        self.assertIn(payload, text[:4000])


if __name__ == "__main__":
    unittest.main()
