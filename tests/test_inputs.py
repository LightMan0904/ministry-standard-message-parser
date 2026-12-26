import unittest

from msgcheck.diagnostics import ODD_HEX_DIGIT, NO_DATA
from msgcheck.inputs import extract_hex, load_text_source, read_file_source
from msgcheck.samples import build_legacy_sample, sample_legacy_log
from tests.builders import frame808


class InputAdapterTests(unittest.TestCase):
    def test_plain_hex_separators(self):
        data, diags = extract_hex("7e 01-02_03 04 0x05\n7E0102")
        self.assertEqual(data, bytes([0x7E, 1, 2, 3, 4, 5, 0x7E, 1, 2]))
        self.assertFalse(diags)

    def test_dates_times_and_words_never_become_bytes(self):
        data, diags = extract_hex("2026-11-03 12:34:56 INFO deadbeef cafe face add\n")
        self.assertEqual(data, b"")
        self.assertTrue(any(d.code == NO_DATA for d in diags))

    def test_serial_prefix_with_date_metadata(self):
        line = "串4 2026-11-03 12:34:56 Text  01:7E0110AABB"
        data, diags = extract_hex(line)
        self.assertEqual(data, bytes.fromhex("7E0110AABB"))
        self.assertFalse(any(d.severity == "error" for d in diags))

    def test_pure_lowercase_hex_is_explicit_intent(self):
        data, _ = extract_hex("deadbeef\n")
        self.assertEqual(data, bytes.fromhex("DEADBEEF"))

    def test_documented_multiline_sample_roundtrip(self):
        data, diags = extract_hex(sample_legacy_log())
        self.assertEqual(data, build_legacy_sample())
        self.assertFalse(any(d.severity == "error" for d in diags))

    def test_odd_digit_warns_and_truncates_half_byte(self):
        data, diags = extract_hex("7E 01 2")
        self.assertEqual(data, b"\x7e\x01")
        self.assertTrue(any(d.code == ODD_HEX_DIGIT for d in diags))

    def test_jt808_full_wire_hex_contains_7e_at_boundaries(self):
        wire = frame808(0x0002, b"")
        source = load_text_source("x", wire.hex())
        self.assertEqual(source.data, wire)

    def test_missing_file_is_error_not_hex_text(self):
        src = read_file_source("definitely-missing-never.txt")
        self.assertEqual(src.data, b"")
        self.assertTrue(any(d.severity == "error" for d in src.diagnostics))

    def test_raw_mode_preserves_arbitrary_bytes(self):
        # load_raw_bytes is the explicit binary path; no text conversion.
        from msgcheck.inputs import load_raw_bytes
        raw = b"\x00\xff\xfe\x7e\x7d"
        s = load_raw_bytes("raw.bin", raw)
        self.assertEqual(s.data, raw)
        self.assertTrue(s.binary)


if __name__ == "__main__":
    unittest.main()
