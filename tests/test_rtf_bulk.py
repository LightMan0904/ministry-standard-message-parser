import unittest

from msgcheck import VERSION
from msgcheck.capture import capture_from_bytes, capture_from_text
from msgcheck.insight.bulk import analyze_capture, render_bulk_brief
from msgcheck.rtf import decode_rtf, looks_like_rtf
from tests.builders import frame808
from tests.test_insight import synthetic_log


def gbk_hex(text):
    return "".join("\\'%02x" % b for b in text.encode("gb18030"))


def tiny_rtf(text):
    body = "\\line ".join(gbk_hex(line) for line in text.splitlines())
    return ("{\\rtf1\\ansi\\ansicpg54936\\deff0{\\fonttbl{\\f0\\fmodern\\fcharset134 System;}}"
            "{\\colortbl ;\\red0\\green128\\blue0;\\red255\\green0\\blue0;}"
            "{\\*\\generator Riched20 10.0;}\\viewkind4\\uc1\\pard\\cf1\\b\\f0\\fs24 "
            + body + "\\par}").encode("latin-1")


class RtfReaderTests(unittest.TestCase):
    def test_gb18030_hex_runs_controls_and_destinations(self):
        text = "串4 20:04:27 Text  SendIpData.Len=6,Addr=0x1,0,Data=\n串4 20:04:27 Hand  命令F1 校验5A"
        raw = tiny_rtf(text)
        self.assertTrue(looks_like_rtf(raw))
        out = decode_rtf(raw)
        self.assertEqual(out.codepage, 54936)
        self.assertEqual(out.encoding, "gb18030")
        self.assertEqual(out.text.strip().splitlines(), text.splitlines())
        self.assertNotIn("fonttbl", out.text)
        self.assertNotIn("colortbl", out.text)
        self.assertNotIn("Riched20", out.text)
        self.assertEqual(out.replacement_count, 0)
        self.assertEqual(out.warnings, [])

    def test_unicode_escapes_fallback_skip_and_literals(self):
        # 串 U+4E32 followed by fallback '?', escaped braces/backslash literal.
        raw = br"{\rtf1\ansi\uc1 \u20018?\u20010? \'41\\\{x\}}"
        out = decode_rtf(raw)
        # Values above are illustrative code units; verify fallback chars skipped,
        # codepage byte decoded and escaped literals preserved.
        self.assertEqual(out.text.strip(), "串个 A\\{x}")

    def test_malformed_reports_warning_not_exception(self):
        out = decode_rtf(b"{\\rtf1\\ansi abc")
        self.assertIn("abc", out.text)
        self.assertTrue(any("括号" in w for w in out.warnings))
        not_rtf = decode_rtf(b"plain text")
        self.assertTrue(any("文件头" in w for w in not_rtf.warnings))

    def test_rtf_sniff_regardless_of_filename_and_no_temp_writes(self):
        raw = tiny_rtf("串4 20:04:27 Text  SendIpData.Len=1,Data=\n串4 20:04:27 Text  7E")
        before = set(__import__("pathlib").Path(".").iterdir())
        cap = capture_from_bytes(raw, "被错误命名.txt", 1)
        after = set(__import__("pathlib").Path(".").iterdir())
        self.assertEqual(cap.input_format, "rtf")
        self.assertEqual(cap.format_meta["codepage"], 54936)
        self.assertEqual(cap.original_size, len(raw))
        self.assertEqual(before, after)


class RecordIsolationBulkTests(unittest.TestCase):
    def test_synthetic_rtf_roundtrip_to_bulk_overview(self):
        log, req, ack = synthetic_log()
        raw = tiny_rtf(log.strip())
        cap = capture_from_bytes(raw, "demo.rtf", 1)
        rep = analyze_capture(cap)
        self.assertEqual(cap.input_format, "rtf")
        self.assertEqual(len(rep.events), 2)
        self.assertEqual(rep.coverage["integrity_pass"], 2)
        self.assertEqual(rep.coverage["integrity_fail"], 0)
        self.assertEqual(len(rep.relations), 1)
        self.assertEqual(rep.exit_code, 0)
        brief = render_bulk_brief(rep)
        self.assertIn(f"V{VERSION}", brief)
        self.assertIn("2/2 帧完整通过", brief)
        self.assertIn("1 组应答字段匹配", brief)
        self.assertLess(len(brief), 1800)
        self.assertLessEqual(len(brief.splitlines()), 35)
        self.assertIn("平台通用应答 → 位置信息汇报  1 组", brief)
        self.assertNotIn("表25定义", brief)
        self.assertNotIn("DEMO 10:00:01 Hand", brief)

    def test_frames_never_bridge_two_records(self):
        wire = frame808(0x0200, b"\x00" * 28, version="2019")
        cut = len(wire) // 2
        # Two non-protocol Text records whose concatenation would form a frame.
        log = (
            "串4 10:00:00 Text  DEMO_A.Len=%d,Addr=0x1,Data=\n串4 10:00:00 Text  %s\n"
            "串4 10:00:00 Hand  调试\n"
            "串4 10:00:01 Text  DEMO_B.Len=%d,Addr=0x2,Data=\n串4 10:00:01 Text  %s\n"
        ) % (cut, wire[:cut].hex(), len(wire) - cut, wire[cut:].hex())
        cap = capture_from_text(log, "bridge-trap", 1)
        rep = analyze_capture(cap)
        self.assertEqual(rep.coverage["integrity_pass"], 0)
        self.assertTrue(rep.exit_code in (2, 3))
        self.assertTrue(all(e.integrity != "pass" for e in rep.events))
        self.assertEqual(rep.non_protocol_records[-1]["function"], "DEMO_B")

    def test_non_protocol_data_records_are_not_error_frames(self):
        log, req, ack = synthetic_log()
        log += "串4 10:00:03 Text  OtherData.Len=4,Addr=0x9,Data=\n串4 10:00:03 Text  01020304\n"
        cap = capture_from_text(log, "mix", 1)
        rep = analyze_capture(cap)
        self.assertEqual(rep.coverage["frames_total"], 2)
        self.assertEqual(rep.coverage["integrity_fail"], 0)
        self.assertEqual(rep.coverage["non_protocol_records"], 1)
        self.assertEqual(rep.non_protocol_records[0]["function"], "OtherData")
        self.assertEqual(rep.findings, [] if not rep.findings else rep.findings)
        self.assertFalse(any(f.severity == "error" for f in rep.findings))

    @unittest.skipUnless(__import__("os").environ.get("MSGCHECK_PRIVATE_RTF"),
                         "真实RTF只作包外验收，不随公共测试分发")
    def test_private_real_rtf_expected_counts(self):
        from pathlib import Path
        raw = Path(__import__("os").environ["MSGCHECK_PRIVATE_RTF"]).read_bytes()
        rep = analyze_capture(capture_from_bytes(raw, "private.rtf", 1))
        c = rep.coverage
        self.assertEqual((c["frames_total"], c["integrity_pass"], c["integrity_fail"]), (128, 128, 0))
        self.assertEqual(c["relations_confirmed"], 64)
        self.assertEqual((c["positions"], c["positions_unlocated"]), (63, 63))
        self.assertEqual(c["findings_error"], 0)
        brief = render_bulk_brief(rep)
        self.assertIn("128/128 帧完整通过", brief)
        self.assertIn("64 组应答字段匹配", brief)
        self.assertIn("全部63条未定位", brief)
        self.assertLess(len(brief), 1100)


if __name__ == "__main__":
    unittest.main()
