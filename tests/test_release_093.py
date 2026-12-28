"""V0.9.3 feature tests: auto profile fallback, icon, title, version history dialog."""
import os
import sys
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from msgcheck import APP_NAME, VERSION
from msgcheck.capture import capture_from_text
from msgcheck.engine import decode_sources
from msgcheck.inputs import load_raw_bytes
from msgcheck.insight.bulk import analyze_capture
from msgcheck.presentation import build_event_detail, build_row_views
from tests.builders import frame808

PHONE = "013800000001"


def _realtime_request_body(ip=b"121.10.143.233", tcp=18021, udp=18021,
                           channel=8, data_type=0, stream_type=1):
    return (bytes([len(ip)]) + ip + tcp.to_bytes(2, "big") +
            udp.to_bytes(2, "big") + bytes([channel, data_type, stream_type]))


class AutoProfile1078Tests(unittest.TestCase):
    def _decode(self, profile):
        wire = frame808(0x9101, _realtime_request_body(), version="2013",
                        phone=PHONE, serial=0xBB2F)
        return decode_sources([load_raw_bytes("t", wire)], protocol="jt808",
                              profile=profile)

    def test_0x9101_decoded_as_1078_reference_under_auto(self):
        r = self._decode("auto")
        f = r.frames[0]
        self.assertEqual(f.body_status, "full")
        self.assertEqual(f.message_name, "报批稿参考·实时音视频传输请求")
        self.assertEqual(f.schema_profile, "jt1078-signal")
        self.assertTrue(f.metadata.get("reference_fallback"))
        names = [x.name for x in f.fields]
        self.assertIn("服务器IP地址", names)
        self.assertIn("数据类型", names)

    def test_core_profile_still_does_not_decode_1078_ids(self):
        r = self._decode("core")
        f = r.frames[0]
        self.assertEqual(f.body_status, "unsupported")
        self.assertEqual(f.message_name, "未收录消息")
        self.assertEqual(r.exit_code, 3)

    def test_auto_keeps_core_schema_for_core_ids(self):
        wire = frame808(0x8103, b"\x00", version="2013", phone=PHONE)
        r = decode_sources([load_raw_bytes("t", wire)], protocol="jt808",
                           profile="auto")
        f = r.frames[0]
        self.assertEqual(f.message_name, "设置终端参数")
        self.assertEqual(f.schema_profile, "auto")
        self.assertFalse(f.metadata.get("reference_fallback"))

    def test_bulk_and_presentation_reference_frame(self):
        wire = frame808(0x9101, _realtime_request_body(), version="2013",
                        phone=PHONE, serial=0xBB2F)
        cap = capture_from_text(wire.hex().upper(), "粘贴", 1)
        bulk = analyze_capture(cap, profile="auto")
        self.assertEqual(bulk.coverage["frames_total"], 1)
        self.assertEqual(bulk.coverage["semantic_reference"], 1)
        self.assertEqual(bulk.coverage["structural_only"], 0)
        self.assertEqual(bulk.unknown_groups, [])
        rows = build_row_views(bulk)
        row = rows[0]
        self.assertEqual(row.status, "reference")
        self.assertEqual(row.status_text, "参考")
        self.assertTrue(row.is_reference)
        self.assertIn("1078 参考", row.key_line)
        self.assertIn("121.10.143.233", row.key_line)
        self.assertIn("TCP 端口 18021", row.key_line)
        detail = build_event_detail(bulk, bulk.event(1))
        self.assertEqual(detail.tab_suffix, " 参考")
        labels = [r.label for r in detail.readings if r.kind == "item"]
        self.assertIn("服务器IP地址", labels)
        self.assertIn("数据类型", labels)
        data_type = next(r for r in detail.readings if r.label == "数据类型")
        self.assertEqual(data_type.value, "数据类型 0（音视频）")
        self.assertTrue(all(r.qualifier.startswith("按 1078 报批稿参考语义")
                            for r in detail.readings if r.kind == "item"))
        # Reference observations never claim core authority.
        ev = bulk.event(1)
        self.assertTrue(ev.observations)
        self.assertTrue(all(o.authority == "reference" for o in ev.observations))
        self.assertTrue(all(o.certainty == "candidate" for o in ev.observations))

    def test_unknown_id_still_unsupported_under_auto(self):
        wire = frame808(0x9208, b"\x00\x01", version="2019",
                        phone="01234567890123456789")
        r = decode_sources([load_raw_bytes("t", wire)], protocol="jt808",
                           profile="auto")
        f = r.frames[0]
        self.assertEqual(f.body_status, "unsupported")
        self.assertEqual(f.message_name, "未收录消息")


class ChangelogParserTests(unittest.TestCase):
    def test_parse_and_render_sections(self):
        from msgcheck.gui_dense import changelog
        text = (
            "# 变更记录\n\n"
            "## V0.9.3 — 新功能\n\n"
            "- **要点**：`0x9101` 已识别\n\n"
            "## V0.9.2 — 旧版本\n\n"
            "- 旧内容\n"
        )
        sections = changelog.parse_changelog(text)
        self.assertEqual([s["version"] for s in sections], ["V0.9.3", "V0.9.2"])
        self.assertEqual(sections[0]["title"], "新功能")
        self.assertEqual(sections[0]["lines"], ["- **要点**：`0x9101` 已识别"])
        html = changelog.sections_to_html(sections, current_version="0.9.3")
        self.assertIn("V0.9.3", html)
        self.assertIn("当前版本", html)
        self.assertIn("<code>0x9101</code>", html)
        self.assertIn("<strong>要点</strong>", html)
        self.assertNotIn("<script>", html)

    def test_empty_sections_message(self):
        from msgcheck.gui_dense import changelog
        html = changelog.sections_to_html([], current_version="0.9.3")
        self.assertIn("未找到版本记录", html)

    def test_load_sections_reads_repo_changelog(self):
        from msgcheck.gui_dense import changelog
        sections = changelog.load_sections()
        self.assertTrue(sections)
        self.assertEqual(sections[0]["version"], f"V{VERSION}")
        self.assertTrue(any("9101" in ln for ln in sections[0]["lines"]))


class IconAndHistoryDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from msgcheck.gui_dense.window import create_application
        cls.app = create_application(["test"])

    def test_app_icon_has_multiple_sizes(self):
        from msgcheck.gui_dense import icon
        ic = icon.app_icon()
        self.assertFalse(ic.isNull())
        sizes = {(s.width(), s.height()) for s in ic.availableSizes()}
        self.assertIn((16, 16), sizes)
        self.assertIn((256, 256), sizes)

    def test_ico_writer_creates_valid_header(self):
        import tempfile
        from msgcheck.gui_dense import icon
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "app.ico")
            out = icon.save_ico(path)
            with open(out, "rb") as fh:
                data = fh.read()
        reserved, kind, count = (int.from_bytes(data[i:i + 2], "little")
                                 for i in (0, 2, 4))
        self.assertEqual((reserved, kind, count), (0, 1, 7))
        self.assertEqual(data[6:10], b"\x10\x10\x00\x00")  # first entry 16x16

    def test_window_title_is_tool_name_and_version_only(self):
        from msgcheck.gui_dense.window import WorkbenchWindow
        w = WorkbenchWindow(self.app)
        try:
            self.assertEqual(w.windowTitle(), f"{APP_NAME} V{VERSION}")
            self.assertEqual(w.status_bar.right_label.text(),
                             f"{APP_NAME} V{VERSION}")
            self.assertNotIn("离线", w.windowTitle())
        finally:
            w.close()

    def test_status_right_label_opens_history_dialog(self):
        from msgcheck.gui_dense.window import WorkbenchWindow
        w = WorkbenchWindow(self.app)
        opened = []
        orig = w.show_version_history
        w.show_version_history = lambda: opened.append(True)
        try:
            self.assertTrue(opened == [])
            w.status_bar.historyClicked.emit()
            self.assertEqual(opened, [True])
        finally:
            w.show_version_history = orig
            w.close()

    def test_history_dialog_lists_versions(self):
        from msgcheck.gui_dense.history import VersionHistoryDialog
        dlg = VersionHistoryDialog(None)
        try:
            self.assertTrue(dlg.sections)
            self.assertEqual(dlg.sections[0]["version"], f"V{VERSION}")
            text = dlg.browser.toPlainText()
            self.assertIn(f"V{VERSION}", text)
            self.assertIn("版本记录", dlg.windowTitle())
            self.assertIn(f"V{VERSION}", dlg.windowTitle())
        finally:
            dlg.close()


if __name__ == "__main__":
    unittest.main()
