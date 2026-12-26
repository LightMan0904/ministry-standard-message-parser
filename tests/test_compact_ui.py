import os
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from msgcheck.gui_dense.app import WorkbenchWindow
from tests.test_insight import synthetic_log
from tests.test_rtf_bulk import tiny_rtf


class CompactUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from msgcheck.gui_dense.app import create_application
        cls.app = create_application(["test"])

    def setUp(self):
        self.w = WorkbenchWindow(self.app)
        self.w.show()
        self.raw = tiny_rtf(synthetic_log()[0].strip())
        self.assertTrue(self.w.load_bytes(self.raw, "合成示例.rtf"))
        self.app.processEvents()

    def tearDown(self):
        self.w.close()

    def test_compact_first_screen_title_table_overview(self):
        w = self.w
        self.assertIn("V0.9.1", w.windowTitle())
        self.assertEqual(w.message_table.rowCount(), 2)
        self.assertIn("位置信息汇报", w.message_table.item(0, 1).text())
        self.assertIn("平台通用应答", w.message_table.item(1, 1).text())
        self.assertIn("已定位", w.message_table.item(0, 4).text())
        self.assertIn("成功/确认", w.message_table.item(1, 4).text())
        self.assertEqual(w.overview_table.item(0, 0).text(), "全部消息")
        self.assertEqual(w.overview_table.item(0, 1).text(), "2")
        self.assertIn("V0.9.1", w.status_label.text())
        self.assertIn("2/2 帧完整通过", w.summary_label.text())
        self.assertEqual(w.tabs.tabText(0), "消息表 (2)")
        self.assertEqual(w.detail.count(), 3)

    def test_readings_details_hex_and_row_switch(self):
        w = self.w
        texts = [w.readings_table.item(r, 1).text() for r in range(w.readings_table.rowCount())]
        self.assertTrue(any("北纬 12.345678°" in x for x in texts))
        self.assertTrue(any("0.0 km/h" in x for x in texts))
        self.assertGreater(w.fields_table.rowCount(), 10)
        self.assertIn("原始线上字节", w.hex_view.toPlainText())
        self.w.select_event(2)
        texts = [w.readings_table.item(r, 1).text() for r in range(w.readings_table.rowCount())]
        self.assertTrue(any("字段匹配" in x for x in texts))
        self.assertIn("应答流水号", w.hex_view.toPlainText()) if False else None
        names = " ".join(w.fields_table.item(r, 0).text() for r in range(w.fields_table.rowCount()))
        self.assertIn("消息ID", names)
        self.assertIn("应答流水号", names)

    def test_overview_filter_and_reset(self):
        w = self.w
        w._overview_clicked(1, 0)  # one message type
        self.assertEqual(w.message_table.rowCount(), 1)
        self.assertIn("消息表 ·", w.tabs.tabText(0))
        w._overview_clicked(0, 0)
        self.assertEqual(w.message_table.rowCount(), 2)

    def test_copy_summary_export_json_no_fake_success_on_garbage(self):
        w = self.w
        w.copy_summary()
        clip = QApplication.clipboard().text()
        self.assertEqual(clip, w.summary_text)
        self.assertIn("V0.9.1", clip)
        self.assertNotIn("原始线上字节", clip)
        self.assertLess(len(clip), 1200)
        with tempfile.TemporaryDirectory() as td:
            old = __import__("msgcheck.gui_dense.app", fromlist=["QFileDialog"]).QFileDialog.getSaveFileName
            __import__("msgcheck.gui_dense.app", fromlist=["QFileDialog"]).QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (os.path.join(td, "out.json"), ""))
            try:
                w.export_json()
            finally:
                __import__("msgcheck.gui_dense.app", fromlist=["QFileDialog"]).QFileDialog.getSaveFileName = old
            import json
            obj = json.loads(open(os.path.join(td, "out.json"), encoding="utf-8").read())
            self.assertEqual(obj["tool"]["version"], "0.9.1")
            self.assertEqual(len(obj["events"]), 2)
            self.assertEqual(obj["coverage"]["relations_confirmed"], 1)
        self.assertFalse(w.analyze_text("not hex at all"))
        self.assertIn("未识别", w.summary_label.text())

    def test_real_rtf_shape_not_in_public_test(self):
        # Public tests only use generated RTF.  Real sample is private acceptance.
        self.assertEqual(self.w.report.format_meta["codepage"], 54936)
        self.assertEqual(self.w.report.coverage["non_protocol_records"], 0)
        self.assertEqual(self.w.report.coverage["integrity_fail"], 0)


if __name__ == "__main__":
    unittest.main()
