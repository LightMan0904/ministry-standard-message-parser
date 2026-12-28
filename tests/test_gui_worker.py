"""Async worker tests: generation gate, cancellation, failure, progress."""
import os
import sys
import tempfile
import threading
import time
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QSignalSpy, QTest

from msgcheck.gui_dense.window import WorkbenchWindow, create_application
from msgcheck.gui_dense.worker import (
    CancelledError, ParseController, analyze_request,
)
from tests.gui_fixtures import rich_demo_rtf
from tests.test_insight import synthetic_log
from tests.test_rtf_bulk import tiny_rtf


def slow_analyzer(delay_ms, gate=None, name_trigger="OLD"):
    def run(request, cancel_event, progress):
        progress(10)
        if gate is not None and name_trigger in request.name:
            gate.wait(2.0)
        if cancel_event.is_set():
            raise CancelledError()
        time.sleep(delay_ms / 1000.0)
        return analyze_request(request, cancel_event, progress)
    return run


def failing_analyzer(name_trigger="bad", message="boom"):
    def run(request, cancel_event, progress):
        if name_trigger in request.name:
            raise RuntimeError(message)
        return analyze_request(request, cancel_event, progress)
    return run


class GuiWorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_application(["test"])

    def _window(self, controller=None):
        w = WorkbenchWindow(self.app, controller=controller)
        w.show()
        w.activateWindow()
        QTest.qWaitForWindowActive(w, 1000)
        return w

    def _close(self, w):
        w.close()
        QTest.qWait(10)
        self.app.processEvents()

    def test_start_nonblocking_progress_banner_skeleton_and_responsive_ui(self):
        controller = ParseController(analyzer=slow_analyzer(300))
        w = self._window(controller)
        try:
            ticks = []
            timer = QTimer()
            timer.setInterval(10)
            timer.timeout.connect(lambda: ticks.append(time.perf_counter()))
            timer.start()
            t0 = time.perf_counter()
            gen = w.analyze_text(synthetic_log()[0])
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 0.1)
            self.assertGreater(gen, 0)
            self.assertEqual(w.state, "parsing")
            self.assertTrue(w.progress_bar.isVisible())
            self.assertTrue(w.parsing_banner.isVisible())
            self.assertIn("后台解析", w.parsing_banner.label.text())
            self.assertTrue(w.message_model.loading)
            self.assertEqual(w.proxy.rowCount(), 9)
            self.assertIn("解析中…", w.summary_headline)
            self.assertTrue(w.wait_for_parse(5000))
            timer.stop()
            deltas = [b - a for a, b in zip(ticks, ticks[1:])]
            self.assertGreaterEqual(len(ticks), 15)
            self.assertLess(max(deltas), 0.25)
            self.assertEqual(w.state, "ready")
            self.assertEqual(w.proxy.rowCount(), 2)
            self.assertFalse(w.message_model.loading)
            self.assertFalse(w.progress_bar.isVisible())
            self.assertFalse(w.parsing_banner.isVisible())
            self.assertTrue(w.summary_headline.startswith("2/2 帧完整通过"))
        finally:
            self._close(w)

    def test_generation_gate_drops_stale_result(self):
        gate = threading.Event()
        controller = ParseController(
            analyzer=slow_analyzer(0, gate=gate, name_trigger="OLD"))
        w = self._window(controller)
        try:
            spy_ready = QSignalSpy(controller.resultReady)
            spy_discard = QSignalSpy(controller.resultDiscarded)
            w.load_bytes(synthetic_log()[0].encode("utf-8"), "OLD.log")
            w.load_bytes(tiny_rtf(synthetic_log()[0].strip()), "NEW.rtf")
            self.assertTrue(w.wait_for_parse(5000))
            self.assertEqual(w.state, "ready")
            self.assertEqual(w.capture.source_name, "NEW.rtf")
            self.assertEqual(w.proxy.rowCount(), 2)
            self.assertEqual(w.rows[0].label, "位置信息汇报")
            gate.set()
            for _ in range(100):
                QTest.qWait(20)
                if spy_discard.count() >= 1:
                    break
            self.assertEqual(w.report.source_name, "NEW.rtf")
            self.assertEqual(w.capture.source_name, "NEW.rtf")
            self.assertEqual(w.selected_frame_index, 1)
            self.assertGreaterEqual(spy_discard.count(), 1)
            self.assertEqual(spy_ready.count(), 1)
        finally:
            self._close(w)

    def test_cancel_restores_state_and_discards_late_result(self):
        controller = ParseController(analyzer=slow_analyzer(300))
        w = self._window(controller)
        try:
            spy_cancel = QSignalSpy(w.parseCancelled)
            w.analyze_text(synthetic_log()[0])
            self.app.processEvents()
            self.assertEqual(w.state, "parsing")
            self.assertTrue(w.cancel_button.isVisible())
            QTest.mouseClick(w.cancel_button, Qt.MouseButton.LeftButton)
            self.app.processEvents()
            self.assertEqual(w.state, "welcome")
            self.assertTrue(w.welcome_view.isVisible())
            self.assertFalse(w.progress_bar.isVisible())
            self.assertFalse(w.parsing_banner.isVisible())
            self.assertFalse(w.message_model.loading)
            self.assertIn("已取消解析", w.status_label.text())
            self.assertEqual(spy_cancel.count(), 1)
            QTest.qWait(450)
            self.assertEqual(w.state, "welcome")
            self.assertIsNone(w.report)
            for _ in range(100):
                if w.discarded_results >= 1:
                    break
                QTest.qWait(20)
            self.assertGreaterEqual(w.discarded_results, 1)
        finally:
            self._close(w)

    def test_cancel_after_existing_result_keeps_previous(self):
        def mixed(request, cancel_event, progress):
            if "慢" in request.name:
                return slow_analyzer(300)(request, cancel_event, progress)
            return analyze_request(request, cancel_event, progress)

        controller = ParseController(analyzer=mixed)
        w = self._window(controller)
        try:
            raw = tiny_rtf(synthetic_log()[0].strip())
            w.load_bytes(raw, "合成示例.rtf")
            self.assertTrue(w.wait_for_parse(10000))
            self.assertEqual(w.proxy.rowCount(), 2)
            w.load_bytes(raw, "慢.log")
            self.assertEqual(w.state, "parsing")
            self.assertEqual(w.proxy.rowCount(), 2)
            self.assertFalse(w.message_model.loading)
            self.assertIn("新结果到达前展示上一次结果", w.status_label.text())
            w.cancel_parse()
            self.app.processEvents()
            self.assertEqual(w.state, "ready")
            self.assertEqual(w.capture.source_name, "合成示例.rtf")
            self.assertEqual(w.proxy.rowCount(), 2)
        finally:
            self._close(w)

    def test_failures_report_error_banner_and_keep_previous(self):
        w = self._window()
        try:
            with tempfile.TemporaryDirectory() as td:
                spy_fail = QSignalSpy(w.parseFailed)
                w.open_path(os.path.join(td, "不存在.txt"))
                self.assertFalse(w.wait_for_parse(10000))
                self.assertEqual(w.state, "welcome")
                self.assertEqual(w.banner_bar.kind, "danger")
                self.assertIn("无法读取日志", w.banner_bar.detail_text)
                self.assertIn("无法读取日志", w.error_message)
                self.assertEqual(spy_fail.count(), 1)
        finally:
            self._close(w)

        controller = ParseController(analyzer=failing_analyzer())
        w = self._window(controller)
        try:
            raw = tiny_rtf(synthetic_log()[0].strip())
            w.load_bytes(raw, "合成示例.rtf")
            self.assertTrue(w.wait_for_parse(10000))
            discarded_before = w.discarded_results
            w.load_bytes(b"x", "bad.txt")
            self.assertFalse(w.wait_for_parse(10000))
            self.assertEqual(w.state, "ready")
            self.assertEqual(w.capture.source_name, "合成示例.rtf")
            self.assertEqual(w.proxy.rowCount(), 2)
            self.assertEqual(w.banner_bar.kind, "danger")
            self.assertEqual(w.banner_bar.title_text, "核对失败")
            self.assertIn("核对失败（RuntimeError）：boom", w.banner_bar.detail_text)
            self.assertIn("核对失败（RuntimeError）：boom", w.error_message)
            self.assertEqual(w.discarded_results, discarded_before)
            w.load_bytes(raw, "合成示例.rtf")
            self.assertTrue(w.wait_for_parse(10000))
            self.assertFalse(w.banner_bar.isVisible())
            self.assertEqual(w.error_message, "")
            self.assertEqual(w.state, "ready")
        finally:
            self._close(w)

    def test_progress_reaches_100_and_paste_autoclose(self):
        controller = ParseController()
        w = self._window(controller)
        try:
            spy = QSignalSpy(controller.progress)
            w.load_bytes(tiny_rtf(synthetic_log()[0].strip()), "合成示例.rtf")
            self.assertTrue(w.wait_for_parse(10000))
            percents = [spy.at(i)[1] for i in range(spy.count())]
            self.assertEqual(percents[-1], 100)
            for step in (25, 55, 85, 100):
                self.assertIn(step, percents)
            w.toggle_paste()
            w.paste_edit.setPlainText(synthetic_log()[0])
            w.analyze_paste()
            self.assertTrue(w.wait_for_parse(10000))
            self.assertFalse(w.paste_panel.isVisible())
            self.assertEqual(w.analyze_text("   "), 0)
            self.assertIn("输入为空", w.banner_bar.detail_text)
            self.assertEqual(w.state, "ready")
        finally:
            self._close(w)

    def test_close_waits_threads(self):
        controller = ParseController(analyzer=slow_analyzer(200))
        w = self._window(controller)
        w.analyze_text(synthetic_log()[0])
        w.close()
        self.assertFalse(controller.active())
        self.assertTrue(controller.wait_for_idle(0))
        QTest.qWait(10)


if __name__ == "__main__":
    unittest.main()
