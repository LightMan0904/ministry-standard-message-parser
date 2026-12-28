"""GUI JSON export must equal CLI --json (schema v2) on identical input."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from msgcheck import VERSION
from msgcheck.gui_dense.window import WorkbenchWindow, create_application
from msgcheck.insight.bulk import render_bulk_brief
from tests.gui_fixtures import rich_demo_log, rich_demo_rtf
from tests.test_insight import synthetic_log
from tests.test_rtf_bulk import tiny_rtf

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(args, cwd):
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1",
           "NO_COLOR": "1"}
    return subprocess.run(
        [sys.executable, "-B", os.path.join(REPO, "frame_check.py")] + args,
        cwd=cwd, env=env, capture_output=True, timeout=60)


class GuiExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_application(["test"])

    def _window(self):
        w = WorkbenchWindow(self.app)
        w.show()
        w.activateWindow()
        QTest.qWaitForWindowActive(w, 1000)
        return w

    def _close(self, w):
        w.close()
        QTest.qWait(10)
        self.app.processEvents()

    def test_gui_export_json_equals_cli_json_v2_on_synthetic_rtf(self):
        raw = tiny_rtf(synthetic_log()[0].strip())
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "合成示例.rtf"), "wb") as fh:
                fh.write(raw)
            proc = run_cli(["--json", "-f", "合成示例.rtf"], cwd=td)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            cli_obj = json.loads(proc.stdout.decode("utf-8"))
            w = self._window()
            try:
                w.load_bytes(raw, "合成示例.rtf")
                self.assertTrue(w.wait_for_parse(10000))
                gui_path = os.path.join(td, "gui.json")
                self.assertTrue(w.export_json_to(gui_path))
                with open(gui_path, "rb") as fh:
                    raw_bytes = fh.read()
            finally:
                self._close(w)
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"))
            self.assertTrue(raw_bytes.endswith(b"\n"))
            self.assertNotIn(b"\r\n", raw_bytes)
            gui_obj = json.loads(raw_bytes.decode("utf-8"))
            self.assertEqual(gui_obj, cli_obj)
            self.assertEqual(gui_obj["schema_version"], 2)
            self.assertEqual(gui_obj["tool"], cli_obj["tool"])
            self.assertEqual(gui_obj["tool"]["version"], VERSION)
            self.assertEqual(gui_obj["context"], cli_obj["context"])
            self.assertEqual(gui_obj["headline"], cli_obj["headline"])
            self.assertEqual(gui_obj["coverage"], cli_obj["coverage"])
            self.assertEqual(len(gui_obj["events"]), 2)
            self.assertEqual(len(gui_obj["relations"]), 1)
            self.assertEqual(len(gui_obj["unknowns"]), 5)
            self.assertEqual(len(gui_obj["candidates"]), 1)
            self.assertEqual(len(gui_obj["evidence"]["raw_report"]["frames"]), 2)
            self.assertEqual(len(gui_obj["evidence"]["captures"][0]["records"]), 4)
            for gui_ev, cli_ev in zip(gui_obj["events"], cli_obj["events"]):
                self.assertEqual(
                    [(o["path"], o["display"], o["raw_hex"])
                     for o in gui_ev["observations"]],
                    [(o["path"], o["display"], o["raw_hex"])
                     for o in cli_ev["observations"]])
            for extra in (["--json", "--protocol", "jt808", "-f", "合成示例.rtf"],
                          ["--json", "--profile", "jt1078-signal", "-f", "合成示例.rtf"]):
                probe = run_cli(extra, cwd=td)
                self.assertEqual(probe.returncode, 0,
                                 probe.stderr.decode("utf-8", "replace"))
                json.loads(probe.stdout.decode("utf-8"))

    def test_gui_export_json_equivalence_keys_with_rich_demo(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "rich.log"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(rich_demo_log())
            with open(os.path.join(td, "rich.rtf"), "wb") as fh:
                fh.write(rich_demo_rtf())
            proc = run_cli(["--json", "-f", "rich.rtf"], cwd=td)
            self.assertEqual(proc.returncode, 1,
                             proc.stderr.decode("utf-8", "replace"))
            cli_obj = json.loads(proc.stdout.decode("utf-8"))
            w = self._window()
            try:
                w.load_bytes(rich_demo_rtf(), "rich.rtf")
                self.assertTrue(w.wait_for_parse(10000))
                gui_path = os.path.join(td, "gui.json")
                self.assertTrue(w.export_json_to(gui_path))
                with open(gui_path, encoding="utf-8") as fh:
                    gui_obj = json.load(fh)
                # Table rows stay record-isolated (11 frames); the insight export
                # (like CLI --json) decodes the whole capture payload (12 events).
                self.assertEqual(len(w.rows), 11)
                self.assertEqual(len(gui_obj["events"]), 12)
                self.assertEqual(gui_obj, cli_obj)
                self.assertEqual(w.summary_text, render_bulk_brief(w.report))
                self.assertIn("10/11 帧完整通过", w.summary_text)
            finally:
                self._close(w)

    def test_summary_export_uses_render_bulk_brief(self):
        with tempfile.TemporaryDirectory() as td:
            w = self._window()
            try:
                w.load_bytes(rich_demo_rtf(), "合成示例.rtf")
                self.assertTrue(w.wait_for_parse(10000))
                path = os.path.join(td, "摘要.txt")
                self.assertTrue(w.export_summary_to(path))
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                self.assertEqual(text, render_bulk_brief(w.report))
                self.assertEqual(text, w.summary_text)
                self.assertIn(f"V{VERSION}", text)
                self.assertIn("核对摘要", text)
                w.copy_summary()
                self.assertEqual(QApplication.clipboard().text(), text)
            finally:
                self._close(w)

    def test_export_requires_loaded_report(self):
        with tempfile.TemporaryDirectory() as td:
            json_path = os.path.join(td, "x.json")
            sum_path = os.path.join(td, "x.txt")
            w = self._window()
            try:
                self.assertFalse(w.export_json_to(json_path))
                self.assertFalse(w.export_summary_to(sum_path))
                self.assertFalse(os.path.exists(json_path))
                self.assertFalse(os.path.exists(sum_path))
                w.load_bytes(b"2026-12-26 INFO nothing here\n", "无关数据.txt")
                self.assertTrue(w.wait_for_parse(10000))
                self.assertEqual(w.state, "no_frames")
                self.assertFalse(w.export_json_to(json_path))
                self.assertFalse(w.export_summary_to(sum_path))
                self.assertFalse(os.path.exists(json_path))
                self.assertFalse(w.export_button.isEnabled())
            finally:
                self._close(w)

    def test_cli_json_v2_golden_keys_unchanged(self):
        raw = tiny_rtf(synthetic_log()[0].strip())
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "合成示例.rtf"), "wb") as fh:
                fh.write(raw)
            proc = run_cli(["--json", "-f", "合成示例.rtf"], cwd=td)
            self.assertEqual(proc.returncode, 0)
            obj = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(set(obj.keys()), {
                "schema_version", "tool", "context", "headline", "coverage",
                "events", "relations", "findings", "unknowns", "candidates",
                "evidence",
            })
            self.assertTrue({"protocol", "version", "profile", "snapshot", "inputs"}
                            <= set(obj["context"].keys()))
            self.assertTrue({"raw_report", "captures"} <= set(obj["evidence"].keys()))


if __name__ == "__main__":
    unittest.main()
