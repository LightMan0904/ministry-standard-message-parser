import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from msgcheck.gui_dense.app import WorkbenchWindow, create_application
from tests.gui_fixtures import rich_demo_rtf

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CompactUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_application(["test"])

    def setUp(self):
        self.w = WorkbenchWindow(self.app)
        self.w.show()
        self.w.activateWindow()
        QTest.qWaitForWindowActive(self.w, 1000)
        self.raw = rich_demo_rtf()
        self.w.load_bytes(self.raw, "合成示例.rtf")
        self.assertTrue(self.w.wait_for_parse(10000))
        self.app.processEvents()

    def tearDown(self):
        self.w.close()
        QTest.qWait(10)
        self.app.processEvents()

    # -- helpers -----------------------------------------------------------
    def _visible_frames(self):
        return [self.w.proxy.row_at(i).frame_index
                for i in range(self.w.proxy.rowCount())]

    def _overview_index(self, label=None, kind=None):
        model = self.w.overview_model
        for i in range(model.rowCount()):
            row = model.row_at(i)
            if label is not None and row.label == label and (kind is None or row.kind == kind):
                return i
        raise AssertionError(f"overview row not found: {label}")

    def _click_overview(self, index):
        panel = self.w.overview_panel
        rect = panel.row_rect(index)
        self.assertFalse(rect.isEmpty())
        QTest.mouseClick(panel.list_view.viewport(), Qt.MouseButton.LeftButton,
                         pos=rect.center())
        self.app.processEvents()

    def _chip(self, text):
        for button in self.w.summary_bar.chip_buttons:
            if button.chip.text == text:
                return button
        raise AssertionError(f"chip not found: {text}")

    # -- 1 -----------------------------------------------------------------
    def test_title_uses_version_constant_and_columns(self):
        from msgcheck import APP_NAME, VERSION
        w = self.w
        self.assertIn(f"V{VERSION}", w.windowTitle())
        self.assertIn(APP_NAME, w.windowTitle())
        self.assertEqual(w.message_model.columnCount(), 7)
        headers = [w.message_model.headerData(c, Qt.Orientation.Horizontal)
                   for c in range(7)]
        self.assertEqual(headers, ["#", "类型", "方向", "终端", "流水", "状态", "关键读数"])
        self.assertEqual(w.proxy.rowCount(), 11)
        r0 = [w.proxy.data(w.proxy.index(0, c)) for c in range(7)]
        self.assertEqual(r0[0], "#1")
        self.assertEqual(r0[1], "位置信息汇报 0x0200")
        self.assertEqual(r0[2], "终端→平台")
        self.assertEqual(r0[3], "0123…6789")
        self.assertEqual(r0[4], "24")
        self.assertEqual(r0[5], "完整")
        self.assertIn("北纬 12.345678°", r0[6])
        self.assertIn("使用北斗卫星定位", r0[6])
        r1 = [w.proxy.data(w.proxy.index(1, c)) for c in range(7)]
        self.assertEqual(r1[1], "平台通用应答 0x8001")
        self.assertEqual(r1[2], "平台→终端")
        self.assertEqual(r1[4], "99")
        self.assertEqual(r1[6], "应答流水 24 → 0x0200 · 0（成功/确认）")
        self.assertIn("解析", w.status_label.text())
        self.assertIn("ms", w.status_label.text())

    # -- 2 -----------------------------------------------------------------
    def test_four_state_status_and_key_readings_boundaries(self):
        from tests.gui_fixtures import EXPECTED
        w = self.w
        model = w.message_model
        self.assertEqual(model.rowCount(), EXPECTED["frames"])
        mapping = {r.frame_index: (r.status, r.status_text) for r in w.rows}
        self.assertEqual(mapping[1], ("ok", "完整"))
        self.assertEqual(mapping[4], ("attention", "注意"))
        self.assertEqual(mapping[7], ("attention", "注意"))
        self.assertEqual(mapping[9], ("attention", "注意"))
        self.assertEqual(mapping[10], ("structural", "仅结构"))
        self.assertEqual(mapping[11], ("fail", "校验失败"))
        for i in range(model.rowCount()):
            row = model.row_at(i)
            self.assertEqual(model.data(model.index(i, 5)), row.status_text)
            self.assertEqual(model.data(model.index(i, 5), Qt.ItemDataRole.UserRole + 1),
                             row.status)
        r11 = model.row_at(10)
        self.assertTrue(r11.key_line.startswith("未通过完整性："))
        r3 = model.row_at(2)
        self.assertIn("未定位", r3.key_line)
        self.assertIn("坐标仅原值", r3.key_line)
        self.assertNotIn("北纬 0.000000°", r3.key_line)
        self.assertEqual(model.row_at(6).key_line, "仅结构解码，无业务摘要")
        self.assertEqual(model.row_at(9).key_line, "仅结构解码，无业务摘要")
        self.assertEqual(model.row_at(8).key_line, "仅结构解码，无业务摘要")
        self.assertIn("报警：紧急报警", model.row_at(4).key_line)
        self.assertEqual([r.frame_index for r in w.rows if r.unlocated], [3])
        self.assertEqual([r.frame_index for r in w.rows if r.has_alarm], [5])

    # -- 3 -----------------------------------------------------------------
    def test_readings_fields_hex_and_detail_header(self):
        w = self.w
        dp = w.detail_panel
        self.assertEqual(w.selected_frame_index, 1)
        self.assertEqual(dp.header_text,
                         "#1 位置信息汇报 0x0200 · 终端→平台 · DEMO_SEND L1")
        self.assertEqual(dp.tab_texts, {
            "readings": "关键读数",
            "fields": f"字段明细 {len(dp.detail.fields)}",
            "hex": "原始字节 102 B",
        })
        self.assertEqual(len(dp.detail.fields), 35)
        values = [r.value for r in dp.readings_model.rows]
        labels = [r.label for r in dp.readings_model.rows]
        self.assertTrue(any(r.label == "纬度" and r.value == "北纬 12.345678°"
                            for r in dp.readings_model.rows))
        self.assertTrue(any("北纬 12.345678°" in v for v in values))
        self.assertIn("上报时间", labels)
        self.assertIn("已置位报警位", labels)
        f0 = dp.fields_model.rows[0]
        self.assertEqual(f0.name, "消息ID")
        self.assertEqual(dp.fields_model.data(dp.fields_model.index(0, 1)), "0x0200")
        self.assertEqual(dp.fields_model.data(dp.fields_model.index(0, 2)),
                         "线上@0x0001 · 2B")
        decoded = w.report.frames[1].decoded
        dp.set_current_tab("hex")
        self.assertEqual(dp.hex_view.data(), bytes(decoded))
        self.assertEqual(len(dp.hex_view.data()), 100)
        dp.set_hex_mode("raw")
        self.assertEqual(len(dp.hex_view.data()), 102)
        self.assertEqual(dp.hex_view.data(), bytes(w.report.frames[1].raw))
        self.assertTrue(w.select_event(2))
        self.assertIn("#2 平台通用应答 0x8001 · 平台→终端 · DEMO_RECV L",
                      dp.header_text)
        self.assertEqual(dp.tab_texts["readings"], "关键读数")
        self.assertEqual(dp.tab_texts["fields"], "字段明细 8")
        self.assertEqual(dp.tab_texts["hex"], "原始字节 25 B")

    # -- 4 -----------------------------------------------------------------
    def test_unlocated_ack_match_and_structural_boundaries(self):
        w = self.w
        dp = w.detail_panel
        self.assertTrue(w.select_event(3))
        rows = dp.readings_model.rows
        pos = next(r for r in rows if r.label == "定位")
        self.assertEqual(pos.value, "未定位")
        self.assertTrue(pos.warning)
        self.assertNotIn("北纬 0.0", w.rows[2].key_line)
        self.assertNotIn("北纬 0.0", dp.header_text)
        self.assertTrue(any(r.label == "纬度" and r.value == "北纬 0.000000°" for r in rows))
        self.assertTrue(any(r.label == "经度" and r.value == "东经 0.000000°" for r in rows))

        self.assertTrue(w.select_event(4))
        rows = dp.readings_model.rows
        self.assertEqual(rows[0].kind, "relation")
        self.assertIn("#4", rows[0].value)
        self.assertIn("#3", rows[0].value)
        self.assertIn("仅证明协议字段指向请求", rows[0].qualifier)
        dp.set_current_tab("readings")
        self.assertTrue(dp.select_reading_row(0))
        self.assertIn("仅证明协议字段指向请求", w.status_label.text())

        self.assertTrue(w.select_event(7))
        rows = dp.readings_model.rows
        self.assertEqual(rows[0].label, "业务摘要")
        self.assertIn("仅结构解码", rows[0].value)
        self.assertGreater(dp.fields_model.rowCount(), 0)

        self.assertTrue(w.select_event(11))
        rows = dp.readings_model.rows
        self.assertGreaterEqual(len(rows), 1)
        self.assertTrue(all(r.kind == "integrity" for r in rows))
        self.assertFalse(any(r.kind == "item" for r in rows))
        self.assertIn("仅结构", dp.tab_texts["readings"])
        self.assertEqual(len(w.report.frames[11].raw), 48)
        self.assertEqual(dp.tab_texts["hex"], "原始字节 48 B")
        self.assertGreater(len(dp.hex_view.data()), 0)

    # -- 5 -----------------------------------------------------------------
    def test_overview_groups_counts_and_toggle_filter(self):
        from msgcheck import presentation
        w = self.w
        self.assertTrue(w.overview_panel.isVisible())
        model = w.overview_model
        entries = {}
        for i in range(model.rowCount()):
            row = model.row_at(i)
            if row.kind != "title":
                entries.setdefault(row.label, row.count)
        self.assertEqual(entries["全部消息"], 11)
        self.assertEqual(entries["位置信息汇报"], 3)
        self.assertEqual(entries["平台通用应答"], 3)
        self.assertEqual(entries["校验失败"], 1)
        self.assertEqual(entries["需注意帧"], 4)
        self.assertEqual(entries["仅结构解码"], 1)
        self.assertEqual(entries["完整通过"], 5)
        self.assertEqual(entries["已匹配应答"], 4)
        self.assertEqual(entries["未匹配应答"], 0)
        self.assertEqual(entries["位置汇报"], 3)
        self.assertEqual(entries["未定位"], 1)
        self.assertEqual(entries["活动报警位"], 1)
        unknown_labels = [model.row_at(i).label for i in range(model.rowCount())
                          if model.row_at(i).kind in ("filter", "more")
                          and model.row_at(i).filter_key
                          and model.row_at(i).filter_key.startswith("unknown:")]
        self.assertEqual(len(unknown_labels), 5)
        self.assertIn("保留 0x14", unknown_labels)
        self.assertIn("厂商 0xEA", unknown_labels)
        self.assertEqual(model.row_at(model.rowCount() - 1).label, "… 其余 4 类")
        footer = w.overview_panel.footer_label.text()
        self.assertIn("非协议数据记录 0 条 · 内部日志 2 条", footer)
        self.assertIn("未识别/未提取 1 条", footer)

        attention = self._overview_index("需注意帧")
        self._click_overview(attention)
        self.assertEqual(w.proxy.rowCount(), 4)
        self.assertEqual(w.filter_bar.tag_texts(), ["需注意帧"])
        self.assertEqual(w.count_note, "显示 4 / 11 条")
        self.assertEqual(w.filter_key, "status:attention")
        self.assertEqual(w.selected_frame_index, 4)
        self.assertIn("筛选：需注意帧 · 命中 4 条", w.status_label.text())
        attention = self._overview_index("需注意帧")
        self._click_overview(attention)
        self.assertIsNone(w.filter_key)
        self.assertEqual(w.proxy.rowCount(), 11)
        self._click_overview(self._overview_index("需注意帧"))
        self.assertEqual(w.proxy.rowCount(), 4)
        self._click_overview(self._overview_index("全部消息"))
        self.assertEqual(w.proxy.rowCount(), 11)
        self.assertIsNone(w.filter_key)

        self._click_overview(self._overview_index("… 其余 4 类"))
        self.assertIsNone(w.filter_key)
        rows = [model.row_at(i) for i in range(model.rowCount())]
        self.assertFalse(any(r.kind == "more" for r in rows))
        unknown_count = len([r for r in rows if r.kind == "filter" and r.filter_key
                             and r.filter_key.startswith("unknown:")])
        self.assertEqual(unknown_count, 9)
        self._click_overview(self._overview_index("保留 0x14"))
        self.assertEqual(w.filter_key, "unknown:extension.reserved:0x14")
        self.assertEqual(self._visible_frames(), [1, 5])
        self.assertEqual(w.filter_bar.tag_texts(), ["待解释：保留 0x14"])
        w.clear_criteria()

        # Sorting (all 7 columns, ascending and descending).
        status_rank = presentation.STATUS_RANK

        def key_for(col, r):
            if col == 0:
                return (r.frame_index,)
            if col == 1:
                return (r.label, r.frame_index)
            if col == 2:
                return (r.direction_text, r.frame_index)
            if col == 3:
                return (r.terminal_display, r.frame_index)
            if col == 4:
                if r.header_serial is not None:
                    return (0, r.header_serial, r.frame_index)
                return (1, r.frame_index, r.frame_index)
            if col == 5:
                return (status_rank[r.status], r.frame_index)
            return (r.key_line, r.frame_index)

        all_rows = list(w.rows)
        for col in (1, 4, 5, 2, 3, 0, 6):
            w.message_view.sortByColumn(col, Qt.SortOrder.AscendingOrder)
            expected = [r.frame_index for r in sorted(all_rows, key=lambda r: key_for(col, r))]
            self.assertEqual(self._visible_frames(), expected, f"col {col} asc")
            w.message_view.sortByColumn(col, Qt.SortOrder.DescendingOrder)
            expected_desc = [r.frame_index for r in
                             sorted(all_rows, key=lambda r: key_for(col, r), reverse=True)]
            self.assertEqual(self._visible_frames(), expected_desc, f"col {col} desc")
        w.message_view.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        header = w.message_view.horizontalHeader()
        self.assertEqual(header.sortIndicatorSection(), 0)
        self.assertEqual(header.sortIndicatorOrder(), Qt.SortOrder.AscendingOrder)
        w.set_filter("status:attention")
        w.message_view.sortByColumn(5, Qt.SortOrder.AscendingOrder)
        self.assertEqual(w.proxy.rowCount(), 4)
        self.assertEqual(self._visible_frames()[0], 4)

    # -- 6 -----------------------------------------------------------------
    def test_summary_bar_chips_and_tone(self):
        w = self.w
        self.assertEqual(w.summary_bar.tone, "danger")
        self.assertEqual(
            w.summary_headline,
            "10/11 帧完整通过；1 项确定错误；4 组应答匹配；未定位 1/3；待解释 9 类；6 项注意。")
        self.assertEqual([b.chip.text for b in w.summary_bar.chip_buttons],
                         ["完整 10/11", "错误 1", "注意 6", "匹配 4", "未定位 1/3", "待解释 9 类"])

        chip = self._chip("注意 6")
        QTest.mouseClick(chip, Qt.MouseButton.LeftButton)
        self.app.processEvents()
        self.assertEqual(w.filter_key, "finding:attention")
        self.assertEqual(self._visible_frames(), [4, 5, 7, 9])
        self.assertEqual(w.selected_frame_index, 4)
        active = [b.chip.active for b in w.summary_bar.chip_buttons]
        self.assertEqual(active, [False, False, True, False, False, False])
        self.assertEqual(w.filter_bar.tag_texts(), ["注意发现项"])
        QTest.mouseClick(self._chip("注意 6"), Qt.MouseButton.LeftButton)
        self.app.processEvents()
        self.assertIsNone(w.filter_key)
        self.assertEqual(w.proxy.rowCount(), 11)

        cases = [
            ("未定位 1/3", [3], "unlocated"),
            ("匹配 4", [2, 4, 6, 8], "matched"),
            ("完整 10/11", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], "integrity:pass"),
            ("待解释 9 类", [1, 5, 7, 9, 10], "unknown"),
            ("错误 1", [11], "finding:error"),
        ]
        for text, expected, key in cases:
            QTest.mouseClick(self._chip(text), Qt.MouseButton.LeftButton)
            self.app.processEvents()
            self.assertEqual(w.filter_key, key, text)
            self.assertEqual(self._visible_frames(), expected, text)
            self.assertEqual(w.selected_frame_index, expected[0], text)
            QTest.mouseClick(self._chip(text), Qt.MouseButton.LeftButton)
            self.app.processEvents()
            self.assertIsNone(w.filter_key, text)
            self.assertEqual(w.proxy.rowCount(), 11, text)

        other = WorkbenchWindow(self.app)
        try:
            other.show()
            other.load_bytes(b"2026-12-26 INFO nothing here\n", "无关数据.txt")
            self.assertTrue(other.wait_for_parse(10000))
            self.assertEqual(other.summary_bar.tone, "warn")
            chips = other.summary_bar.chip_buttons
            self.assertEqual([b.chip.text for b in chips],
                             ["帧 0", "非协议 1", "内部日志 0"])
            self.assertTrue(all(not b.isEnabled() for b in chips))
        finally:
            other.close()

    # -- 7 -----------------------------------------------------------------
    def test_search_prefix_and_overlay(self):
        w = self.w
        w.search_edit.clear()
        QTest.keyClicks(w.search_edit, "0x0200")
        QTest.qWait(200)
        self.assertEqual(w.proxy.rowCount(), 7)
        self.assertEqual(w.filter_bar.tag_texts(), ["搜索：0x0200"])
        self.assertEqual(w.count_note, "显示 7 / 11 条")
        self.assertIn("搜索：0x0200 · 命中 7 条", w.status_label.text())

        cases = [
            ("状态:错误", [11]),
            ("类型:位置信息汇报", [1, 3, 5]),
            ("流水:24", [1]),
            ("终端:0123", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]),
            ("类型:位置 状态:完整", [1, 3]),
            ("状态:注意", [4, 5, 7, 9]),
            ("状态:未定位", [3]),
            ("状态:报警", [5]),
            ("状态:仅结构", [10]),
            ("ID:0x0200", [1, 3, 5, 11]),
        ]
        for text, expected in cases:
            w.set_search_text(text)
            self.assertEqual(self._visible_frames(), expected, text)
            self.assertEqual(w.filter_bar.count_text(), f"显示 {len(expected)} / 11 条", text)

        w.set_search_text("状态:不存在")
        self.assertEqual(w.proxy.rowCount(), 0)
        self.assertIsNone(w.detail_panel.detail)
        self.assertIn("命中 0 条", w.status_label.text())

        # Search + sidebar filter overlay.
        w.clear_criteria()
        w.set_filter("status:attention")
        w.set_search_text("0x0200")
        self.assertEqual(self._visible_frames(), [4, 5])
        self.assertEqual(w.filter_bar.tag_texts(), ["需注意帧", "搜索：0x0200"])
        search_tag = w.filter_bar.tags[1]
        QTest.mouseClick(search_tag.close_button, Qt.MouseButton.LeftButton)
        self.app.processEvents()
        self.assertEqual(self._visible_frames(), [4, 5, 7, 9])
        self.assertEqual(w.filter_bar.tag_texts(), ["需注意帧"])
        filter_tag = w.filter_bar.tags[0]
        QTest.mouseClick(filter_tag.close_button, Qt.MouseButton.LeftButton)
        self.app.processEvents()
        self.assertEqual(w.proxy.rowCount(), 11)
        self.assertEqual(w.filter_bar.tag_texts(), [])
        self.assertIsNone(w.filter_key)

        # Debounce.
        w.search_edit.clear()
        w.clear_criteria()
        QTest.keyClicks(w.search_edit, "0x0200")
        QTest.qWait(30)
        self.assertEqual(w.proxy.rowCount(), 11)
        QTest.qWait(180)
        self.assertEqual(w.proxy.rowCount(), 7)
        w.search_edit.clear()
        w.apply_search_now()
        self.assertEqual(w.proxy.rowCount(), 11)
        QTest.keyClicks(w.search_edit, "0x0200")
        QTest.keyClick(w.search_edit, Qt.Key.Key_Return)
        self.assertEqual(w.proxy.rowCount(), 7)

    # -- 8 -----------------------------------------------------------------
    def test_keyboard_shortcuts(self):
        import unittest.mock as mock
        w = self.w
        # Ctrl+F focuses search.
        QTest.keyClick(w, Qt.Key.Key_F, Qt.KeyboardModifier.ControlModifier)
        self.app.processEvents()
        self.assertTrue(w.search_edit.hasFocus())
        # Esc clears filter + search.
        w.set_filter("status:attention")
        w.set_search_text("0x0200")
        self.assertEqual(w.proxy.rowCount(), 2)
        QTest.keyClick(w, Qt.Key.Key_Escape)
        self.app.processEvents()
        self.assertIsNone(w.filter_key)
        self.assertTrue(w.query.is_empty)
        self.assertEqual(w.search_edit.text(), "")
        self.assertEqual(w.proxy.rowCount(), 11)
        QTest.keyClick(w, Qt.Key.Key_Escape)
        self.app.processEvents()
        self.assertEqual(w.proxy.rowCount(), 11)
        w.show_paste()
        self.assertTrue(w.paste_panel.isVisible())
        QTest.keyClick(w, Qt.Key.Key_Escape)
        self.app.processEvents()
        self.assertFalse(w.paste_panel.isVisible())

        # Ctrl+V shows paste panel and keeps it open.
        QTest.keyClick(w, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.app.processEvents()
        self.assertTrue(w.paste_panel.isVisible())
        self.assertTrue(w.paste_edit.hasFocus())
        QTest.keyClick(w, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.app.processEvents()
        self.assertTrue(w.paste_panel.isVisible())
        self.assertTrue(w.paste_edit.hasFocus())
        QApplication.clipboard().setText("PASTED TEXT")
        w.paste_edit.clear()
        QTest.keyClick(w.paste_edit, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.app.processEvents()
        self.assertTrue(w.paste_panel.isVisible())
        self.assertEqual(w.paste_edit.toPlainText(), "PASTED TEXT")
        w.hide_paste()

        # Ctrl+O opens dialog.
        with mock.patch("msgcheck.gui_dense.window.QFileDialog.getOpenFileName",
                        return_value=("", "")) as patched:
            QTest.keyClick(w, Qt.Key.Key_O, Qt.KeyboardModifier.ControlModifier)
            self.app.processEvents()
            self.assertEqual(patched.call_count, 1)

        # F8 / Shift+F8 step through visible issues.
        w.select_event(1)
        issues = [r.frame_index for r in w.rows if r.status in ("fail", "attention")]
        self.assertTrue(issues)
        expected = issues[1:] + issues[:1] if len(issues) > 1 else issues
        pos = issues.index(1) if 1 in issues else -1
        for _ in range(len(issues)):
            pos = (pos + 1) % len(issues)
            QTest.keyClick(w, Qt.Key.Key_F8)
            self.app.processEvents()
            self.assertEqual(w.selected_frame_index, issues[pos])
            self.assertIn("已跳转异常帧", w.status_label.text())
        QTest.keyClick(w, Qt.Key.Key_F8, Qt.KeyboardModifier.ShiftModifier)
        self.app.processEvents()
        pos = (pos - 1) % len(issues)
        self.assertEqual(w.selected_frame_index, issues[pos])

        w.set_filter("status:ok")
        QTest.keyClick(w, Qt.Key.Key_F8)
        self.app.processEvents()
        self.assertEqual(w.selected_frame_index, 1)
        self.assertIn("当前列表没有异常帧", w.status_label.text())
        w.clear_criteria()

        # Ctrl+C copies key readings, but defers to selected text in editors.
        w.select_event(5)
        QTest.keyClick(w, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
        self.app.processEvents()
        self.assertEqual(QApplication.clipboard().text(), w.rows[4].key_line)
        self.assertIn("已复制关键读数", w.status_label.text())
        w.show_paste()
        w.paste_edit.setPlainText("SELECT ME")
        w.paste_edit.setFocus()
        w.paste_edit.selectAll()
        self.app.processEvents()
        QTest.keyClick(w.paste_edit, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
        self.app.processEvents()
        self.assertEqual(QApplication.clipboard().text(), "SELECT ME")
        w.hide_paste()

        # Ctrl+Enter in the paste editor parses and closes the panel.
        from tests.test_insight import synthetic_log
        w.show_paste()
        w.paste_edit.setPlainText(synthetic_log()[0])
        QTest.keyClick(w.paste_edit, Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
        self.assertTrue(w.wait_for_parse(10000))
        self.assertEqual(w.proxy.rowCount(), 2)
        self.assertFalse(w.paste_panel.isVisible())

    # -- 9 -----------------------------------------------------------------
    def test_drag_drop_overlay_and_open(self):
        import tempfile
        from PySide6.QtCore import QMimeData, QPoint, QPointF, QUrl
        from PySide6.QtGui import QDragEnterEvent, QDragLeaveEvent, QDropEvent
        from tests.test_insight import synthetic_log
        from tests.test_rtf_bulk import tiny_rtf
        w = self.w
        with tempfile.TemporaryDirectory() as td:
            rtf = os.path.join(td, "拖放.rtf")
            with open(rtf, "wb") as fh:
                fh.write(tiny_rtf(synthetic_log()[0].strip()))
            bad = os.path.join(td, "bad.bin")
            with open(bad, "wb") as fh:
                fh.write(b"not a log")
            mime = QMimeData()
            mime.setUrls([QUrl.fromLocalFile(rtf)])
            enter = QDragEnterEvent(QPoint(20, 20), Qt.DropAction.CopyAction, mime,
                                    Qt.MouseButton.LeftButton,
                                    Qt.KeyboardModifier.NoModifier)
            QApplication.sendEvent(w, enter)
            self.assertTrue(enter.isAccepted())
            self.assertTrue(w.drop_overlay.isVisible())
            big, small = w.drop_overlay.current_text()
            self.assertEqual(big, "松开以核对日志")
            self.assertIn("拖放.rtf", small)
            self.assertIn("只读，不修改原文件", small)
            QApplication.sendEvent(w, QDragLeaveEvent())
            self.assertFalse(w.drop_overlay.isVisible())

            enter = QDragEnterEvent(QPoint(20, 20), Qt.DropAction.CopyAction, mime,
                                    Qt.MouseButton.LeftButton,
                                    Qt.KeyboardModifier.NoModifier)
            QApplication.sendEvent(w, enter)
            self.assertTrue(w.drop_overlay.isVisible())
            drop = QDropEvent(QPointF(20, 20), Qt.DropAction.CopyAction, mime,
                              Qt.MouseButton.LeftButton,
                              Qt.KeyboardModifier.NoModifier)
            QApplication.sendEvent(w, drop)
            self.assertFalse(w.drop_overlay.isVisible())
            self.assertTrue(w.wait_for_parse(10000))
            self.assertEqual(w.proxy.rowCount(), 2)
            self.assertIn("拖放.rtf", w.file_chip_text)
            self.assertEqual(w.capture.source_name, "拖放.rtf")

            bad_mime = QMimeData()
            bad_mime.setUrls([QUrl.fromLocalFile(bad)])
            enter = QDragEnterEvent(QPoint(20, 20), Qt.DropAction.CopyAction, bad_mime,
                                    Qt.MouseButton.LeftButton,
                                    Qt.KeyboardModifier.NoModifier)
            QApplication.sendEvent(w, enter)
            self.assertFalse(enter.isAccepted())
            self.assertFalse(w.drop_overlay.isVisible())
            drop = QDropEvent(QPointF(20, 20), Qt.DropAction.CopyAction, bad_mime,
                              Qt.MouseButton.LeftButton,
                              Qt.KeyboardModifier.NoModifier)
            QApplication.sendEvent(w, drop)
            self.assertEqual(w.proxy.rowCount(), 2)

    # -- 10 ----------------------------------------------------------------
    def test_context_menu_and_actions(self):
        from msgcheck.presentation import spaced_hex_bytes
        w = self.w
        menu = w.create_row_menu(5, 6)
        actions = [a for a in menu.actions() if not a.isSeparator()]
        self.assertEqual([a.text() for a in actions], [
            "复制单元格（关键读数）", "复制整行（制表符分隔）",
            "复制原始字节（十六进制）", "查看该帧字段明细", "查看该帧原始字节",
            "仅显示该消息类型", "定位字段匹配 / 关联帧",
        ])
        self.assertTrue(all(a.isEnabled() for a in actions))
        actions[0].trigger()
        self.assertEqual(QApplication.clipboard().text(), w.rows[4].key_line)
        actions[1].trigger()
        parts = QApplication.clipboard().text().split("\t")
        self.assertEqual(len(parts), 7)
        self.assertEqual(parts[0], "#5")
        self.assertEqual(parts[1], "位置信息汇报 0x0200")
        self.assertEqual(parts[2], "终端→平台")
        self.assertEqual(parts[3], "01234567890123456789")
        self.assertEqual(parts[4], "26")
        self.assertEqual(parts[5], "注意")
        self.assertEqual(parts[6], w.rows[4].key_line)
        actions[2].trigger()
        self.assertEqual(QApplication.clipboard().text(),
                         spaced_hex_bytes(w.report.frames[5].raw))
        actions[3].trigger()
        self.assertEqual(w.detail_panel.current_tab(), "fields")
        actions[4].trigger()
        self.assertEqual(w.detail_panel.current_tab(), "hex")
        actions[5].trigger()
        self.assertEqual(w.filter_key, "type:位置信息汇报")
        self.assertEqual(w.proxy.rowCount(), 3)
        w.clear_criteria()

        m4 = [a for a in w.create_row_menu(4, 6).actions() if not a.isSeparator()]
        m4[6].trigger()
        self.assertEqual(w.selected_frame_index, 3)
        self.assertIn("字段匹配：#4 → #3", w.status_label.text())
        m1 = [a for a in w.create_row_menu(1, 6).actions() if not a.isSeparator()]
        m1[6].trigger()
        self.assertEqual(w.selected_frame_index, 2)
        m10 = [a for a in w.create_row_menu(10, 6).actions() if not a.isSeparator()]
        self.assertFalse(m10[6].isEnabled())
        self.assertIn("没有字段匹配关联", m10[6].toolTip())

        first = [a for a in w.create_row_menu(1, 0).actions() if not a.isSeparator()]
        self.assertEqual(first[0].text(), "复制单元格（#）")

    # -- 11 ----------------------------------------------------------------
    def test_copy_summary_and_export_actions(self):
        import json
        import tempfile
        import unittest.mock as mock
        from msgcheck import VERSION
        from msgcheck.insight.bulk import render_bulk_brief
        w = self.w
        w.copy_summary_button.click()
        self.app.processEvents()
        clip = QApplication.clipboard().text()
        self.assertEqual(clip, w.summary_text)
        self.assertEqual(clip, render_bulk_brief(w.report))
        self.assertIn(f"V{VERSION}", clip)
        self.assertIn("核对摘要", clip)
        self.assertNotIn("原始线上字节", clip)
        self.assertLess(len(clip), 2000)
        self.assertIn("已复制摘要", w.status_label.text())

        with tempfile.TemporaryDirectory() as td:
            jp = os.path.join(td, "out.json")
            self.assertTrue(w.export_json_to(jp))
            with open(jp, "rb") as fh:
                raw_bytes = fh.read()
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"))
            self.assertTrue(raw_bytes.endswith(b"\n"))
            obj = json.loads(raw_bytes.decode("utf-8"))
            self.assertEqual(obj["schema_version"], 2)
            self.assertEqual(obj["tool"]["version"], VERSION)
            self.assertEqual(len(obj["events"]), 12)
            self.assertEqual(obj["headline"], w.insight.headline)

            sp = os.path.join(td, "s.txt")
            self.assertTrue(w.export_summary_to(sp))
            with open(sp, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), w.summary_text)

            jp2 = os.path.join(td, "menu.json")
            with mock.patch("msgcheck.gui_dense.window.QFileDialog.getSaveFileName",
                            side_effect=[("", ""), (jp2, "")]):
                w.export_json_action.trigger()
                self.assertFalse(os.path.exists(jp2))
                w.export_json_action.trigger()
            self.assertTrue(os.path.exists(jp2))
            sp2 = os.path.join(td, "menu.txt")
            with mock.patch("msgcheck.gui_dense.window.QFileDialog.getSaveFileName",
                            return_value=(sp2, "")):
                w.export_summary_action.trigger()
            self.assertTrue(os.path.exists(sp2))

            # Write failure (target is an existing directory).
            self.assertFalse(w.export_json_to(td))
            self.assertIn("无法写入文件", w.error_message)
            self.assertEqual(w.banner_bar.kind, "danger")
            self.assertTrue(w.banner_bar.isVisible())

    # -- 12 ----------------------------------------------------------------
    def test_empty_welcome_paste_and_no_frames(self):
        from PySide6.QtWidgets import QLabel
        from tests.test_insight import synthetic_log
        # Welcome state on a fresh window.
        fresh = WorkbenchWindow(self.app)
        try:
            fresh.show()
            self.app.processEvents()
            self.assertEqual(fresh.state, "welcome")
            self.assertTrue(fresh.welcome_view.isVisible())
            self.assertFalse(fresh.work_page.isVisible())
            self.assertIn("把日志拖到这里", fresh.welcome_view.drop_zone.main_label.text())
            text = fresh.welcome_view.plain_text()
            for needle in ("Ctrl", "F8", "Esc", "帧完整 / 校验通过 ≠ 业务成功"):
                self.assertIn(needle, text)
            self.assertFalse(fresh.copy_summary_button.isEnabled())
            self.assertFalse(fresh.export_button.isEnabled())

            fresh.toggle_paste()
            self.assertTrue(fresh.paste_panel.isVisible())
            self.assertTrue(fresh.paste_edit.hasFocus())
            fresh.paste_edit.setPlainText(synthetic_log()[0])
            fresh.validate_paste_button.click()
            self.assertTrue(fresh.wait_for_parse(10000))
            self.assertEqual(fresh.proxy.rowCount(), 2)
            self.assertFalse(fresh.paste_panel.isVisible())
            self.assertIn("粘贴日志", fresh.file_chip_text)
            self.assertEqual(fresh.recent, [])
            self.assertEqual(fresh.welcome_view.recent_entries(), [])

            # No frames: garbage input.
            fresh.load_bytes(b"2026-12-26 INFO nothing here\n", "无关数据.txt")
            self.assertTrue(fresh.wait_for_parse(10000))
            self.assertEqual(fresh.state, "no_frames")
            self.assertEqual(fresh.proxy.rowCount(), 0)
            self.assertTrue(fresh.banner_bar.isVisible())
            self.assertEqual(fresh.banner_bar.kind, "info")
            self.assertEqual(fresh.banner_bar.title_text, "未识别到协议帧")
            self.assertIn("未按协议帧解码", fresh.banner_bar.detail_text)
            self.assertTrue(fresh.overview_panel.empty_label.isVisible())
            self.assertIn("没有可汇总的帧", fresh.overview_panel.empty_label.text())
            self.assertIsNone(fresh.detail_panel.detail)
            self.assertEqual(fresh.summary_bar.tone, "warn")
            self.assertEqual([b.chip.text for b in fresh.summary_bar.chip_buttons],
                             ["帧 0", "非协议 1", "内部日志 0"])
            self.assertFalse(fresh.copy_summary_button.isEnabled())
            self.assertFalse(fresh.export_button.isEnabled())
            self.assertIn("未识别到协议帧 · 退出码 2 · 无硬错不伪造通过",
                          fresh.status_label.text())
            QTest.mouseClick(fresh.banner_bar.action_button,
                             Qt.MouseButton.LeftButton)
            self.app.processEvents()
            self.assertIn("没有从输入中识别出十六进制字节",
                          fresh.banner_bar.detail_text)
            self.assertEqual(fresh.banner_bar.action_button.text(), "收起输入提示")

            # Text/Hand records without frames.
            fresh.load_bytes(("DEMO 10:00:00 Text  ABC.Len=2,Addr=0x1,Data=\n"
                              "DEMO 10:00:00 Text  7E0102\n"
                              "DEMO 10:00:00 Hand  X\n").encode("utf-8"), "g.txt")
            self.assertTrue(fresh.wait_for_parse(10000))
            self.assertEqual(fresh.state, "no_frames")
            self.assertIn("共读取 1 条 Text 记录与 1 条 Hand 内部日志",
                          fresh.banner_bar.detail_text)

            # Empty text does not start a parse.
            state_before = fresh.state
            self.assertEqual(fresh.analyze_text("   "), 0)
            self.assertEqual(fresh.state, state_before)
            self.assertEqual(fresh.banner_bar.kind, "danger")
            self.assertEqual(fresh.banner_bar.detail_text,
                             "输入为空：请粘贴十六进制或串口日志文本。")

            # close_file exact side effects.
            fresh.load_bytes(synthetic_log()[0].encode("utf-8"), "合成示例.rtf")
            self.assertTrue(fresh.wait_for_parse(10000))
            fresh.set_filter("status:ok")
            fresh.set_search_text("0x0200")
            fresh.close_file()
            self.assertEqual(fresh.state, "welcome")
            self.assertIsNone(fresh.report)
            self.assertIsNone(fresh.insight)
            self.assertEqual(fresh.rows, ())
            self.assertIsNone(fresh.selected_frame_index)
            self.assertIsNone(fresh.filter_key)
            self.assertTrue(fresh.query.is_empty)
            self.assertEqual(fresh.search_edit.text(), "")
            self.assertFalse(fresh.banner_bar.isVisible())
            self.assertFalse(fresh.copy_summary_button.isEnabled())
            self.assertFalse(fresh.export_button.isEnabled())
            self.assertFalse(fresh.topbar.file_chip.isVisible())
            self.assertIn("就绪", fresh.status_label.text())
        finally:
            fresh.close()

    # -- 13 ----------------------------------------------------------------
    def test_sidebar_collapse_detail_splitter_clamp_and_visibility(self):
        w = self.w
        self.app.processEvents()
        self.assertAlmostEqual(w.detail_splitter.detail_height(), 252, delta=2)
        w.detail_splitter.set_detail_height(100)
        self.assertEqual(w.detail_splitter.detail_height(), 120)
        w.detail_splitter.set_detail_height(1000)
        max_h = w.detail_splitter.max_detail_height()
        self.assertLessEqual(max_h, int(860 * 0.45))
        self.assertLessEqual(w.detail_splitter.detail_height(), max_h)
        self.assertGreaterEqual(w.detail_splitter.detail_height(), max_h - 2)
        w.detail_splitter.moveSplitter(0, 1)
        self.assertLessEqual(w.detail_splitter.detail_height(), max_h)

        w.set_detail_visible(False)
        self.assertFalse(w.detail_panel.isVisible())
        self.assertEqual(w.summary_bar.link_button.text(), "展开明细")
        w.set_detail_visible(True)
        self.assertTrue(w.detail_panel.isVisible())
        self.assertEqual(w.summary_bar.link_button.text(), "收起明细")

        w.set_sidebar_collapsed(True)
        self.assertTrue(w.overview_panel.collapsed)
        self.assertLessEqual(w.overview_panel.width(), 40)
        self.assertTrue(w.overview_panel.rail.isVisible())
        self.assertIn("侧栏已折叠 · 主表获得更多横向空间", w.status_label.text())
        self.assertTrue(w.sidebar_collapsed)
        w.overview_panel.collapse_button.click()
        self.app.processEvents()
        self.assertAlmostEqual(w.overview_panel.width(), 264, delta=2)
        self.assertFalse(w.sidebar_collapsed)
        self.assertFalse(w.overview_panel.collapsed)
        rect = w.overview_panel.row_rect(self._overview_index("需注意帧"))
        self.assertFalse(rect.isEmpty())
        self._click_overview(self._overview_index("需注意帧"))
        self.assertEqual(w.proxy.rowCount(), 4)

    # -- 14 ----------------------------------------------------------------
    def test_three_page_linkage(self):
        import dataclasses
        from msgcheck.capture import capture_from_text
        from msgcheck.insight.bulk import analyze_capture
        from msgcheck.presentation import (
            BYTE_DELIMITER_NOTE, ReadingRow, build_byte_maps, build_event_detail,
            find_field_for_span, primary_span_to_raw_span,
            raw_span_to_primary_span,
        )
        from tests.builders import frame808
        w = self.w
        dp = w.detail_panel

        # Frame 1: reading -> field -> hex.
        dp.set_current_tab("readings")
        rows = dp.readings_model.rows
        lat_idx = next(i for i, r in enumerate(rows) if r.label == "纬度")
        self.assertTrue(dp.select_reading_row(lat_idx))
        self.assertEqual(dp.current_tab(), "fields")
        fields = dp.detail.fields
        expected_field = find_field_for_span(fields, (25, 29))
        self.assertEqual(dp.picked_field_index, expected_field)
        self.assertEqual(fields[expected_field].name, "纬度")
        self.assertEqual(dp.hex_view.highlight_span(), (25, 29))
        note = dp.hex_note
        for needle in ("纬度", "去转义后字节 [25,29)", "00 BC 61 4E",
                       "北纬 12.345678°", "点击任意字节可反查所属字段", "字段 #13"):
            self.assertIn(needle, note)
        self.assertIn("已定位字段：纬度", w.status_label.text())
        self.assertIn("[25,29)", w.status_label.text())

        # Non-#1 frames: refs carry local frame index 1, still resolved by span.
        self.assertTrue(w.select_event(3))
        dp.set_current_tab("readings")
        rows = dp.readings_model.rows
        pos_idx = next(i for i, r in enumerate(rows) if r.label == "定位")
        self.assertEqual(rows[pos_idx].decoded_span, (21, 25))
        self.assertTrue(dp.select_reading_row(pos_idx))
        self.assertEqual(dp.current_tab(), "fields")
        st_idx = dp.picked_field_index
        self.assertEqual(dp.detail.fields[st_idx].name, "状态")
        self.assertEqual(dp.detail.fields[st_idx].decoded_span, (21, 25))
        self.assertEqual(dp.hex_view.highlight_span(), (21, 25))
        self.assertIn("字段 #7", dp.hex_note)

        self.assertTrue(w.select_event(4))
        dp.set_current_tab("readings")
        self.assertEqual(dp.readings_model.rows[0].kind, "relation")
        note_before = dp.hex_note
        picked_before = dp.picked_field_index
        highlight_before = dp.hex_view.highlight_span()
        self.assertTrue(dp.select_reading_row(0))
        self.assertEqual(dp.hex_note, note_before)
        self.assertEqual(dp.picked_field_index, picked_before)
        self.assertEqual(dp.hex_view.highlight_span(), highlight_before)

        self.assertTrue(w.select_event(5))
        rows = dp.readings_model.rows
        lat5 = next(i for i, r in enumerate(rows) if r.label == "纬度")
        dp.select_reading_row(lat5)
        self.assertEqual(dp.hex_view.highlight_span(), (25, 29))

        for frame_index in (8, 2):
            self.assertTrue(w.select_event(frame_index))
            dp.set_current_tab("readings")
            rows = dp.readings_model.rows
            ac = next(i for i, r in enumerate(rows) if r.label == "应答流水号")
            self.assertEqual(rows[ac].decoded_span, (17, 19))
            dp.select_reading_row(ac)
            self.assertEqual(dp.picked_field_index,
                             find_field_for_span(dp.detail.fields, (17, 19)))
            self.assertEqual(dp.detail.fields[dp.picked_field_index].name, "应答流水号")

        # Field selection drives hex highlight and note.
        self.assertTrue(w.select_event(1))
        fields = dp.detail.fields
        lon_idx = next(i for i, f in enumerate(fields) if f.name == "经度")
        self.assertTrue(dp.select_field_row(lon_idx))
        self.assertEqual(dp.hex_view.highlight_span(), (29, 33))
        self.assertIn("05 E3 0A 78 → 东经 98.765432°", dp.hex_note)
        state_idx = next(i for i, f in enumerate(fields) if f.name == "状态")
        dp.select_field_row(state_idx)
        self.assertEqual(dp.hex_view.highlight_span(), (21, 25))
        self.assertNotIn("→ 已定位", dp.hex_note)
        self.assertNotIn("→ 未定位", dp.hex_note)
        acc_idx = next(i for i, f in enumerate(fields) if f.name == "bit0 ACC")
        dp.select_field_row(acc_idx)
        self.assertIsNone(dp.hex_view.highlight_span())
        self.assertIn("无独立字节区间", dp.hex_note)

        # Hex byte click resolves to field.
        dp.set_current_tab("hex")
        self.app.processEvents()
        hv = dp.hex_view
        QTest.mouseClick(hv.viewport(), Qt.MouseButton.LeftButton,
                         pos=hv.cell_rect(25).center())
        self.app.processEvents()
        self.assertEqual(dp.picked_field_index, 12)
        self.assertEqual(dp.detail.fields[12].name, "纬度")
        self.assertIn("字节 0x0019", dp.hex_note)
        self.assertIn("纬度", dp.hex_note)
        self.assertIn("已定位字段：纬度", w.status_label.text())
        QTest.mouseClick(hv.viewport(), Qt.MouseButton.LeftButton,
                         pos=hv.cell_rect(29).center())
        self.app.processEvents()
        self.assertEqual(dp.detail.fields[dp.picked_field_index].name, "经度")
        QTest.mouseClick(hv.viewport(), Qt.MouseButton.LeftButton,
                         pos=hv.cell_rect(24).center())
        self.app.processEvents()
        self.assertEqual(dp.detail.fields[dp.picked_field_index].name, "状态")
        QTest.mouseClick(hv.viewport(), Qt.MouseButton.LeftButton,
                         pos=hv.cell_rect(0).center())
        self.app.processEvents()
        self.assertEqual(dp.detail.fields[dp.picked_field_index].name, "消息ID")

        # Raw wire view: delimiter + escaped spans.
        self.assertTrue(dp.select_field_row(12))
        self.assertEqual(dp.highlight_primary_span, (25, 29))
        dp.set_hex_mode("raw")
        self.assertEqual(dp.hex_mode(), "raw")
        self.assertEqual(hv.data(), bytes(w.report.frames[1].raw))
        self.assertEqual(len(hv.data()), 102)
        self.assertEqual(hv.highlight_span(), (26, 30))
        QTest.mouseClick(hv.viewport(), Qt.MouseButton.LeftButton,
                         pos=hv.cell_rect(0).center())
        self.app.processEvents()
        self.assertIsNone(dp.picked_field_index)
        self.assertIn("定界符或转义填充字节", dp.hex_note)
        self.assertIn("已取消字段定位", w.status_label.text())
        QTest.mouseClick(hv.viewport(), Qt.MouseButton.LeftButton,
                         pos=hv.cell_rect(26).center())
        self.app.processEvents()
        self.assertEqual(dp.detail.fields[dp.picked_field_index].name, "纬度")
        self.assertEqual(hv.highlight_span(), (26, 30))

        # Escaped frame linkage (7D 01 / 7D 02).
        esc_wire = frame808(0x8300, b"\x01" + b"A\x7eB\x7dC", version="2019")
        cap = capture_from_text(esc_wire.hex(), "esc", 1)
        rep = analyze_capture(cap, protocol="jt808")
        frame = rep.frames[1]
        self.assertEqual(frame.integrity, "pass")
        self.assertNotEqual(frame.decoded, frame.raw[1:-1])
        self.assertEqual(len(frame.decoded), 24)
        self.assertEqual(len(frame.raw), 28)
        maps = build_byte_maps(frame)
        self.assertEqual(len(maps.primary_to_raw), 24)
        self.assertEqual(len(maps.raw_to_primary), 28)
        self.assertEqual(maps.primary_to_raw[19:23], (20, 22, 23, 25))
        self.assertEqual(maps.raw_to_primary[20], 19)
        self.assertEqual(maps.raw_to_primary[21], -1)
        self.assertEqual(maps.raw_to_primary[23], 21)
        self.assertEqual(maps.raw_to_primary[24], -1)
        self.assertEqual(maps.raw_to_primary[1], 0)
        self.assertEqual(maps.raw_to_primary[0], -1)
        self.assertEqual(maps.raw_to_primary[27], -1)
        self.assertEqual(primary_span_to_raw_span(maps, (19, 23)), (20, 26))
        self.assertEqual(raw_span_to_primary_span(maps, (20, 26)), (19, 23))

        w.analyze_text(esc_wire.hex())
        self.assertTrue(w.wait_for_parse(10000))
        self.assertEqual(w.proxy.rowCount(), 1)
        fields = dp.detail.fields
        text_idx = next(i for i, f in enumerate(fields) if f.name == "文本信息")
        self.assertEqual(dp.detail.fields[text_idx].decoded_span, (19, 23))
        self.assertTrue(dp.select_field_row(text_idx))
        self.assertEqual(dp.hex_view.highlight_span(), (19, 23))
        dp.set_hex_mode("raw")
        self.assertEqual(dp.hex_view.highlight_span(), (20, 26))
        hv = dp.hex_view
        self.app.processEvents()
        QTest.mouseClick(hv.viewport(), Qt.MouseButton.LeftButton,
                         pos=hv.cell_rect(21).center())
        self.app.processEvents()
        self.assertIsNone(dp.picked_field_index)
        self.assertIn(BYTE_DELIMITER_NOTE, dp.hex_note)
        QTest.mouseClick(hv.viewport(), Qt.MouseButton.LeftButton,
                         pos=hv.cell_rect(20).center())
        self.app.processEvents()
        self.assertEqual(dp.picked_field_index, text_idx)
        self.assertIn("文本信息", dp.hex_note)

        # Missing mapping: degrade to field selection only.
        w.load_bytes(self.raw, "合成示例.rtf")
        self.assertTrue(w.wait_for_parse(10000))
        self.assertTrue(w.select_event(1))
        detail = build_event_detail(w.report, w.report.event(1))
        degraded = dataclasses.replace(detail, mapping_ok=False,
                                       raw_to_primary=None, primary_to_raw=None)
        dp.set_detail(degraded)
        fields = dp.fields_model.rows
        lat = next(i for i, f in enumerate(fields) if f.name == "纬度")
        self.assertTrue(dp.select_field_row(lat))
        self.assertEqual(dp.picked_field_index, lat)
        self.assertIsNone(dp.hex_view.highlight_span())
        self.assertIn("该帧缺少字节映射，仅定位字段行", dp.hex_note)
        dp.set_hex_mode("raw")
        self.assertEqual(dp.hex_mode(), "primary")

        # Reading rows without a byte span.
        self.assertTrue(w.select_event(7))
        dp.set_current_tab("readings")
        rows = dp.readings_model.rows
        self.assertEqual(rows[0].label, "业务摘要")
        self.assertIsNone(rows[0].decoded_span)
        self.assertTrue(dp.select_reading_row(0))
        self.assertIn("读数「业务摘要」无字节区间", dp.hex_note)
        self.assertEqual(dp.current_tab(), "readings")

        detail = dp.detail
        nr = ReadingRow(kind="item", label="无区间", value="x")
        dp.set_detail(dataclasses.replace(detail, readings=detail.readings + (nr,)))
        dp.set_current_tab("fields")
        self.assertTrue(dp.select_reading_row(len(dp.readings_model.rows) - 1))
        self.assertIn("读数「无区间」无字节区间", dp.hex_note)
        self.assertEqual(dp.current_tab(), "fields")

    # -- 15 ----------------------------------------------------------------
    def test_window_uses_theme_and_no_inline_styles(self):
        from msgcheck.gui_dense import theme
        self.assertEqual(QApplication.instance().styleSheet(), theme.build_qss())
        path = os.path.join(ROOT, "msgcheck", "gui_dense", "window.py")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        self.assertEqual(src.count("setStyleSheet"), 1)

    # -- 16 ----------------------------------------------------------------
    def test_real_rtf_shape_not_in_public_test(self):
        # Public tests only use generated RTF.  Real sample is private acceptance.
        from tests.test_insight import synthetic_log
        from tests.test_rtf_bulk import tiny_rtf
        w = self.w
        w.load_bytes(tiny_rtf(synthetic_log()[0].strip()), "合成示例.rtf")
        self.assertTrue(w.wait_for_parse(10000))
        self.assertEqual(w.report.format_meta["codepage"], 54936)
        self.assertEqual(w.report.coverage["non_protocol_records"], 0)
        self.assertEqual(w.report.coverage["integrity_fail"], 0)

    # -- 17 (regression: visual invariants) --------------------------------
    @staticmethod
    def _img_hex(img, x, y):
        x = max(0, min(img.width() - 1, int(x)))
        y = max(0, min(img.height() - 1, int(y)))
        c = img.pixelColor(x, y)
        return f"#{c.red():02x}{c.green():02x}{c.blue():02x}"

    def test_qlabel_transparent_and_no_patches_on_coloured_containers(self):
        from msgcheck.gui_dense import theme
        w = self.w
        img = w.grab().toImage()
        # summary bar headline label patch equals the danger-tone container bg
        hl = w.summary_bar.headline_label
        p = hl.mapTo(w, hl.rect().topLeft())
        bar = w.summary_bar.mapTo(w, w.summary_bar.rect().topLeft())
        self.assertEqual(self._img_hex(img, 5, bar.y() + 10),
                         theme.SUMMARY_COLORS["danger"][0])
        self.assertEqual(self._img_hex(img, p.x() + hl.width() - 2, p.y() + 2),
                         theme.SUMMARY_COLORS["danger"][0])
        # overview header (bar bg) / status bar / sort note
        oh = w.overview_panel.header_label
        hp = oh.mapTo(w, oh.rect().topLeft())
        self.assertEqual(
            self._img_hex(img, hp.x() + oh.width() - 2, hp.y() + 2),
            theme.TOKENS["bar"])
        sl = w.status_label
        sp = sl.mapTo(w, sl.rect().topLeft())
        self.assertEqual(self._img_hex(img, sp.x() + 400, sp.y() + 4),
                         theme.TOKENS["bar"])
        sn = w.filter_bar.sort_note_label
        np_ = sn.mapTo(w, sn.rect().topLeft())
        self.assertEqual(
            self._img_hex(img, np_.x() + sn.width() - 2, np_.y() + 2),
            theme.TOKENS["bar"])

    def test_overview_group_titles_are_painted(self):
        from PySide6.QtGui import QImage, QPainter
        from PySide6.QtWidgets import QStyleOptionViewItem
        from PySide6.QtCore import QRect
        w = self.w
        model = w.overview_model
        idx = model.index(0, 0)
        self.assertEqual(model.row_at(0).kind, "title")
        probe = QImage(264, 22, QImage.Format.Format_ARGB32)
        probe.fill(0xFFFFFFFF)
        painter = QPainter(probe)
        opt = QStyleOptionViewItem()
        opt.rect = QRect(0, 0, 263, 22)
        opt.font = w.overview_panel.list_view.font()
        w.overview_panel.list_view.itemDelegate().paint(painter, opt, idx)
        painter.end()
        text_dark = 0
        for yy in range(22):
            for xx in range(20, 264):
                c = probe.pixelColor(xx, yy)
                if c.red() + c.green() + c.blue() < 650:
                    text_dark += 1
        self.assertGreaterEqual(text_dark, 10)

    def test_search_box_placeholder_fits_with_icon_and_keycap(self):
        w = self.w
        se = w.search_edit
        self.assertGreaterEqual(se.width(), 240)
        self.assertLessEqual(w.topbar.search_box.width(), 390)
        self.assertTrue(w.topbar.search_icon.isVisible())
        self.assertEqual(w.topbar.search_keycap.text(), "Ctrl F")
        advance = se.fontMetrics().horizontalAdvance(se.placeholderText())
        self.assertGreaterEqual(se.width() + 16, min(advance, 330))

    def test_layout_invariants_no_gap_col0_handle_and_accent_bar(self):
        from msgcheck.gui_dense import theme
        w = self.w
        self.app.processEvents()
        # no vertical gap between top bar and page content
        pages_y = w.pages.mapTo(w, w.pages.rect().topLeft()).y()
        top_bottom = w.topbar.geometry().bottom() + 1
        self.assertEqual(pages_y, top_bottom)
        # message column 0 width 46 (fits two-digit frame numbers without elision)
        self.assertEqual(w.message_view.columnWidth(0), 46)
        # status bar carries the static offline note
        self.assertEqual(w.status_bar.mid_label.text(), "离线 · 仅读取所选日志")
        self.assertTrue(w.status_bar.mid_label.isVisible())
        # selected row shows 2px accent bar at the left
        img = w.grab().toImage()
        mv = w.message_view
        origin = mv.viewport().mapTo(w, mv.viewport().rect().topLeft())
        rect = mv.visualRect(w.proxy.index(0, 0))
        y = origin.y() + rect.center().y()
        lpx = [self._img_hex(img, origin.x() + dx, y) for dx in (0, 1, 2)]
        self.assertEqual(lpx[0], theme.TOKENS["accent"])
        self.assertEqual(lpx[1], theme.TOKENS["accent"])
        self.assertEqual(lpx[2], theme.TOKENS["accent-soft"])
        # detail splitter handle: 1px border line + centred grip, not a solid band
        handle = w.detail_splitter.handle(1)
        dp_y = w.detail_panel.mapTo(w, w.detail_panel.rect().topLeft()).y()
        hx = handle.mapTo(w, handle.rect().topLeft()).x()
        hw = handle.width()
        self.assertEqual(self._img_hex(img, hx + 20, dp_y - 5),
                         theme.TOKENS["border"])
        self.assertEqual(self._img_hex(img, hx + 20, dp_y - 3), theme.TOKENS["bg"])
        self.assertEqual(self._img_hex(img, hx + hw // 2, dp_y - 3),
                         theme.EXTRA["grab_bar"])

    def test_detail_tables_styles_alignment_and_no_span_selection(self):
        from msgcheck.gui_dense import theme
        w = self.w
        dp = w.detail_panel
        dp.set_current_tab("readings")
        self.app.processEvents()
        img = dp.readings_view.viewport().grab().toImage()
        r0 = dp.readings_view.visualRect(dp.readings_model.index(0, 0))
        sep = img.pixelColor(5, r0.center().y())
        self.assertEqual(f"#{sep.red():02x}{sep.green():02x}{sep.blue():02x}",
                         theme.EXTRA["structural_bg"])
        w.select_event(4)
        dp.set_current_tab("readings")
        self.app.processEvents()
        img = dp.readings_view.viewport().grab().toImage()
        r0 = dp.readings_view.visualRect(dp.readings_model.index(0, 0))
        rel = img.pixelColor(5, r0.center().y())
        self.assertEqual(f"#{rel.red():02x}{rel.green():02x}{rel.blue():02x}",
                         theme.TOKENS["accent-soft"])
        # header text is left aligned (starts near the left edge)
        hh = dp.readings_view.horizontalHeader()
        himg = hh.grab().toImage()
        min_x = None
        for x in range(0, min(hh.sectionSize(0), himg.width())):
            for yy in range(2, min(24, himg.height())):
                c = himg.pixelColor(x, yy)
                if c.red() + c.green() + c.blue() < 450:
                    min_x = x
                    break
            if min_x is not None:
                break
        self.assertIsNotNone(min_x)
        self.assertLessEqual(min_x, 30)
        # selected readings row shows left accent bar
        w.select_event(1)
        dp.set_current_tab("readings")
        self.app.processEvents()
        dp.select_reading_row(2)
        self.app.processEvents()
        rimg = dp.readings_view.viewport().grab().toImage()
        r2 = dp.readings_view.visualRect(dp.readings_model.index(2, 0))
        c2 = rimg.pixelColor(0, r2.center().y())
        self.assertEqual(f"#{c2.red():02x}{c2.green():02x}{c2.blue():02x}",
                         theme.TOKENS["accent"])

    def test_no_frames_hides_detail_and_copy_hex_disabled(self):
        w = self.w
        w.load_bytes(b"2026-12-26 INFO nothing here\n", "无关数据.txt")
        self.assertTrue(w.wait_for_parse(10000))
        self.assertEqual(w.state, "no_frames")
        self.assertFalse(w.detail_panel.isVisible())
        self.assertFalse(w.detail_panel.copy_hex_button.isEnabled())
        self.assertTrue(w.detail_panel.copy_hex_button.isEnabled() is False)
        w.load_bytes(self.raw, "合成示例.rtf")
        self.assertTrue(w.wait_for_parse(10000))
        self.assertTrue(w.detail_panel.isVisible())
        self.assertTrue(w.detail_panel.copy_hex_button.isEnabled())

    def test_welcome_grab_then_load_keeps_default_detail_height(self):
        from msgcheck.gui_dense import theme
        from tests.test_insight import synthetic_log
        from tests.test_rtf_bulk import tiny_rtf
        fresh = WorkbenchWindow(self.app)
        try:
            fresh.resize(1400, 860)
            fresh.show()
            QTest.qWaitForWindowActive(fresh, 1000)
            self.app.processEvents()
            fresh.grab()  # paints the welcome page while the splitter is small
            self.app.processEvents()
            fresh.load_bytes(tiny_rtf(synthetic_log()[0].strip()), "合成示例.rtf")
            self.assertTrue(fresh.wait_for_parse(10000))
            self.app.processEvents()
            self.assertAlmostEqual(fresh.detail_splitter.detail_height(), 252,
                                   delta=2)
            # welcome card labels are transparent over the white card
            fresh.close_file()
            self.app.processEvents()
            img = fresh.grab().toImage()
            tl = fresh.welcome_view.title_label
            p = tl.mapTo(fresh, tl.rect().topLeft())
            self.assertEqual(
                self._img_hex(img, p.x() + tl.width() - 2, p.y() + 2),
                theme.TOKENS["surface"])
            # dropzone labels are transparent over the dropzone bg
            dz = fresh.welcome_view.drop_zone
            mp = dz.main_label.mapTo(fresh, dz.main_label.rect().topLeft())
            self.assertEqual(self._img_hex(img, mp.x() + 5, mp.y() + 2),
                             "#fafbfc")
        finally:
            fresh.close()
            QTest.qWait(10)
            self.app.processEvents()

    def test_parsing_banner_and_banner_bar_labels_transparent(self):
        import threading
        from msgcheck.gui_dense.worker import ParseController, analyze_request
        from tests.test_insight import synthetic_log
        gate = threading.Event()

        def analyzer(request, cancel_event, progress):
            progress(10)
            gate.wait(2.0)
            return analyze_request(request, cancel_event, progress)

        controller = ParseController(analyzer=analyzer)
        w = WorkbenchWindow(self.app, controller=controller)
        try:
            w.resize(1400, 860)
            w.show()
            QTest.qWaitForWindowActive(w, 1000)
            w.analyze_text(synthetic_log()[0])
            self.app.processEvents()
            img = w.grab().toImage()
            par = w.parsing_banner
            py = par.mapTo(w, par.rect().topLeft()).y()
            self.assertEqual(self._img_hex(img, 5, py + 5),
                             "".join(["#eef4ff"]))
            lp = par.label.mapTo(w, par.label.rect().topLeft())
            self.assertEqual(self._img_hex(img, lp.x() + par.label.width() - 2,
                                           lp.y() + 2), "#eef4ff")
            gate.set()
            self.assertTrue(w.wait_for_parse(10000))
        finally:
            gate.set()
            w.close()
            QTest.qWait(10)
            self.app.processEvents()

    # -- 18 (regression: reference visual alignments) ----------------------
    def test_search_status_includes_prefix_syntax_hint(self):
        w = self.w
        w.set_search_text("0x0200")
        self.assertIn("搜索：0x0200 · 命中 7 条", w.status_label.text())
        self.assertIn(
            "支持前缀语法 类型: / ID: / 流水: / 终端: / 状态:",
            w.status_label.text())
        # hint only shows while a query is active
        w.clear_search()
        self.assertNotIn("支持前缀语法", w.status_label.text())

    def test_welcome_uses_keycaps_icons_and_muted_version(self):
        from msgcheck import APP_NAME, VERSION
        from PySide6.QtWidgets import QLabel
        fresh = WorkbenchWindow(self.app)
        try:
            fresh.show()
            self.app.processEvents()
            wv = fresh.welcome_view
            caps = [l.text() for l in wv.findChildren(QLabel)
                    if l.objectName() == "kbdKey"]
            for key in ("Ctrl", "O", "V", "F", "F8", "Shift", "Esc"):
                self.assertIn(key, caps)
            # app name is the bold title; the version line is a separate muted label
            self.assertEqual(wv.title_label.text(), APP_NAME)
            self.assertIn(f"V{VERSION}", wv.version_label.text())
            self.assertIn("离线", wv.version_label.text())
            titles = [l.text() for l in wv.findChildren(QLabel)
                      if l.objectName() == "welcomeCardTitle"]
            self.assertIn("常用操作", titles)
            self.assertIn("口径与边界", titles)
            text = wv.plain_text()
            for needle in ("Ctrl", "F8", "Esc", "帧完整 / 校验通过 ≠ 业务成功"):
                self.assertIn(needle, text)
        finally:
            fresh.close()
            QTest.qWait(10)
            self.app.processEvents()

    def test_row_menu_first_item_shows_ctrl_c_shortcut(self):
        w = self.w
        actions = [a for a in w.create_row_menu(5, 6).actions()
                   if not a.isSeparator()]
        self.assertEqual(actions[0].shortcut().toString(), "Ctrl+C")
        self.assertEqual(actions[0].text(), "复制单元格（关键读数）")
        # other columns do not claim the Ctrl+C shortcut
        other = [a for a in w.create_row_menu(5, 2).actions()
                 if not a.isSeparator()]
        self.assertEqual(other[0].text(), "复制单元格（方向）")
        self.assertEqual(other[0].shortcut().toString(), "")


if __name__ == "__main__":
    unittest.main()
