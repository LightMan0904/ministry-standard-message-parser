"""Main window, application factory and entry point for the compact workbench."""
from __future__ import annotations

import os
import sys
import time

from PySide6.QtCore import QItemSelectionModel, QEventLoop, Qt, QTimer, Signal
from PySide6.QtGui import QFontDatabase, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QFileDialog, QHeaderView, QLineEdit,
    QMainWindow, QMenu, QPlainTextEdit, QProgressBar, QSplitter, QStackedWidget,
    QTableView, QVBoxLayout, QWidget,
)

from .. import APP_NAME, VERSION
from ..insight.export import export_json_text
from ..presentation import (
    EMPTY_QUERY, MetricChip, Overview, OverviewRow, Query, build_empty_chips,
    build_event_detail, build_metric_chips, build_overview, build_row_views,
    compact_headline, filter_description, no_frames_banner, parse_query,
    spaced_hex_bytes, summary_tone,
)
from ..samples import sample_legacy_log
from . import icon, theme
from .delegates import MessageDelegate
from .models import MessageFilterProxy, MessageTableModel
from .widgets import (
    BannerBar, DetailPanel, DetailSplitter, DropOverlay, FilterBar,
    OverviewPanel, ParsingBanner, PastePanel, RecentEntry, StatusBar,
    SummaryBar, TopBar, WelcomeView,
)
from .worker import ParseController

SHORTCUTS = (
    ("open", "Ctrl+O", "打开日志文件"),
    ("paste", "Ctrl+V", "粘贴日志文本"),
    ("search", "Ctrl+F", "搜索 / 筛选帧"),
    ("next_issue", "F8", "下一条异常"),
    ("prev_issue", "Shift+F8", "上一条异常"),
    ("clear", "Esc", "清除搜索与筛选条件"),
    ("copy", "Ctrl+C", "复制当前选中行的关键读数"),
)

DROP_SUFFIXES = (".rtf", ".rft", ".txt", ".log")

_S = theme.SIZES


def supported_drop_paths(mime) -> list[str]:
    paths: list[str] = []
    if mime is None or not mime.hasUrls():
        return paths
    for url in mime.urls():
        if not url.isLocalFile():
            continue
        local = url.toLocalFile()
        if os.path.splitext(local)[1].lower() in DROP_SUFFIXES:
            paths.append(local)
    return paths


def _size_text(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    return f"{n / 1024:.1f} KB"


def file_chip_parts(capture) -> tuple[str, str, str]:
    meta = capture.format_meta or {}
    size = capture.original_size or len(capture.payload or b"")
    meta_text = f"{size / 1024.0:.1f} KB"
    lines = meta.get("decoded_lines")
    if lines:
        meta_text += f" → {lines} 行"
    enc = meta.get("encoding")
    if enc:
        meta_text += f" · {enc}"
    tip = [capture.source_name, f"输入格式：{capture.input_format}"]
    if capture.sha256:
        tip.append(f"sha256：{capture.sha256[:16]}")
    return capture.source_name, meta_text, "\n".join(tip)


class WorkbenchWindow(QMainWindow):
    parseCompleted = Signal(int)
    parseFailed = Signal(int, str)
    parseCancelled = Signal(int)
    parseSettled = Signal(int, bool)

    def __init__(self, app=None, *, controller: ParseController | None = None) -> None:
        super().__init__()
        self.qapp = app if app is not None else QApplication.instance()
        self.setWindowTitle(f"{APP_NAME} V{VERSION}")
        self.setWindowIcon(icon.app_icon())
        self.resize(1400, 860)
        self.setMinimumSize(1180, 720)
        self.setAcceptDrops(True)

        self.capture = None
        self.report = None
        self.insight = None
        self.summary_text = ""
        self.elapsed_ms = 0.0
        self.rows = ()
        self.selected_frame_index: int | None = None
        self.error_message = ""
        self.discarded_results = 0
        self.recent: list[RecentEntry] = []
        self._filter_key: str | None = None
        self.query: Query = EMPTY_QUERY
        self.show_all_unknowns = False
        self.overview: Overview | None = None

        self._parsing = False
        self._parsing_generation = 0
        self._paste_generation = 0
        self._pending_kind = ""
        self._pending_name = ""
        self._pending_path: str | None = None
        self._last_parse_ok = False
        self._last_request_kind = ""
        self._criteria_status_override: str | None = None
        self._last_reading_text: str | None = None
        self._drop_paths: list[str] = []
        self._ignored_drop_count = 0
        self._sidebar_collapsed = False
        self._detail_visible = True
        self._hidden_detail_height = _S["detail_default_h"]

        self.controller = controller or ParseController(self)

        self._build_ui()
        self._connect_signals()
        self._setup_shortcuts()
        self._refresh_idle_status()
        self._update_actions()

    # ---------------------------------------------------------------- properties
    @property
    def state(self) -> str:
        if self._parsing:
            return "parsing"
        if self.capture is None:
            return "welcome"
        return "ready" if self.rows else "no_frames"

    @property
    def filter_key(self) -> str | None:
        return self._filter_key

    @property
    def sidebar_collapsed(self) -> bool:
        return self._sidebar_collapsed

    @property
    def detail_visible(self) -> bool:
        return self._detail_visible

    @property
    def file_chip_text(self) -> str:
        return f"{self.topbar.file_name_label.text()} {self.topbar.file_meta_label.text()}".strip()

    @property
    def summary_headline(self) -> str:
        return self.summary_bar.headline_text

    @property
    def overview_model(self):
        return self.overview_panel.model

    @property
    def count_note(self) -> str:
        return self.filter_bar.count_text()

    # ------------------------------------------------------------------ UI build
    def _build_ui(self) -> None:
        root = QWidget(self)
        root.setObjectName("root")
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Top bar
        self.topbar = TopBar(root)
        self.open_button = self.topbar.open_button
        self.paste_button = self.topbar.paste_button
        self.file_chip = self.topbar.file_chip
        self.search_edit = self.topbar.search_edit
        self.copy_summary_button = self.topbar.copy_summary_button
        self.export_button = self.topbar.export_button
        self.export_summary_action = self.topbar.export_summary_action
        self.export_json_action = self.topbar.export_json_action
        outer.addWidget(self.topbar)

        # Paste panel
        self.paste_panel = PastePanel(root)
        self.paste_panel.hide()
        self.paste_edit = self.paste_panel.paste_edit
        self.clear_paste_button = self.paste_panel.clear_button
        self.validate_paste_button = self.paste_panel.validate_button
        outer.addWidget(self.paste_panel)

        # Progress + parsing banner
        self.progress_bar = QProgressBar(root)
        self.progress_bar.setObjectName("progressBar")
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setFixedHeight(3)
        self.progress_bar.hide()
        outer.addWidget(self.progress_bar)

        self.parsing_banner = ParsingBanner(root)
        self.cancel_button = self.parsing_banner.cancel_button
        outer.addWidget(self.parsing_banner)

        # Banner bar: its wrapper collapses to zero height while the bar is
        # hidden so no gap remains between the top bar and the summary bar.
        self.banner_wrap = QWidget(root)
        self.banner_wrap.setObjectName("bannerWrap")
        bwl = QVBoxLayout(self.banner_wrap)
        bwl.setContentsMargins(0, 0, 0, 0)
        bwl.setSpacing(0)
        self.banner_bar = BannerBar(self.banner_wrap)
        bwl.addWidget(self.banner_bar)
        self.banner_wrap.hide()
        outer.addWidget(self.banner_wrap)

        # Pages
        self.pages = QStackedWidget(root)
        self.pages.setObjectName("pages")
        self.welcome_view = WelcomeView(self.pages)
        self.work_page = QWidget(self.pages)
        self.work_page.setObjectName("workPage")
        wl = QVBoxLayout(self.work_page)
        wl.setContentsMargins(0, 0, 0, 0)
        wl.setSpacing(0)

        self.summary_bar = SummaryBar(self.work_page)
        wl.addWidget(self.summary_bar)

        self.main_splitter = QSplitter(Qt.Orientation.Horizontal, self.work_page)
        self.main_splitter.setObjectName("mainSplitter")
        self.main_splitter.setHandleWidth(1)
        self.main_splitter.setChildrenCollapsible(False)

        left_col = QWidget(self.main_splitter)
        ll = QVBoxLayout(left_col)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(0)

        self.detail_splitter = DetailSplitter(left_col)
        table_area = QWidget(self.detail_splitter)
        tl = QVBoxLayout(table_area)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.setSpacing(0)

        self.filter_bar = FilterBar(table_area)
        tl.addWidget(self.filter_bar)

        self.message_model = MessageTableModel(self)
        self.proxy = MessageFilterProxy(self)
        self.proxy.set_source(self.message_model)

        self.message_view = QTableView(table_area)
        self.message_view.setObjectName("messageView")
        self.message_view.setModel(self.proxy)
        self.message_view.setSortingEnabled(True)
        self.message_view.setAlternatingRowColors(True)
        self.message_view.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows)
        self.message_view.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection)
        self.message_view.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers)
        self.message_view.setShowGrid(False)
        self.message_view.setWordWrap(False)
        self.message_view.setTextElideMode(Qt.TextElideMode.ElideRight)
        vh = self.message_view.verticalHeader()
        vh.setVisible(False)
        vh.setDefaultSectionSize(_S["table_row_h"])
        vh.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        hh = self.message_view.horizontalHeader()
        hh.setFixedHeight(_S["table_header_h"])
        hh.setSortIndicatorShown(True)
        hh.setHighlightSections(False)
        hh.setStretchLastSection(True)
        for i in range(len(MessageTableModel.COLUMNS) - 1):
            hh.setSectionResizeMode(i, QHeaderView.ResizeMode.Fixed)
            self.message_view.setColumnWidth(i, MessageTableModel.COLUMNS[i][1])
        hh.setSectionResizeMode(len(MessageTableModel.COLUMNS) - 1,
                                QHeaderView.ResizeMode.Stretch)
        self.message_view.setItemDelegate(MessageDelegate(self.message_model,
                                                          self.message_view))
        self.message_view.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu)
        self.message_view.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        tl.addWidget(self.message_view, 1)

        self.detail_panel = DetailPanel(self.detail_splitter)
        self.detail_splitter.addWidget(table_area)
        self.detail_splitter.addWidget(self.detail_panel)
        self.detail_splitter.setStretchFactor(0, 1)
        self.detail_splitter.setStretchFactor(1, 0)
        ll.addWidget(self.detail_splitter)

        self.overview_panel = OverviewPanel(self.main_splitter)
        self.main_splitter.addWidget(left_col)
        self.main_splitter.addWidget(self.overview_panel)
        self.main_splitter.setStretchFactor(0, 1)
        self.main_splitter.setStretchFactor(1, 0)
        self.main_splitter.setSizes([1400 - _S["sidebar_w"] - 1,
                                     _S["sidebar_w"]])
        wl.addWidget(self.main_splitter, 1)

        self.pages.addWidget(self.welcome_view)
        self.pages.addWidget(self.work_page)
        outer.addWidget(self.pages, 1)

        # Status bar
        self.status_bar = StatusBar(root)
        self.status_label = self.status_bar.left_label
        self.status_bar.right_label.setText(f"{APP_NAME} V{VERSION}")
        self.status_bar.historyClicked.connect(self.show_version_history)
        outer.addWidget(self.status_bar)

        # Drop overlay (child of central widget, covers the whole central area)
        self.drop_overlay = DropOverlay(root)

        # Search debounce timer
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(_S["search_debounce_ms"])
        self._search_timer.timeout.connect(self.apply_search_now)

        self.filter_bar.set_state(0, 0, None, "", "")
        self.detail_panel.set_detail(None)
        self._sync_detail_visibility()
        self.overview_panel.set_overview(Overview((), "", "", None))
        self.summary_bar.set_summary("", (), "info")
        self.pages.setCurrentWidget(self.welcome_view)

    def _connect_signals(self) -> None:
        tb = self.topbar
        tb.openClicked.connect(self.open_dialog)
        tb.pasteClicked.connect(self.toggle_paste)
        tb.searchTextChanged.connect(self._on_search_text_changed)
        tb.searchReturnPressed.connect(self.apply_search_now)
        tb.copySummaryClicked.connect(self.copy_summary)
        tb.exportSummaryTriggered.connect(self.export_summary_dialog)
        tb.exportJsonTriggered.connect(self.export_json_dialog)
        tb.closeFileClicked.connect(self.close_file)

        pp = self.paste_panel
        pp.validateRequested.connect(self.analyze_paste)
        pp.clearRequested.connect(self.paste_edit.clear)

        self.proxy.criteriaChanged.connect(self._on_criteria_changed)

        self.summary_bar.chipClicked.connect(self._on_chip_clicked)
        self.summary_bar.linkClicked.connect(
            lambda: self.set_detail_visible(not self._detail_visible))

        self.filter_bar.clearFilterRequested.connect(
            lambda: self._clear_filter_with_status())
        self.filter_bar.clearSearchRequested.connect(self.clear_search)

        self.overview_panel.rowActivated.connect(self._on_overview_row)
        self.overview_panel.collapseToggled.connect(self.set_sidebar_collapsed)

        self.welcome_view.dropZoneClicked.connect(self.open_dialog)
        self.welcome_view.recentActivated.connect(self.open_path)

        self.parsing_banner.cancelClicked.connect(self.cancel_parse)
        self.banner_bar.actionTriggered.connect(self._on_banner_action)

        self.detail_panel.readingActivated.connect(self._on_reading_activated)
        self.detail_panel.fieldSelected.connect(self._on_field_selected)
        self.detail_panel.copyHexRequested.connect(self.copy_hex_view)

        self.message_view.customContextMenuRequested.connect(self._show_row_menu)
        self.message_view.selectionModel().currentRowChanged.connect(
            self._on_current_row_changed)

        ctl = self.controller
        ctl.progress.connect(self._on_progress)
        ctl.resultReady.connect(self._on_result_ready)
        ctl.resultDiscarded.connect(self._on_discarded)
        ctl.failed.connect(self._on_failed)
        ctl.cancelled.connect(self._on_cancelled)

    def show_version_history(self) -> None:
        """Open the version-history dialog (status-bar right label click)."""
        from .history import show_version_history
        show_version_history(self)

    def _setup_shortcuts(self) -> None:
        self.shortcuts = {}
        handlers = {
            "open": self.open_dialog,
            "paste": self._shortcut_paste,
            "search": self._shortcut_search,
            "next_issue": lambda: self.step_issue(1),
            "prev_issue": lambda: self.step_issue(-1),
            "clear": self._shortcut_clear,
            "copy": self._shortcut_copy,
        }
        for key, seq, _label in SHORTCUTS:
            sc = QShortcut(QKeySequence(seq), self)
            sc.setContext(Qt.ShortcutContext.WindowShortcut)
            sc.activated.connect(handlers[key])
            self.shortcuts[key] = sc

    # ------------------------------------------------------------- shortcuts
    def _shortcut_paste(self) -> None:
        if QApplication.focusWidget() is self.paste_edit:
            self.paste_edit.paste()
        else:
            self.show_paste()

    def _shortcut_search(self) -> None:
        self.search_edit.setFocus()
        self.search_edit.selectAll()

    def _shortcut_clear(self) -> None:
        if self._filter_key is not None or not self.query.is_empty:
            self.clear_criteria()
        elif self.paste_panel.isVisible():
            self.hide_paste()

    def _shortcut_copy(self) -> None:
        focus = QApplication.focusWidget()
        if isinstance(focus, QLineEdit) and focus.hasSelectedText():
            focus.copy()
            return
        if isinstance(focus, QPlainTextEdit) and focus.textCursor().hasSelection():
            focus.copy()
            return
        self.copy_key_readings()

    # ------------------------------------------------------------ status utils
    def _set_status(self, text: str) -> None:
        self.status_bar.set_left(text)

    def _refresh_idle_status(self) -> None:
        if self._parsing:
            return
        if self.capture is None:
            self._set_status("就绪 · 拖入或打开一个日志开始核对")
        elif self.rows:
            self._set_status(
                f"就绪 · 解析 {self.elapsed_ms:.0f} ms · 数据只在本机内存")
        else:
            code = self.report.exit_code if self.report is not None else 2
            self._set_status(
                f"未识别到协议帧 · 退出码 {code} · 无硬错不伪造通过")

    def _update_actions(self) -> None:
        can = self.report is not None and bool(self.rows)
        for w in (self.copy_summary_button, self.export_button,
                  self.export_summary_action, self.export_json_action):
            w.setEnabled(can)

    # ------------------------------------------------------------- open / load
    def open_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "打开日志", "",
            "日志 (*.rtf *.rft *.txt *.log);;所有文件 (*.*)")
        if path:
            self.open_path(path)

    def open_path(self, path: str) -> int:
        return self._start_request("file", os.path.basename(path), path=path)

    def load_bytes(self, data: bytes, name: str = "<数据>") -> int:
        return self._start_request("bytes", name, data=data)

    def analyze_text(self, text: str) -> int:
        if not (text or "").strip():
            msg = "输入为空：请粘贴十六进制或串口日志文本。"
            self.error_message = msg
            self.banner_bar.show_danger("核对失败", msg)
            self._set_status(msg)
            return 0
        return self._start_request("text", "粘贴日志", text=text)

    def analyze_paste(self) -> int:
        text = self.paste_edit.toPlainText()
        gen = self.analyze_text(text)
        if gen:
            self._paste_generation = gen
        return gen

    def _start_request(self, kind: str, name: str, *, path: str | None = None,
                       data: bytes | None = None, text: str | None = None) -> int:
        self._pending_kind = kind
        self._pending_name = name
        self._pending_path = path
        if kind == "file":
            gen = self.controller.start_file(path or "")
        elif kind == "bytes":
            gen = self.controller.start_bytes(data or b"", name)
        else:
            gen = self.controller.start_text(text or "", name)
        self._parsing = True
        self._parsing_generation = gen
        self._enter_parsing_ui()
        return gen

    def _enter_parsing_ui(self) -> None:
        self.pages.setCurrentWidget(self.work_page)
        self.progress_bar.setValue(0)
        self.progress_bar.show()
        text = f"正在读取与核对 {self._pending_name} · 后台解析，界面可继续操作"
        if self._ignored_drop_count:
            text += f" · 已忽略其余 {self._ignored_drop_count} 个文件"
            self._ignored_drop_count = 0
        self.parsing_banner.set_text(text)
        self.parsing_banner.show()
        self.cancel_button.show()
        self.summary_bar.set_summary(
            "解析中… 正在解码记录并汇总",
            (MetricChip("", "", "", "等待结果", "muted"),), "info")
        if self.capture is None:
            self.message_model.set_loading(True, _S["skeleton_rows"])
            self.message_view.setSelectionMode(
                QAbstractItemView.SelectionMode.NoSelection)
            self.detail_panel.clear()
            self._sync_detail_visibility()
            self.overview = Overview((), "", "正在解析…", None)
            self.overview_panel.set_overview(self.overview)
            self.overview_panel.set_active_filter(None)
            self.filter_bar.set_state(0, 0, None, "", "")
        self._update_actions()
        self._set_status(
            "后台解析中 0% · 可继续操作界面 · 新结果到达前展示上一次结果")

    # ------------------------------------------------------------- controller
    def _on_progress(self, gen: int, pct: int) -> None:
        if gen != self._parsing_generation:
            return
        self.progress_bar.setValue(int(pct))
        self._set_status(
            f"后台解析中 {pct}% · 可继续操作界面 · 新结果到达前展示上一次结果")

    def _on_discarded(self, gen: int) -> None:
        self.discarded_results += 1

    def _on_result_ready(self, result) -> None:
        if result.generation != self._parsing_generation or not self._parsing:
            self.discarded_results += 1
            return
        self._apply_result(result)

    def _restore_summary_from_report(self) -> None:
        rep = self.report
        if rep is None:
            self.summary_bar.set_summary("", (), "info")
            return
        chips = build_metric_chips(rep) if self.rows else build_empty_chips(rep)
        self.summary_bar.set_summary(compact_headline(rep), chips,
                                     summary_tone(rep))

    def _on_failed(self, gen: int, msg: str) -> None:
        if gen != self._parsing_generation or not self._parsing:
            self.discarded_results += 1
            return
        self._parsing = False
        self.progress_bar.hide()
        self.parsing_banner.hide()
        self.message_model.set_loading(False)
        self.message_view.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection)
        self.error_message = msg
        self._last_parse_ok = False
        if self.capture is None:
            self.pages.setCurrentWidget(self.welcome_view)
            self.summary_bar.set_summary("", (), "info")
        else:
            self._restore_summary_from_report()
            self.pages.setCurrentWidget(self.work_page)
        self.banner_bar.show_danger("核对失败", msg)
        self._set_status("核对失败")
        self._update_actions()
        self.parseFailed.emit(gen, msg)
        self.parseSettled.emit(gen, False)

    def _on_cancelled(self, gen: int) -> None:
        if gen != self._parsing_generation or not self._parsing:
            return
        self._parsing = False
        self.progress_bar.hide()
        self.parsing_banner.hide()
        self.message_model.set_loading(False)
        self.message_view.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection)
        if self.capture is None:
            self.pages.setCurrentWidget(self.welcome_view)
            self.summary_bar.set_summary("", (), "info")
        else:
            self._restore_summary_from_report()
            self.pages.setCurrentWidget(self.work_page)
        self.error_message = ""
        self._last_parse_ok = False
        self._set_status("已取消解析")
        self._update_actions()
        self.parseCancelled.emit(gen)
        self.parseSettled.emit(gen, False)

    def _apply_result(self, result) -> None:
        if result.generation != self._parsing_generation:
            self.discarded_results += 1
            return
        capture = result.capture
        bulk = result.bulk
        self.capture = capture
        self.report = bulk
        self.insight = result.insight
        self.summary_text = result.summary_text
        self.elapsed_ms = result.elapsed_ms
        self.rows = build_row_views(bulk)
        self._last_request_kind = result.request_kind

        # Reset criteria silently.
        self._filter_key = None
        self.query = EMPTY_QUERY
        self.search_edit.blockSignals(True)
        self.search_edit.clear()
        self.search_edit.blockSignals(False)
        self._search_timer.stop()
        self._criteria_status_override = None
        self._last_reading_text = None

        self.message_model.set_loading(False)
        self.message_model.set_rows(self.rows)
        self.selected_frame_index = None
        self.proxy.blockSignals(True)
        try:
            self.proxy.set_filter_key(None)
            self.proxy.set_query(EMPTY_QUERY)
        finally:
            self.proxy.blockSignals(False)
        self.message_view.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection)
        self.message_view.sortByColumn(0, Qt.SortOrder.AscendingOrder)

        self.show_all_unknowns = False
        self.overview = build_overview(self.rows, bulk, show_all_unknowns=False)
        self.overview_panel.set_overview(self.overview)
        self.overview_panel.set_active_filter(None)

        name, meta, tip = file_chip_parts(capture)
        self.topbar.set_file(name, meta, tip)

        if self.rows:
            self.summary_bar.set_summary(compact_headline(bulk),
                                         build_metric_chips(bulk),
                                         summary_tone(bulk))
        else:
            self.summary_bar.set_summary(compact_headline(bulk),
                                         build_empty_chips(bulk), "warn")
        self.banner_bar.clear()
        self.filter_bar.set_state(len(self.rows), self.proxy.rowCount(),
                                  None, "", "")
        self.pages.setCurrentWidget(self.work_page)

        self._parsing = False
        self.progress_bar.hide()
        self.parsing_banner.hide()
        self.error_message = ""
        self._last_parse_ok = True
        is_paste = (result.request_kind == "text"
                    and result.generation == self._paste_generation)

        if self.rows:
            self._select_proxy_row(0)
            self._set_status(
                f"就绪 · 解析 {result.elapsed_ms:.0f} ms · 数据只在本机内存")
        else:
            self._load_detail_for_frame(None)
            title, detail = no_frames_banner(bulk)
            self.banner_bar.show_info(title, detail, action_text="查看输入提示")
            self.banner_bar.expanded = False
            self._set_status(
                f"未识别到协议帧 · 退出码 {bulk.exit_code} · 无硬错不伪造通过")
        if is_paste:
            self.paste_panel.hide()
        self._update_actions()
        self.parseCompleted.emit(result.generation)
        self._record_recent(result)
        self.parseSettled.emit(result.generation, True)

    def _record_recent(self, result) -> None:
        if result.request_kind != "file" or not result.path:
            return
        capture = result.capture
        fmt = capture.format_meta or {}
        lines = fmt.get("decoded_lines")
        if lines is None:
            lines = len(capture.records or ())
        size = capture.original_size or len(capture.payload or b"")
        entry = RecentEntry(
            name=os.path.basename(result.path),
            path=result.path,
            meta=f"{_size_text(size)} → {lines} 行 · {len(self.rows)} 帧",
            time=time.strftime("%H:%M"),
        )
        self.recent = [entry] + [e for e in self.recent if e.path != result.path]
        self.recent = self.recent[:5]
        self.welcome_view.set_recent(self.recent)

    def cancel_parse(self) -> None:
        if not self._parsing:
            return
        self.controller.cancel()

    def wait_for_parse(self, timeout_ms: int = 10000) -> bool:
        if not self._parsing:
            return bool(self._last_parse_ok)
        loop = QEventLoop(self)
        state = {"done": False}

        def on_settled(gen, ok):
            state["done"] = True
            loop.quit()

        self.parseSettled.connect(on_settled)
        timer = QTimer(self)
        timer.setSingleShot(True)
        timer.timeout.connect(loop.quit)
        timer.start(int(timeout_ms))
        if self._parsing and not state["done"]:
            loop.exec()
        timer.stop()
        try:
            self.parseSettled.disconnect(on_settled)
        except (RuntimeError, TypeError):
            pass
        if state["done"]:
            return bool(self._last_parse_ok)
        return False

    # --------------------------------------------------------------- selection
    def _select_proxy_row(self, proxy_row: int) -> None:
        if proxy_row < 0 or proxy_row >= self.proxy.rowCount():
            return
        idx = self.proxy.index(proxy_row, 0)
        self.message_view.selectRow(proxy_row)
        sel = self.message_view.selectionModel()
        if sel is not None:
            sel.setCurrentIndex(
                idx,
                QItemSelectionModel.SelectionFlag.ClearAndSelect
                | QItemSelectionModel.SelectionFlag.Rows)
        self.message_view.scrollTo(idx)
        row = self.proxy.row_at(proxy_row)
        if row is None:
            return
        detail = self.detail_panel.detail
        if (self.selected_frame_index != row.frame_index
                or detail is None
                or detail.frame_index != row.frame_index):
            self._load_detail_for_frame(row.frame_index)

    def _on_current_row_changed(self, current, previous) -> None:
        if not current.isValid():
            return
        row = self.proxy.row_at(current.row())
        if row is None:
            return
        if row.frame_index != self.selected_frame_index:
            self._load_detail_for_frame(row.frame_index)

    def _load_detail_for_frame(self, frame_index: int | None) -> None:
        self.selected_frame_index = frame_index
        self._last_reading_text = None
        ev = None
        if self.report is not None and frame_index is not None:
            ev = self.report.event(frame_index)
        if ev is not None:
            self.detail_panel.set_detail(build_event_detail(self.report, ev))
        else:
            self.detail_panel.clear()
            self.detail_panel.set_detail(None)
        self._sync_detail_visibility()

    def _sync_detail_visibility(self) -> None:
        show = bool(self._detail_visible and self.detail_panel.detail is not None)
        if self.detail_panel.isVisible() != show:
            self.detail_panel.setVisible(show)

    def _clear_detail_selection(self) -> None:
        self.detail_panel.clear()
        self.detail_panel.set_detail(None)
        self._sync_detail_visibility()
        self.selected_frame_index = None
        self._last_reading_text = None

    def select_event(self, frame_index: int) -> bool:
        if self.report is None:
            return False
        ev = self.report.event(frame_index)
        if ev is None:
            return False
        proxy_row = self.proxy.proxy_row_for(frame_index)
        if proxy_row is not None:
            self._select_proxy_row(proxy_row)
            if self.selected_frame_index != frame_index:
                self._load_detail_for_frame(frame_index)
            return True
        self._load_detail_for_frame(frame_index)
        sel = self.message_view.selectionModel()
        if sel is not None:
            sel.clearSelection()
        self.message_view.clearSelection()
        return True

    def step_issue(self, delta: int) -> None:
        count = self.proxy.rowCount()
        if count <= 0:
            self._set_status("当前列表没有异常帧")
            return
        rows = [self.proxy.row_at(i) for i in range(count)]
        issue_positions = [i for i, r in enumerate(rows)
                           if r is not None and r.status in ("fail", "attention")]
        if not issue_positions:
            self._set_status("当前列表没有异常帧")
            return
        issue_set = set(issue_positions)
        cur_row = self.message_view.currentIndex().row()
        cur_frame = None
        if 0 <= cur_row < count and rows[cur_row] is not None:
            cur_frame = rows[cur_row].frame_index
        elif self.selected_frame_index is not None:
            cur_frame = self.selected_frame_index
        if cur_frame is None:
            target = issue_positions[0] if delta > 0 else issue_positions[-1]
        else:
            pos = None
            for i, r in enumerate(rows):
                if r is not None and r.frame_index == cur_frame:
                    pos = i
                    break
            if pos is None:
                candidates = [i for i in range(count) if rows[i] is not None]
                if delta > 0:
                    after = [i for i in candidates if rows[i].frame_index > cur_frame]
                    pos = after[0] if after else candidates[0]
                else:
                    before = [i for i in candidates if rows[i].frame_index < cur_frame]
                    pos = before[-1] if before else candidates[-1]
            target = None
            for step in range(1, count + 1):
                i = (pos + delta * step) % count
                if i in issue_set:
                    target = i
                    break
        if target is None:
            self._set_status("当前列表没有异常帧")
            return
        row = rows[target]
        self._select_proxy_row(target)
        self._set_status(
            f"已跳转异常帧：#{row.frame_index} {row.label} · {row.status_text}")

    # ----------------------------------------------------------- filter/search
    def _on_search_text_changed(self, text: str) -> None:
        self._search_timer.start()

    def set_search_text(self, text: str) -> None:
        self.search_edit.blockSignals(True)
        self.search_edit.setText(text)
        self.search_edit.blockSignals(False)
        self._search_timer.stop()
        self.query = parse_query(text)
        self.proxy.set_query(self.query)

    def apply_search_now(self) -> None:
        self._search_timer.stop()
        self.query = parse_query(self.search_edit.text())
        self.proxy.set_query(self.query)

    def clear_search(self) -> None:
        if self.search_edit.text() == "" and self.query.is_empty:
            return
        self.set_search_text("")

    def set_filter(self, key: str | None) -> None:
        self._filter_key = key
        self.proxy.set_filter_key(key)

    def toggle_filter(self, key: str | None) -> None:
        if key is None:
            self._on_overview_all()
            return
        new = None if self._filter_key == key else key
        if new == self._filter_key:
            self._on_criteria_changed()
            return
        if new is None:
            self._criteria_status_override = (
                f"已取消筛选 · 共 {len(self.rows)} 条")
        self._filter_key = new
        self.proxy.set_filter_key(new)

    def _clear_filter_with_status(self) -> None:
        if self._filter_key is None:
            self._on_criteria_changed()
            return
        self._criteria_status_override = f"已取消筛选 · 共 {len(self.rows)} 条"
        self.set_filter(None)

    def _on_overview_all(self) -> None:
        if self._filter_key is None:
            self._on_criteria_changed()
            return
        if self.query.is_empty:
            self._criteria_status_override = (
                f"已显示全部消息 · 共 {len(self.rows)} 条")
        self._filter_key = None
        self.proxy.set_filter_key(None)

    def clear_criteria(self) -> None:
        had_any = (self._filter_key is not None
                   or not self.query.is_empty
                   or bool(self.search_edit.text()))
        self._criteria_status_override = (
            f"已清除搜索与筛选 · 共 {len(self.rows)} 条" if had_any else None)
        self.proxy.blockSignals(True)
        try:
            self._filter_key = None
            self.query = EMPTY_QUERY
            self.search_edit.blockSignals(True)
            self.search_edit.clear()
            self.search_edit.blockSignals(False)
            self._search_timer.stop()
            self.proxy.set_filter_key(None)
            self.proxy.set_query(EMPTY_QUERY)
        finally:
            self.proxy.blockSignals(False)
        self._on_criteria_changed()

    def _on_chip_clicked(self, key: str) -> None:
        if key:
            self.toggle_filter(key)

    def _on_overview_row(self, row: OverviewRow) -> None:
        if row.kind == "all":
            self._on_overview_all()
        elif row.kind == "filter":
            self.toggle_filter(row.filter_key)
        elif row.kind == "more":
            self.show_all_unknowns = True
            if self.report is not None:
                self.overview = build_overview(
                    self.rows, self.report, show_all_unknowns=True)
                self.overview_panel.set_overview(self.overview)
                self.overview_panel.set_active_filter(self._filter_key)
            self._set_status("已展开全部待解释标签")

    def _on_criteria_changed(self) -> None:
        total = len(self.rows)
        shown = self.proxy.rowCount()
        filter_text = filter_description(self._filter_key) if self._filter_key else ""
        query_text = self.query.raw if self.query.terms else ""
        self.filter_bar.set_state(total, shown, self._filter_key,
                                  filter_text, query_text)
        self.overview_panel.set_active_filter(self._filter_key)
        if self.report is not None and self.rows:
            self.overview = build_overview(
                self.rows, self.report, show_all_unknowns=self.show_all_unknowns)
            self.overview_panel.set_overview(self.overview)
            self.overview_panel.set_active_filter(self._filter_key)
            self.summary_bar.set_chips(
                build_metric_chips(self.report, active_filter=self._filter_key))

        override = self._criteria_status_override
        self._criteria_status_override = None
        if override:
            status = override
        elif self._filter_key and query_text:
            status = f"筛选：{filter_text} · 搜索：{query_text} · 命中 {shown} 条"
        elif self._filter_key:
            status = f"筛选：{filter_text} · 命中 {shown} 条"
        elif query_text:
            status = f"搜索：{query_text} · 命中 {shown} 条"
        else:
            status = f"已显示全部消息 · 共 {total} 条"
        if query_text and not override:
            # Reference 05-search shows the prefix-syntax hint after a search.
            status += " · 支持前缀语法 类型: / ID: / 流水: / 终端: / 状态:"

        if shown > 0:
            self._select_proxy_row(0)
        else:
            self._clear_detail_selection()
            if total > 0:
                status += " · 无匹配消息"
        self._set_status(status)

    # ---------------------------------------------------------- summary/export
    def copy_summary(self) -> None:
        if self.report is None or not self.summary_text:
            return
        QApplication.clipboard().setText(self.summary_text)
        self._set_status(
            f"已复制摘要 · {len(self.summary_text)} 字符 · "
            "不含字段墙/原始字节转储；仍可能含设备标识与位置")

    def export_summary_dialog(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "导出摘要", "核对摘要.txt", "文本 (*.txt)")
        if not path:
            return
        self.export_summary_to(path)

    def export_json_dialog(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "导出核对结果", "核对结果.json", "JSON (*.json)")
        if not path:
            return
        self.export_json_to(path)

    def export_summary_to(self, path) -> bool:
        if self.report is None or not self.summary_text or not self.rows:
            return False
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(self.summary_text)
        except OSError as exc:
            self.error_message = f"无法写入文件：{exc.strerror or exc}"
            self.banner_bar.show_danger("导出失败", self.error_message)
            return False
        self._set_status("已导出摘要")
        return True

    def export_json_to(self, path) -> bool:
        if self.insight is None or not self.rows:
            return False
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(export_json_text(self.insight))
        except OSError as exc:
            self.error_message = f"无法写入文件：{exc.strerror or exc}"
            self.banner_bar.show_danger("导出失败", self.error_message)
            return False
        self._set_status("已导出核对结果 JSON（含读数原值，请按组织规定处理）")
        return True

    # -------------------------------------------------------------- row actions
    def _row_for(self, frame_index: int):
        for row in self.rows:
            if row.frame_index == frame_index:
                return row
        return None

    def _cell_text(self, row, column: int) -> str:
        if row is None:
            return ""
        if column == 0:
            return f"#{row.frame_index}"
        if column == 1:
            return f"{row.label} {row.message_id_text}".strip()
        if column == 2:
            return row.direction_text
        if column == 3:
            return row.terminal_display or "—"
        if column == 4:
            return row.serial_text
        if column == 5:
            return row.status_text
        return row.key_line

    def copy_cell(self, frame_index: int, column: int) -> bool:
        row = self._row_for(frame_index)
        if row is None:
            return False
        column = max(0, min(len(MessageTableModel.COLUMNS) - 1, int(column)))
        text = self._cell_text(row, column)
        QApplication.clipboard().setText(text)
        title = MessageTableModel.COLUMNS[column][0]
        self._set_status(f"已复制单元格（{title}）")
        return True

    def copy_row_tsv(self, frame_index: int) -> bool:
        row = self._row_for(frame_index)
        if row is None:
            return False
        values = [
            f"#{row.frame_index}",
            f"{row.label} {row.message_id_text}".strip(),
            row.direction_text,
            row.terminal_display or "—",
            row.serial_text,
            row.status_text,
            row.key_line,
        ]
        QApplication.clipboard().setText("\t".join(values))
        self._set_status("已复制整行（制表符分隔）")
        return True

    def copy_raw_hex(self, frame_index: int) -> bool:
        if self.report is None:
            return False
        frame = self.report.frames.get(frame_index)
        if frame is None:
            return False
        raw = bytes(frame.raw or b"")
        QApplication.clipboard().setText(spaced_hex_bytes(raw))
        self._set_status(f"已复制原始字节（{len(raw)} B）")
        return True

    def copy_key_readings(self) -> bool:
        if self.selected_frame_index is None:
            self._set_status("没有选中消息")
            return False
        row = self._row_for(self.selected_frame_index)
        if row is None:
            self._set_status("没有选中消息")
            return False
        QApplication.clipboard().setText(row.key_line)
        self._set_status(f"已复制关键读数：#{row.frame_index} {row.label}")
        return True

    def copy_hex_view(self) -> None:
        data = self.detail_panel.hex_view.data()
        QApplication.clipboard().setText(spaced_hex_bytes(data))
        self._set_status(f"已复制字节视图（{len(data)} B）")

    def show_fields_for(self, frame_index: int) -> bool:
        ok = self.select_event(frame_index)
        self.detail_panel.set_current_tab("fields")
        return ok

    def show_hex_for(self, frame_index: int) -> bool:
        ok = self.select_event(frame_index)
        self.detail_panel.set_current_tab("hex")
        return ok

    def filter_only_type(self, label: str) -> None:
        if label:
            self.set_filter(f"type:{label}")

    def locate_relation(self, frame_index: int) -> int | None:
        if self.report is None:
            return None
        event = self.report.event(frame_index)
        if event is None:
            return None
        relations = [r for r in self.report.relations
                     if r.request_event == event.id or r.response_event == event.id]
        if not relations:
            return None
        rel = next((r for r in relations if r.status == "confirmed"), relations[0])
        other_id = (rel.response_event if rel.request_event == event.id
                    else rel.request_event)
        target_frame = None
        for e in self.report.events:
            if e.id == other_id:
                target_frame = e.frame_index
                break
        if target_frame is None:
            return None
        if self.proxy.proxy_row_for(target_frame) is None:
            self.clear_criteria()
        self.select_event(target_frame)
        self._set_status(
            f"字段匹配：#{frame_index} → #{target_frame}（仅证明协议字段指向请求）")
        return target_frame

    def create_row_menu(self, frame_index: int, column: int = 6) -> QMenu:
        menu = QMenu(self)
        row = self._row_for(frame_index)
        has_row = row is not None and self.report is not None
        has_frame = has_row and frame_index in self.report.frames
        column = max(0, min(len(MessageTableModel.COLUMNS) - 1, int(column)))
        col_title = MessageTableModel.COLUMNS[column][0]

        def add(text, handler, enabled=True, tip=None, shortcut=None):
            act = menu.addAction(text)
            act.triggered.connect(lambda checked=False: handler())
            act.setEnabled(bool(enabled))
            if tip:
                act.setToolTip(tip)
            if shortcut:
                act.setShortcut(QKeySequence(shortcut))
            return act

        add(f"复制单元格（{col_title}）",
            lambda: self.copy_cell(frame_index, column), has_row,
            shortcut="Ctrl+C" if column == 6 else None)
        add("复制整行（制表符分隔）",
            lambda: self.copy_row_tsv(frame_index), has_row)
        add("复制原始字节（十六进制）",
            lambda: self.copy_raw_hex(frame_index), has_frame)
        menu.addSeparator()
        add("查看该帧字段明细",
            lambda: self.show_fields_for(frame_index), has_row)
        add("查看该帧原始字节",
            lambda: self.show_hex_for(frame_index), has_row)
        menu.addSeparator()
        add("仅显示该消息类型",
            lambda: self.filter_only_type(row.label if row else ""),
            has_row and bool(row.label if row else ""))
        add("定位字段匹配 / 关联帧",
            lambda: self.locate_relation(frame_index),
            has_row and bool(self._relation_target(frame_index)),
            tip="该帧没有字段匹配关联")
        return menu

    def _relation_target(self, frame_index: int) -> int | None:
        if self.report is None:
            return None
        event = self.report.event(frame_index)
        if event is None:
            return None
        relations = [r for r in self.report.relations
                     if r.request_event == event.id or r.response_event == event.id]
        if not relations:
            return None
        for r in relations:
            other = (r.response_event if r.request_event == event.id
                     else r.request_event)
            for e in self.report.events:
                if e.id == other:
                    return e.frame_index
        return None

    def _show_row_menu(self, pos) -> None:
        index = self.message_view.indexAt(pos)
        if not index.isValid():
            return
        row = self.proxy.row_at(index.row())
        if row is None:
            return
        self._select_proxy_row(index.row())
        menu = self.create_row_menu(row.frame_index, index.column())
        menu.popup(self.message_view.viewport().mapToGlobal(pos))

    # ---------------------------------------------------------- detail linkage
    def _on_reading_activated(self, row: int) -> None:
        detail = self.detail_panel.detail
        rows = self.detail_panel.readings_model.rows
        if detail is None or row < 0 or row >= len(rows):
            return
        r = rows[row]
        self._last_reading_text = None
        if r.kind == "relation":
            self._set_status(f"{r.value} · 仅证明协议字段指向请求")
            return
        if r.kind in ("item", "candidate"):
            if r.decoded_span is not None:
                # DetailPanel emits fieldSelected right after this signal;
                # remember the reading label so the final status has both.
                self._last_reading_text = f"已选读数：{r.label}"
            self._set_status(f"已选读数：{r.label} = {r.value[:100]}")

    def _on_field_selected(self, row: int) -> None:
        detail = self.detail_panel.detail
        extra = self._last_reading_text
        self._last_reading_text = None
        if detail is None or row < 0 or row >= len(detail.fields):
            if extra and detail is not None:
                # Reading linked to no field: keep the reading context.
                self._set_status(f"{extra} · 该读数缺少对应字段映射")
            else:
                self._set_status("已取消字段定位")
            return
        f = detail.fields[row]
        if f.decoded_span is None:
            text = f"已定位字段：{f.name}（无字节区间）"
        elif not detail.mapping_ok:
            text = f"已定位字段：{f.name} · 该帧缺少字节映射，仅定位字段行"
        else:
            s, e = f.decoded_span
            text = f"已定位字段：{f.name} · 字节区间 [{s},{e})"
        if extra:
            text = f"{extra} · {text}"
        self._set_status(text)

    # --------------------------------------------------------------- banner
    def _on_banner_action(self) -> None:
        if self.banner_bar.kind != "info" or self.report is None:
            return
        expanded = not self.banner_bar.expanded
        self.banner_bar.expanded = expanded
        self.banner_bar.set_action_text(
            "收起输入提示" if expanded else "查看输入提示")
        if expanded:
            msgs = [m for m in (self.report.input_messages or []) if m]
            text = "；".join(msgs) if msgs else "无额外输入提示。"
            self.banner_bar.set_detail_expanded(text)
        else:
            self.banner_bar.set_detail_expanded(
                no_frames_banner(self.report)[1])

    # ----------------------------------------------------------- paste panel
    def show_paste(self) -> None:
        self.paste_panel.show()
        self.paste_edit.setFocus()

    def hide_paste(self) -> None:
        self.paste_panel.hide()

    def toggle_paste(self) -> None:
        if self.paste_panel.isVisible():
            self.hide_paste()
        else:
            self.show_paste()

    # --------------------------------------------------- sidebar & detail split
    def set_sidebar_collapsed(self, collapsed: bool) -> None:
        collapsed = bool(collapsed)
        was = self._sidebar_collapsed
        self._sidebar_collapsed = collapsed
        self.overview_panel.set_collapsed(collapsed)
        total = self.main_splitter.width() - self.main_splitter.handleWidth()
        if total <= 0:
            total = 1400 - 1
        width = _S["sidebar_collapsed_w"] if collapsed else _S["sidebar_w"]
        self.main_splitter.setSizes([max(100, total - width), width])
        if collapsed and not was:
            self._set_status("侧栏已折叠 · 主表获得更多横向空间")
        elif not collapsed and was:
            self._set_status("已展开核对概览")

    def set_detail_visible(self, visible: bool) -> None:
        visible = bool(visible)
        if visible == self._detail_visible:
            return
        self._detail_visible = visible
        if visible:
            self.detail_splitter.show()
            self.detail_splitter.set_detail_height(
                self._hidden_detail_height or _S["detail_default_h"])
            self.summary_bar.set_link_text("收起明细")
        else:
            h = self.detail_splitter.detail_height()
            if h > 0:
                self._hidden_detail_height = h
            self.detail_panel.hide()
            self.summary_bar.set_link_text("展开明细")
        self._sync_detail_visibility()

    # ---------------------------------------------------------------- file close
    def close_file(self) -> None:
        if self.controller.active():
            self._parsing = False
            self.controller.cancel()
        self._parsing = False
        self.capture = None
        self.report = None
        self.insight = None
        self.rows = ()
        self.summary_text = ""
        self.selected_frame_index = None
        self.error_message = ""
        self._filter_key = None
        self.query = EMPTY_QUERY
        self.show_all_unknowns = False
        self._last_reading_text = None
        self._criteria_status_override = None
        self.search_edit.blockSignals(True)
        self.search_edit.clear()
        self.search_edit.blockSignals(False)
        self._search_timer.stop()
        self.message_model.set_loading(False)
        self.message_model.set_rows(())
        self.message_view.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection)
        self.proxy.blockSignals(True)
        try:
            self.proxy.set_filter_key(None)
            self.proxy.set_query(EMPTY_QUERY)
        finally:
            self.proxy.blockSignals(False)
        self.detail_panel.clear()
        self.detail_panel.set_detail(None)
        self._sync_detail_visibility()
        self.overview_panel.set_overview(Overview((), "", "", None))
        self.banner_bar.clear()
        self.topbar.clear_file()
        self.summary_bar.set_summary("", (), "info")
        self.filter_bar.set_state(0, 0, None, "", "")
        self.pages.setCurrentWidget(self.welcome_view)
        self.progress_bar.hide()
        self.parsing_banner.hide()
        self._parse_ok_reset()
        self._update_actions()
        self._set_status("就绪 · 拖入或打开一个日志开始核对")

    def _parse_ok_reset(self) -> None:
        self._paste_generation = 0
        self._last_parse_ok = False

    # ---------------------------------------------------------------- drag/drop
    def _show_overlay_for(self, paths: list[str]) -> None:
        self.drop_overlay.setGeometry(self.centralWidget().rect())
        self.drop_overlay.show_for(paths[0])
        self.drop_overlay.raise_()
        self.drop_overlay.show()

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        paths = supported_drop_paths(event.mimeData())
        if not paths:
            event.ignore()
            return
        event.acceptProposedAction()
        self._drop_paths = paths
        self._show_overlay_for(paths)
        self._set_status("正在等待拖放…")

    def dragMoveEvent(self, event) -> None:  # noqa: N802
        paths = supported_drop_paths(event.mimeData())
        if not paths:
            event.ignore()
            return
        event.acceptProposedAction()
        self._drop_paths = paths
        self._show_overlay_for(paths)

    def dragLeaveEvent(self, event) -> None:  # noqa: N802
        self.drop_overlay.hide_overlay()
        self._drop_paths = []
        self._refresh_idle_status()

    def dropEvent(self, event) -> None:  # noqa: N802
        paths = supported_drop_paths(event.mimeData())
        self.drop_overlay.hide_overlay()
        self._drop_paths = []
        if not paths:
            event.ignore()
            return
        event.acceptProposedAction()
        if len(paths) > 1:
            self._ignored_drop_count = len(paths) - 1
        self.open_path(paths[0])

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        cw = self.centralWidget()
        if cw is not None and getattr(self, "drop_overlay", None) is not None:
            self.drop_overlay.setGeometry(cw.rect())

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.controller is not None:
            self.controller.cancel()
            self.controller.wait_for_idle(5000)
        super().closeEvent(event)


def create_application(argv=None) -> QApplication:
    os.environ.setdefault(
        "QT_QPA_PLATFORM", "windows" if sys.platform == "win32" else "offscreen")
    app = QApplication.instance() or QApplication(argv or sys.argv[:1])
    try:
        if not QFontDatabase.families():
            windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot") or ""
            if windir:
                for name in ("msyh.ttc", "msyhbd.ttc", "consola.ttf",
                             "consolab.ttf", "segoeui.ttf", "seguisym.ttf",
                             "simsun.ttc"):
                    path = os.path.join(windir, "Fonts", name)
                    if os.path.isfile(path):
                        QFontDatabase.addApplicationFont(path)
    except Exception:
        pass
    app.setStyle("Fusion")
    app.setStyleSheet(theme.build_qss())
    try:
        app.setWindowIcon(icon.app_icon())
    except Exception:
        pass
    return app


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--smoke" in argv:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = create_application([sys.argv[0]])
        w = WorkbenchWindow(app)
        w.show()
        w.analyze_text(sample_legacy_log())
        ok = w.wait_for_parse(10000)
        assert ok and w.report is not None and w.proxy.rowCount() == 1
        assert APP_NAME in w.windowTitle() and f"V{VERSION}" in w.windowTitle()
        # 0x9101 (JT/T 1078 draft real-time AV request) must decode as reference
        from ..samples import sample_1078_9101_log
        w.analyze_text(sample_1078_9101_log())
        ok2 = w.wait_for_parse(10000)
        assert ok2 and w.proxy.rowCount() == 1
        assert w.rows[0].status == "reference", w.rows[0].status
        assert "0x9101" in w.rows[0].message_id_text
        # Version history must be readable (CHANGELOG bundled in frozen builds)
        from . import changelog
        assert changelog.load_sections(), "CHANGELOG.md not found"
        print("compact workbench smoke OK")
        w.close()
        return 0
    app = create_application([sys.argv[0]] + argv)
    w = WorkbenchWindow(app)
    w.show()
    for arg in argv:
        if not arg.startswith("-") and os.path.isfile(arg):
            w.open_path(arg)
            break
    return app.exec()
