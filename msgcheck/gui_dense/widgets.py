"""Widgets for the compact reference-style workbench."""
from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Sequence

from PySide6.QtCore import QEvent, QRect, QSize, Qt, Signal
from PySide6.QtGui import QColor, QKeySequence, QPainter, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QListView, QMenu, QPlainTextEdit, QPushButton, QSizePolicy, QSplitter,
    QSplitterHandle, QStackedWidget, QTableView, QToolButton, QVBoxLayout,
    QWidget,
)

from .. import APP_NAME, VERSION
from ..presentation import (
    BYTE_DELIMITER_NOTE, EventDetail, MetricChip, Overview,
    ReadingRow, field_for_byte, find_field_for_span, hex_note_for_byte,
    hex_note_for_field, primary_span_to_raw_span,
)
from . import theme
from .delegates import FieldNameDelegate, OverviewItemDelegate, RowAccentDelegate
from .hexview import HexView
from .models import FieldsTableModel, OverviewModel, ReadingsTableModel


def repolish(widget: QWidget) -> None:
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


class ChipButton(QPushButton):
    chipClicked = Signal(str)

    def __init__(self, chip: MetricChip, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("metricChip")
        self.chip = chip
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clicked.connect(self._on_clicked)
        self.set_chip(chip)

    def set_chip(self, chip: MetricChip) -> None:
        self.chip = chip
        self.setText(chip.text)
        self.setProperty("tone", chip.tone or "default")
        self.setProperty("active", "true" if chip.active else "false")
        self.setEnabled(bool(chip.key))
        tip = f"点击筛选：{chip.text}" if chip.key else chip.text
        self.setToolTip(tip)
        repolish(self)

    def _on_clicked(self) -> None:
        if self.isEnabled() and self.chip.key:
            self.chipClicked.emit(self.chip.key)


class TopBar(QFrame):
    openClicked = Signal()
    pasteClicked = Signal()
    searchTextChanged = Signal(str)
    searchReturnPressed = Signal()
    copySummaryClicked = Signal()
    exportSummaryTriggered = Signal()
    exportJsonTriggered = Signal()
    closeFileClicked = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("topbar")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(8, 4, 8, 4)
        lay.setSpacing(6)

        self.open_button = QPushButton("打开日志…", self)
        self.open_button.setProperty("primary", "true")
        self.open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_button.clicked.connect(self.openClicked)

        self.paste_button = QPushButton("粘贴", self)
        self.paste_button.setToolTip("粘贴日志文本 (Ctrl+V)")
        self.paste_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.paste_button.clicked.connect(self.pasteClicked)

        self.file_chip = QFrame(self)
        self.file_chip.setObjectName("fileChip")
        fc = QHBoxLayout(self.file_chip)
        fc.setContentsMargins(9, 0, 4, 0)
        fc.setSpacing(7)
        self.file_name_label = QLabel("", self.file_chip)
        self.file_name_label.setObjectName("fileName")
        self.file_meta_label = QLabel("", self.file_chip)
        self.file_meta_label.setObjectName("fileMeta")
        self.close_file_button = QToolButton(self.file_chip)
        self.close_file_button.setObjectName("fileCloseButton")
        self.close_file_button.setText("✕")
        self.close_file_button.setToolTip("关闭当前文件")
        self.close_file_button.clicked.connect(self.closeFileClicked)
        fc.addWidget(self.file_name_label)
        fc.addWidget(self.file_meta_label)
        fc.addWidget(self.close_file_button)
        self.file_chip.hide()

        self.search_box = QFrame(self)
        self.search_box.setObjectName("searchBox")
        sb = QHBoxLayout(self.search_box)
        sb.setContentsMargins(8, 0, 6, 0)
        sb.setSpacing(6)
        self.search_icon = QLabel("⌕", self.search_box)
        self.search_icon.setObjectName("searchIcon")
        self.search_edit = QLineEdit(self.search_box)
        self.search_edit.setObjectName("searchEdit")
        self.search_edit.setPlaceholderText(
            "搜索 类型 / ID / 流水 / 终端 / 状态…  (Ctrl+F)")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setMinimumWidth(200)
        self.search_edit.installEventFilter(self)
        self.search_keycap = QLabel("Ctrl F", self.search_box)
        self.search_keycap.setObjectName("searchKeycap")
        self.search_keycap.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sb.addWidget(self.search_icon)
        sb.addWidget(self.search_edit, 1)
        sb.addWidget(self.search_keycap)
        self.search_box.setFixedWidth(390)
        self.search_box.setToolTip(
            "支持前缀语法：类型: / ID: / 流水: / 终端: / 状态:（不区分大小写，多词为 AND）")
        self.search_edit.textChanged.connect(self.searchTextChanged)
        self.search_edit.returnPressed.connect(self.searchReturnPressed)

        self.copy_summary_button = QPushButton("复制摘要", self)
        self.copy_summary_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_summary_button.clicked.connect(self.copySummaryClicked)

        self.export_button = QToolButton(self)
        self.export_button.setText("导出")
        self.export_button.setPopupMode(
            QToolButton.ToolButtonPopupMode.InstantPopup)
        self.export_menu = QMenu(self.export_button)
        self.export_summary_action = self.export_menu.addAction("导出摘要…")
        self.export_summary_action.triggered.connect(self.exportSummaryTriggered)
        self.export_json_action = self.export_menu.addAction("导出核对结果 JSON…")
        self.export_json_action.triggered.connect(self.exportJsonTriggered)
        self.export_button.setMenu(self.export_menu)

        lay.addWidget(self.open_button)
        lay.addWidget(self.paste_button)
        lay.addWidget(self.file_chip)
        lay.addWidget(self.search_box)
        lay.addStretch(1)
        lay.addWidget(self.copy_summary_button)
        lay.addWidget(self.export_button)

    def eventFilter(self, obj, event) -> bool:  # noqa: N802
        if obj is self.search_edit:
            if event.type() == QEvent.Type.FocusIn:
                self.search_box.setProperty("focused", "true")
                repolish(self.search_box)
            elif event.type() == QEvent.Type.FocusOut:
                self.search_box.setProperty("focused", "false")
                repolish(self.search_box)
        return super().eventFilter(obj, event)

    def set_file(self, name: str, meta: str, tooltip: str) -> None:
        self.file_name_label.setText(name)
        self.file_meta_label.setText(meta)
        self.file_chip.setToolTip(tooltip)
        self.file_chip.show()

    def clear_file(self) -> None:
        self.file_name_label.setText("")
        self.file_meta_label.setText("")
        self.file_chip.hide()

    def set_search_text(self, text: str) -> None:
        self.search_edit.blockSignals(True)
        self.search_edit.setText(text)
        self.search_edit.blockSignals(False)

    def search_text(self) -> str:
        return self.search_edit.text()


class PastePanel(QFrame):
    validateRequested = Signal()
    clearRequested = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("pastePanel")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 7, 8, 8)
        lay.setSpacing(6)
        self.paste_edit = QPlainTextEdit(self)
        self.paste_edit.setObjectName("pasteEdit")
        self.paste_edit.setPlaceholderText(
            "粘贴十六进制或串口/Text/Hand 文本…（Ctrl+Enter 核对）")
        lay.addWidget(self.paste_edit)
        row = QHBoxLayout()
        row.setSpacing(6)
        self.hint_label = QLabel(
            "支持十六进制、串口日志行、Text/Hand 片段；核对成功后自动收起 · Ctrl+Enter 核对",
            self)
        self.hint_label.setObjectName("pasteHint")
        self.clear_button = QPushButton("清空", self)
        self.clear_button.clicked.connect(self.clearRequested)
        self.validate_button = QPushButton("核对粘贴内容", self)
        self.validate_button.setProperty("primary", "true")
        self.validate_button.clicked.connect(self.validateRequested)
        row.addWidget(self.hint_label)
        row.addStretch(1)
        row.addWidget(self.clear_button)
        row.addWidget(self.validate_button)
        lay.addLayout(row)
        self._shortcut = QShortcut(QKeySequence("Ctrl+Return"), self.paste_edit)
        self._shortcut.setContext(Qt.ShortcutContext.WidgetShortcut)
        self._shortcut.activated.connect(self.validateRequested)
        self._shortcut_enter = QShortcut(QKeySequence("Ctrl+Enter"), self.paste_edit)
        self._shortcut_enter.setContext(Qt.ShortcutContext.WidgetShortcut)
        self._shortcut_enter.activated.connect(self.validateRequested)

    def show_panel(self) -> None:
        self.show()
        self.paste_edit.setFocus()

    def hide_panel(self) -> None:
        self.hide()


class SummaryBar(QFrame):
    chipClicked = Signal(str)
    linkClicked = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("summaryBar")
        self._tone = "info"
        self.setProperty("tone", "info")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 3, 10, 3)
        lay.setSpacing(10)
        self.dot_label = QLabel(self)
        self.dot_label.setObjectName("summaryDot")
        self.dot_label.setProperty("tone", "info")
        self.dot_label.setFixedSize(8, 8)
        self.headline_label = QLabel("", self)
        self.headline_label.setObjectName("summaryHeadline")
        self.headline_label.setProperty("tone", "info")
        self.chip_bar = QWidget(self)
        self.chip_layout = QHBoxLayout(self.chip_bar)
        self.chip_layout.setContentsMargins(0, 0, 0, 0)
        self.chip_layout.setSpacing(6)
        self.link_button = QToolButton(self)
        self.link_button.setObjectName("linkButton")
        self.link_button.setText("收起明细")
        self.link_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.link_button.clicked.connect(self.linkClicked)
        self.chip_buttons: list[ChipButton] = []
        lay.addWidget(self.dot_label)
        lay.addWidget(self.headline_label)
        lay.addWidget(self.chip_bar)
        lay.addStretch(1)
        lay.addWidget(self.link_button)

    @property
    def headline_text(self) -> str:
        return self.headline_label.text()

    @property
    def tone(self) -> str:
        return self._tone

    def _set_tone(self, tone: str) -> None:
        if tone not in theme.SUMMARY_COLORS:
            tone = "info"
        self._tone = tone
        for w in (self, self.dot_label, self.headline_label):
            w.setProperty("tone", tone)
            repolish(w)

    def set_summary(self, headline: str, chips: Sequence[MetricChip],
                    tone: str) -> None:
        self._set_tone(tone)
        self.headline_label.setText(headline)
        self.set_chips(chips)

    def set_chips(self, chips: Sequence[MetricChip]) -> None:
        for btn in self.chip_buttons:
            self.chip_layout.removeWidget(btn)
            btn.hide()
            btn.setParent(None)
            btn.deleteLater()
        self.chip_buttons = []
        for chip in chips:
            btn = ChipButton(chip, self.chip_bar)
            btn.chipClicked.connect(self.chipClicked)
            self.chip_layout.addWidget(btn)
            self.chip_buttons.append(btn)

    def set_link_text(self, text: str) -> None:
        self.link_button.setText(text)


class FilterTag(QFrame):
    close_requested = Signal()

    def __init__(self, text: str, kind: str = "filter", parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("filterTag")
        self.kind = kind
        lay = QHBoxLayout(self)
        lay.setContentsMargins(6, 0, 2, 0)
        lay.setSpacing(4)
        self.label = QLabel(text, self)
        self.label.setObjectName("filterTagLabel")
        self.close_button = QToolButton(self)
        self.close_button.setObjectName("filterTagClose")
        self.close_button.setText("✕")
        self.close_button.setToolTip("清除此条件")
        self.close_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_button.clicked.connect(self.close_requested)
        lay.addWidget(self.label)
        lay.addWidget(self.close_button)

    def text(self) -> str:
        return self.label.text()

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(80, 20)


class FilterBar(QFrame):
    clearFilterRequested = Signal()
    clearSearchRequested = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("tableTabs")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(6)
        self.tab_label = QLabel("消息表 (0)", self)
        self.tab_label.setObjectName("tableTab")
        self.tag_bar = QWidget(self)
        self.tag_layout = QHBoxLayout(self.tag_bar)
        self.tag_layout.setContentsMargins(0, 0, 0, 0)
        self.tag_layout.setSpacing(4)
        self.count_label = QLabel("", self)
        self.count_label.setObjectName("countNote")
        self.sort_note_label = QLabel("点击表头排序 · 右键复制", self)
        self.sort_note_label.setObjectName("sortNote")
        self.tags: list[FilterTag] = []
        lay.addWidget(self.tab_label)
        lay.addWidget(self.tag_bar)
        lay.addWidget(self.count_label)
        lay.addStretch(1)
        lay.addWidget(self.sort_note_label)

    def set_state(self, total: int, shown: int, filter_key: str | None,
                  filter_text: str, query_text: str) -> None:
        for tag in self.tags:
            self.tag_layout.removeWidget(tag)
            tag.hide()
            tag.setParent(None)
            tag.deleteLater()
        self.tags = []
        has_filter = bool(filter_text)
        has_query = bool(query_text)
        if has_filter:
            tag = FilterTag(filter_text, "filter", self.tag_bar)
            tag.close_requested.connect(self.clearFilterRequested)
            self.tag_layout.addWidget(tag)
            self.tags.append(tag)
        if has_query:
            tag = FilterTag(f"搜索：{query_text}", "search", self.tag_bar)
            tag.close_requested.connect(self.clearSearchRequested)
            self.tag_layout.addWidget(tag)
            self.tags.append(tag)
        if has_filter or has_query:
            self.tab_label.setText("消息表")
            self.count_label.setText(f"显示 {shown} / {total} 条")
            if has_filter and not has_query:
                self.sort_note_label.setText("Esc 清除筛选 · F8 下一条异常")
            else:
                self.sort_note_label.setText("Ctrl+F 聚焦搜索 · Esc 清除")
        else:
            self.tab_label.setText(f"消息表 ({total})")
            self.count_label.setText("")
            self.sort_note_label.setText("点击表头排序 · 右键复制")

    def tag_texts(self) -> list[str]:
        return [t.text() for t in self.tags]

    def count_text(self) -> str:
        return self.count_label.text()

    def close_tag(self, index: int) -> None:
        if 0 <= index < len(self.tags):
            tag = self.tags[index]
            if tag.kind == "filter":
                self.clearFilterRequested.emit()
            else:
                self.clearSearchRequested.emit()


class BannerBar(QFrame):
    actionTriggered = Signal()
    closed = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("bannerBar")
        self.setProperty("kind", "info")
        self.expanded = False
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.setSpacing(10)
        self.icon_label = QLabel("ⓘ", self)
        self.icon_label.setObjectName("bannerIcon")
        self.icon_label.setProperty("kind", "info")
        text_col = QVBoxLayout()
        text_col.setSpacing(1)
        self.title_label = QLabel("", self)
        self.title_label.setObjectName("bannerTitle")
        self.title_label.setProperty("kind", "info")
        self.detail_label = QLabel("", self)
        self.detail_label.setObjectName("bannerDetail")
        self.detail_label.setProperty("kind", "info")
        self.detail_label.setWordWrap(True)
        text_col.addWidget(self.title_label)
        text_col.addWidget(self.detail_label)
        self.action_button = QPushButton("", self)
        self.action_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.action_button.clicked.connect(self.actionTriggered)
        self.close_button = QToolButton(self)
        self.close_button.setObjectName("bannerClose")
        self.close_button.setText("✕")
        self.close_button.clicked.connect(self._on_closed)
        self.close_button.hide()
        lay.addWidget(self.icon_label, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(text_col, 1)
        lay.addWidget(self.action_button, 0, Qt.AlignmentFlag.AlignTop)
        lay.addWidget(self.close_button, 0, Qt.AlignmentFlag.AlignTop)
        self.hide()

    @property
    def kind(self) -> str:
        return self.property("kind") or "info"

    @property
    def title_text(self) -> str:
        return self.title_label.text()

    @property
    def detail_text(self) -> str:
        return self.detail_label.text()

    def _apply_kind(self, kind: str) -> None:
        self.setProperty("kind", kind)
        for w in (self.icon_label, self.title_label, self.detail_label):
            w.setProperty("kind", kind)
            repolish(w)
        repolish(self)

    def show_info(self, title: str, detail: str, *,
                  action_text: str | None = None) -> None:
        self._apply_kind("info")
        self.icon_label.setText("ⓘ")
        self.title_label.setText(title)
        self.detail_label.setText(detail)
        self.expanded = False
        if action_text:
            self.action_button.setText(action_text)
            self.action_button.show()
        else:
            self.action_button.hide()
        self.show()
        self._set_banner_margins()

    def show_danger(self, title: str, detail: str) -> None:
        self._apply_kind("danger")
        self.icon_label.setText("⚠")
        self.title_label.setText(title)
        self.detail_label.setText(detail)
        self.expanded = False
        self.action_button.hide()
        self.show()
        self._set_banner_margins()

    def clear(self) -> None:
        self.title_label.setText("")
        self.detail_label.setText("")
        self.expanded = False
        self.hide()
        self._set_banner_margins()

    def set_detail_expanded(self, text: str) -> None:
        self.detail_label.setText(text)

    def set_action_text(self, text: str) -> None:
        self.action_button.setText(text)

    def _set_banner_margins(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        hidden = self.isHidden()
        lay = parent.layout()
        if lay is not None:
            if hidden:
                lay.setContentsMargins(0, 0, 0, 0)
            else:
                lay.setContentsMargins(8, 6, 8, 4)
        if parent.objectName() == "bannerWrap":
            if hidden:
                parent.hide()
            else:
                parent.show()

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        if not self.isHidden():
            self._set_banner_margins()

    def hideEvent(self, event) -> None:  # noqa: N802
        super().hideEvent(event)
        self._set_banner_margins()

    def _on_closed(self) -> None:
        self.hide()
        self.closed.emit()


class ParsingBanner(QFrame):
    cancelClicked = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("parsingBanner")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 5, 10, 5)
        lay.setSpacing(9)
        self.spinner_label = QLabel("◌", self)
        self.spinner_label.setObjectName("parsingSpinner")
        self.label = QLabel("", self)
        self.label.setObjectName("parsingLabel")
        self.cancel_button = QToolButton(self)
        self.cancel_button.setObjectName("parsingCancel")
        self.cancel_button.setText("取消")
        self.cancel_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_button.clicked.connect(self.cancelClicked)
        lay.addWidget(self.spinner_label)
        lay.addWidget(self.label, 1)
        lay.addWidget(self.cancel_button)
        self.hide()

    def set_text(self, text: str) -> None:
        self.label.setText(text)


class DropOverlay(QFrame):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("dropOverlay")
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addStretch(1)
        row = QHBoxLayout()
        row.addStretch(1)
        box = QFrame(self)
        box.setObjectName("dropOverlayBox")
        bl = QVBoxLayout(box)
        bl.setContentsMargins(30, 20, 30, 20)
        bl.setSpacing(4)
        self.big_label = QLabel("松开以核对日志", box)
        self.big_label.setObjectName("dropOverlayBig")
        self.big_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.small_label = QLabel("", box)
        self.small_label.setObjectName("dropOverlaySmall")
        self.small_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        bl.addWidget(self.big_label)
        bl.addWidget(self.small_label)
        row.addWidget(box)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        self.hide()

    def show_for(self, path: str) -> None:
        big = "松开以核对日志"
        name = os.path.basename(path)
        parts = [name]
        try:
            size = os.path.getsize(path)
        except OSError:
            size = None
        if size is not None:
            parts.append(_size_text(size))
        parts.append("只读，不修改原文件")
        self.big_label.setText(big)
        self.small_label.setText(" · ".join(parts))

    def hide_overlay(self) -> None:
        self.hide()

    def current_text(self) -> tuple[str, str]:
        return self.big_label.text(), self.small_label.text()


def _size_text(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    return f"{n / 1024:.1f} KB"


@dataclass
class RecentEntry:
    name: str
    path: str
    meta: str
    time: str


class RecentRow(QPushButton):
    activated = Signal(str)

    def __init__(self, entry: RecentEntry, parent=None) -> None:
        super().__init__(parent)
        self.entry = entry
        self.setObjectName("recentRow")
        self.setFlat(True)
        self.setEnabled(bool(entry.path))
        lay = QHBoxLayout(self)
        lay.setContentsMargins(6, 0, 6, 0)
        lay.setSpacing(8)
        name_label = QLabel(entry.name, self)
        name_label.setObjectName("fileName")
        meta_label = QLabel(entry.meta, self)
        meta_label.setObjectName("recentMeta")
        time_label = QLabel(entry.time, self)
        time_label.setObjectName("recentMeta")
        for lbl in (name_label, meta_label, time_label):
            lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        lay.addWidget(name_label)
        lay.addWidget(meta_label)
        lay.addStretch(1)
        lay.addWidget(time_label)
        self.clicked.connect(self._on_clicked)

    def _on_clicked(self) -> None:
        if self.entry.path:
            self.activated.emit(self.entry.path)


class DropZone(QFrame):
    clicked = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("dropZone")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(2)
        self.icon_label = QLabel("⇩", self)
        self.icon_label.setObjectName("dzIcon")
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.main_label = QLabel("把日志拖到这里，或点击「打开日志…」", self)
        self.main_label.setObjectName("dzMain")
        self.main_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sub_label = QLabel(
            "支持 .rtf / .rft / .txt / .log · 纯内存解析，不写缓存与临时文件", self)
        self.sub_label.setObjectName("dzSub")
        self.sub_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        for lbl in (self.icon_label, self.main_label, self.sub_label):
            lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        lay.addWidget(self.icon_label)
        lay.addWidget(self.main_label)
        lay.addWidget(self.sub_label)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class WelcomeView(QFrame):
    dropZoneClicked = Signal()
    recentActivated = Signal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("welcomeView")
        self._recent: list[RecentEntry] = []
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addStretch(1)
        center = QHBoxLayout()
        center.addStretch(1)
        card = QFrame(self)
        card.setObjectName("welcomeCard")
        card.setFixedWidth(700)
        cl = QVBoxLayout(card)
        cl.setContentsMargins(30, 26, 30, 22)
        cl.setSpacing(6)
        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(6)
        self.title_label = QLabel(APP_NAME, card)
        self.title_label.setObjectName("welcomeTitle")
        self.version_label = QLabel(f"V{VERSION} · 离线", card)
        self.version_label.setObjectName("welcomeTitleVersion")
        self.version_label.setAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignBottom)
        title_row.addWidget(self.title_label, 0, Qt.AlignmentFlag.AlignVCenter)
        title_row.addWidget(self.version_label, 0, Qt.AlignmentFlag.AlignBottom)
        title_row.addStretch(1)
        sub = QLabel(
            "面向车载终端日志的离线协议消息诊断：逐条记录独立解码，先给事实与边界，再谈业务结论。",
            card)
        sub.setObjectName("welcomeSub")
        sub.setWordWrap(True)
        self.drop_zone = DropZone(card)
        self.drop_zone.clicked.connect(self.dropZoneClicked)

        grid = QHBoxLayout()
        grid.setSpacing(14)
        card_keys = QFrame(card)
        card_keys.setObjectName("welcomeCard2")
        kl = QVBoxLayout(card_keys)
        kl.setContentsMargins(12, 11, 12, 11)
        kl.setSpacing(4)
        ktitle = _card_title("keys", "常用操作", card_keys)
        kl.addWidget(ktitle)
        for parts in (
            (("Ctrl",), "+", ("O",), "打开日志文件"),
            (("Ctrl",), "+", ("V",), "粘贴日志文本"),
            (("Ctrl",), "+", ("F",), "搜索 / 筛选帧"),
            (("F8",), "/", ("Shift",), "+", ("F8",), "下一条 / 上一条异常"),
            (("Esc",), "清除搜索与筛选条件"),
        ):
            kl.addWidget(_kbd_line(parts, card_keys))

        card_scope = QFrame(card)
        card_scope.setObjectName("welcomeCard2")
        sl = QVBoxLayout(card_scope)
        sl.setContentsMargins(12, 11, 12, 11)
        sl.setSpacing(4)
        stitle = _card_title("scope", "口径与边界", card_scope)
        sl.addWidget(stitle)
        for line in (
            "帧完整 / 校验通过 ≠ 业务成功、终端已收到",
            "字段匹配仅证明协议字段指向某请求",
            "上报“未定位”时，坐标仅为报文原值",
            "不联网、不写注册表、不保存历史",
        ):
            sl.addWidget(_line_label(f"·  {line}", card_scope))
        grid.addWidget(card_keys, 1)
        grid.addWidget(card_scope, 1)

        self.recent_box = QWidget(card)
        self.recent_layout = QVBoxLayout(self.recent_box)
        self.recent_layout.setContentsMargins(0, 8, 0, 0)
        self.recent_layout.setSpacing(2)
        self.recent_title = QLabel("最近使用（仅本次会话，不落盘）", self.recent_box)
        self.recent_title.setObjectName("recentTitle")
        self.recent_layout.addWidget(self.recent_title)
        self._recent_rows: list[RecentRow] = []
        self.recent_box.hide()

        cl.addLayout(title_row)
        cl.addWidget(sub)
        cl.addSpacing(8)
        cl.addWidget(self.drop_zone)
        cl.addSpacing(8)
        cl.addLayout(grid)
        cl.addWidget(self.recent_box)
        center.addWidget(card)
        center.addStretch(1)
        outer.addLayout(center)
        outer.addStretch(1)

    def set_recent(self, entries: Sequence[RecentEntry]) -> None:
        self._recent = list(entries)[:5]
        for row in self._recent_rows:
            self.recent_layout.removeWidget(row)
            row.hide()
            row.setParent(None)
            row.deleteLater()
        self._recent_rows = []
        for entry in self._recent:
            row = RecentRow(entry, self.recent_box)
            row.activated.connect(self.recentActivated)
            self.recent_layout.addWidget(row)
            self._recent_rows.append(row)
        self.recent_box.setVisible(bool(self._recent))

    def recent_entries(self) -> list[RecentEntry]:
        return list(self._recent)

    def plain_text(self) -> str:
        return "\n".join(lbl.text() for lbl in self.findChildren(QLabel))


def _line_label(text: str, parent) -> QLabel:
    lbl = QLabel(text, parent)
    lbl.setObjectName("welcomeCardLine")
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    return lbl


class _CardIcon(QWidget):
    """Small painter-drawn card icon (keyboard or table) — no font dependency."""

    def __init__(self, kind: str, parent=None) -> None:
        super().__init__(parent)
        self.kind = kind
        self.setFixedSize(14, 12)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        color = QColor(theme.TOKENS["text-3"])
        pen = painter.pen()
        pen.setColor(color)
        pen.setWidthF(1.0)
        painter.setPen(pen)
        w, h = self.width(), self.height()
        if self.kind == "keys":
            painter.drawRoundedRect(QRect(0, 1, w - 1, h - 2), 2, 2)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(color)
            for row in (3, 6):
                for col in (2, 5, 8):
                    painter.drawRect(QRect(col, row, 2, 2))
            painter.drawRect(QRect(4, 8, 6, 1))
        else:
            painter.drawRect(QRect(0, 1, w - 1, h - 2))
            painter.fillRect(QRect(0, 1, w - 1, 3), color)
            painter.setPen(QColor(theme.TOKENS["surface"]))
            for row in (5, 8):
                painter.drawLine(2, row, w - 3, row)
        painter.end()


def _card_title(kind: str, text: str, parent) -> QWidget:
    row = QWidget(parent)
    lay = QHBoxLayout(row)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(5)
    icon = _CardIcon(kind, row)
    lbl = QLabel(text, row)
    lbl.setObjectName("welcomeCardTitle")
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lay.addWidget(icon, 0, Qt.AlignmentFlag.AlignVCenter)
    lay.addWidget(lbl, 0, Qt.AlignmentFlag.AlignVCenter)
    lay.addStretch(1)
    row.title_label = lbl
    return row


def _kbd_line(items, parent) -> QWidget:
    """One shortcut line rendered as <kbd> keycaps plus plain description text."""
    row = QWidget(parent)
    lay = QHBoxLayout(row)
    lay.setContentsMargins(0, 0, 0, 1)
    lay.setSpacing(3)
    bullet = QLabel("·", row)
    bullet.setObjectName("welcomeBullet")
    lay.addWidget(bullet)
    for item in items:
        if isinstance(item, tuple):
            for key in item:
                cap = QLabel(key, row)
                cap.setObjectName("kbdKey")
                cap.setAlignment(Qt.AlignmentFlag.AlignCenter)
                lay.addWidget(cap)
        else:
            lbl = QLabel(item, row)
            lbl.setObjectName("welcomeKeySep")
            lbl.setTextFormat(Qt.TextFormat.PlainText)
            lay.addWidget(lbl)
    lay.addStretch(1)
    return row


class _DetailHandle(QSplitterHandle):
    """1px top border + centred 34×3 rounded drag grip (mockup theme.css)."""

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        w, h = self.width(), self.height()
        painter.fillRect(0, 0, w, h, QColor(theme.TOKENS["bg"]))
        painter.fillRect(0, 0, w, 1, QColor(theme.TOKENS["border"]))
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(theme.EXTRA["grab_bar"]))
        grip_w, grip_h = 34, 3
        x = (w - grip_w) // 2
        y = 1
        painter.drawRoundedRect(QRect(x, y, grip_w, grip_h), 2, 2)
        painter.end()


class DetailSplitter(QSplitter):
    DEFAULT_HEIGHT = theme.SIZES["detail_default_h"]
    MIN_HEIGHT = theme.SIZES["detail_min_h"]
    MAX_RATIO = theme.SIZES["detail_max_ratio"]

    def __init__(self, parent=None) -> None:
        super().__init__(Qt.Orientation.Vertical, parent)
        self.setObjectName("detailSplitter")
        self.setChildrenCollapsible(False)
        self.setHandleWidth(5)
        self.setStretchFactor(0, 1)
        self.setStretchFactor(1, 0)
        self._clamping = False
        self._desired_detail = self.DEFAULT_HEIGHT
        self.setSizes([1000, self.DEFAULT_HEIGHT])

    def createHandle(self):  # noqa: N802
        return _DetailHandle(self.orientation(), self)

    def addWidget(self, widget: QWidget) -> None:  # noqa: N802
        super().addWidget(widget)
        if self.count() == 2:
            widget.setMinimumHeight(self.MIN_HEIGHT)

    def max_detail_height(self) -> int:
        return max(self.MIN_HEIGHT, int(self.height() * self.MAX_RATIO))

    def _clamp_detail(self, detail_h: int) -> int:
        return max(self.MIN_HEIGHT, min(self.max_detail_height(), int(detail_h)))

    def detail_height(self) -> int:
        sizes = self.sizes()
        return sizes[1] if len(sizes) > 1 else 0

    def set_detail_height(self, h: int) -> None:
        total = self.height() - self.handleWidth()
        if total <= 0:
            total = sum(self.sizes()) or (int(h) + 100)
        detail = min(self._clamp_detail(h), max(self.MIN_HEIGHT, total))
        self._desired_detail = detail
        self.setSizes([max(0, total - detail), detail])

    def moveSplitter(self, pos: int, index: int) -> None:  # noqa: N802
        if (self.orientation() == Qt.Orientation.Vertical and index == 1
                and self.count() > 1):
            total = self.height() - self.handleWidth()
            if total > 0:
                detail = total - int(pos)
                clamped = self._clamp_detail(detail)
                self._desired_detail = clamped
                super().moveSplitter(max(0, total - clamped), index)
                return
        super().moveSplitter(pos, index)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        if self._clamping or self.count() < 2 or self.height() <= 0:
            return
        if self.widget(0) is None or not self.widget(0).isVisible():
            return
        if self.widget(1) is not None and self.widget(1).isHidden():
            return
        sizes = self.sizes()
        if len(sizes) < 2 or sum(sizes) <= 0:
            return
        total = self.height() - self.handleWidth()
        if total <= 0:
            return
        target = min(self._clamp_detail(self._desired_detail),
                     max(self.MIN_HEIGHT, total))
        cur = sizes[1]
        if abs(cur - target) > 0:
            self._clamping = True
            try:
                self.setSizes([max(0, total - target), target])
            finally:
                self._clamping = False


class DetailPanel(QFrame):
    readingActivated = Signal(int)
    fieldSelected = Signal(int)
    hexByteClicked = Signal(int)
    copyHexRequested = Signal()
    tabChanged = Signal(str)

    DEFAULT_NOTE = "选择字段或点击字节可定位"
    TAB_NAMES = ("readings", "fields", "hex")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("detailPanel")
        self.detail: EventDetail | None = None
        self._current_tab = "readings"
        self._hex_mode = "primary"
        self._picked_field_index: int | None = None
        self._highlight_primary_span: tuple[int, int] | None = None
        self._cursor_primary: int | None = None
        self._handling = False
        self._tab_buttons: dict[str, QToolButton] = {}
        self._hex_mode_buttons: dict[str, QToolButton] = {}
        self._tab_texts = {"readings": "关键读数", "fields": "字段明细", "hex": "原始字节"}
        self._build_ui()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        tabs = self._tabs_frame = QFrame(self)
        tabs.setObjectName("detailTabs")
        tl = QHBoxLayout(tabs)
        tl.setContentsMargins(0, 0, 8, 0)
        tl.setSpacing(1)
        for name, label in (("readings", "关键读数"), ("fields", "字段明细"),
                            ("hex", "原始字节")):
            btn = QToolButton(tabs)
            btn.setObjectName("detailTab")
            btn.setProperty("tab", name)
            btn.setProperty("selected", "true" if name == "readings" else "false")
            btn.setText(label)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, n=name: self.set_current_tab(n))
            tl.addWidget(btn)
            self._tab_buttons[name] = btn
        tl.addStretch(1)
        self.context_label = QLabel("", tabs)
        self.context_label.setObjectName("detailContext")
        self.copy_hex_button = QToolButton(tabs)
        self.copy_hex_button.setObjectName("copyHexButton")
        self.copy_hex_button.setText("复制 hex")
        self.copy_hex_button.setToolTip("复制当前字节视图（空格分隔十六进制）")
        self.copy_hex_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_hex_button.clicked.connect(self.copyHexRequested)
        tl.addWidget(self.context_label)
        tl.addWidget(self.copy_hex_button)
        self._update_copy_hex_enabled()
        root.addWidget(tabs)

        self.stack = QStackedWidget(self)

        # readings page
        self.readings_model = ReadingsTableModel(self)
        self.readings_view = QTableView(self)
        self.readings_view.setObjectName("readingsView")
        self.readings_view.setModel(self.readings_model)
        self._setup_table(self.readings_view)
        hh = self.readings_view.horizontalHeader()
        hh.setFixedHeight(theme.SIZES["detail_header_h"])
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.readings_view.setColumnWidth(0, 148)
        self.readings_view.setColumnWidth(2, 168)
        self.readings_view.setItemDelegate(RowAccentDelegate(self.readings_view))
        self.readings_view.selectionModel().currentRowChanged.connect(
            self._on_readings_current_changed)

        # fields page
        self.fields_model = FieldsTableModel(self)
        self.fields_view = QTableView(self)
        self.fields_view.setObjectName("fieldsView")
        self.fields_view.setModel(self.fields_model)
        self._setup_table(self.fields_view)
        self.fields_view.setItemDelegateForColumn(
            0, FieldNameDelegate(self.fields_view))
        fh = self.fields_view.horizontalHeader()
        fh.setFixedHeight(theme.SIZES["detail_header_h"])
        fh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        fh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        fh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        fh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.fields_view.setColumnWidth(0, 310)
        self.fields_view.setColumnWidth(2, 190)
        self.fields_view.selectionModel().currentRowChanged.connect(
            self._on_fields_current_changed)

        # hex page
        hex_page = QWidget(self)
        hl = QVBoxLayout(hex_page)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.setSpacing(0)
        head = QFrame(hex_page)
        head.setObjectName("hexHead")
        hhl = QHBoxLayout(head)
        hhl.setContentsMargins(9, 4, 9, 4)
        hhl.setSpacing(8)
        view_label = QLabel("字节视图", head)
        view_label.setObjectName("hexViewLabel")
        hhl.addWidget(view_label)
        self._hex_mode_box = QWidget(head)
        self._hex_mode_layout = QHBoxLayout(self._hex_mode_box)
        self._hex_mode_layout.setContentsMargins(0, 0, 0, 0)
        self._hex_mode_layout.setSpacing(0)
        hhl.addWidget(self._hex_mode_box)
        hhl.addStretch(1)
        for kind, text in (("main", "当前字段"), ("cursor", "关联区域")):
            swatch = QLabel(head)
            swatch.setObjectName("hexLegendSwatch")
            swatch.setProperty("kind", kind)
            lbl = QLabel(text, head)
            lbl.setObjectName("hexLegendText")
            hhl.addWidget(swatch)
            hhl.addWidget(lbl)
            hhl.addSpacing(4)
        hl.addWidget(head)
        self.hex_view = HexView(hex_page)
        self.hex_view.byteClicked.connect(self._on_hex_byte_clicked)
        hl.addWidget(self.hex_view, 1)
        self.hex_note_label = QLabel("", hex_page)
        self.hex_note_label.setObjectName("hexNote")
        self.hex_note_label.setWordWrap(False)
        hl.addWidget(self.hex_note_label)

        self.stack.addWidget(self.readings_view)
        self.stack.addWidget(self.fields_view)
        self.stack.addWidget(hex_page)
        root.addWidget(self.stack, 1)
        self._update_tab_texts()
        self._update_hex_mode_buttons()
        self._update_tab_selection()

    @staticmethod
    def _setup_table(view: QTableView) -> None:
        view.verticalHeader().setVisible(False)
        view.verticalHeader().setDefaultSectionSize(theme.SIZES["detail_row_h"])
        view.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        view.setShowGrid(False)
        view.setAlternatingRowColors(True)
        view.setWordWrap(False)
        view.setTextElideMode(Qt.TextElideMode.ElideRight)
        view.horizontalHeader().setHighlightSections(False)
        view.verticalHeader().setDefaultSectionSize(theme.SIZES["detail_row_h"])
        view.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)

    # ------------------------------------------------------------ properties
    @property
    def tabs_frame(self) -> QFrame:
        return self._tabs_frame

    @property
    def hex_note(self) -> str:
        return self.hex_note_label.text()

    @property
    def header_text(self) -> str:
        return self.context_label.text()

    @property
    def tab_texts(self) -> dict[str, str]:
        return dict(self._tab_texts)

    @property
    def picked_field_index(self) -> int | None:
        return self._picked_field_index

    @property
    def highlight_primary_span(self) -> tuple[int, int] | None:
        return self._highlight_primary_span

    @property
    def highlight_span(self) -> tuple[int, int] | None:
        return self.hex_view.highlight_span()

    def current_tab(self) -> str:
        return self._current_tab

    def hex_mode(self) -> str:
        return self._hex_mode

    # ---------------------------------------------------------------- detail
    def _maps(self):
        from ..presentation import ByteMaps
        d = self.detail
        return ByteMaps(d.primary_bytes, d.primary_label, d.raw,
                        d.primary_to_raw, d.raw_to_primary, d.mapping_ok)

    def _set_hex_note(self, text: str) -> None:
        self.hex_note_label.setText(text)
        self.hex_note_label.setToolTip(text)

    def _update_header(self, text: str) -> None:
        self.context_label.setText(text)
        self.context_label.setToolTip(text)

    def _update_tab_texts(self) -> None:
        d = self.detail
        if d is None:
            self._tab_texts = {"readings": "关键读数", "fields": "字段明细",
                               "hex": "原始字节"}
        else:
            fields_n = f" {len(d.fields)}" if d.fields else ""
            raw_n = f" {len(d.raw)} B" if d.raw else ""
            self._tab_texts = {
                "readings": "关键读数" + d.tab_suffix,
                "fields": "字段明细" + fields_n,
                "hex": "原始字节" + raw_n,
            }
        for name, btn in self._tab_buttons.items():
            btn.setText(self._tab_texts[name])

    def _update_tab_selection(self) -> None:
        for name, btn in self._tab_buttons.items():
            btn.setProperty("selected", "true" if name == self._current_tab else "false")
            repolish(btn)
        self.stack.setCurrentIndex(self.TAB_NAMES.index(self._current_tab))

    def set_current_tab(self, name: str) -> None:
        if name not in self.TAB_NAMES:
            return
        if name == self._current_tab:
            return
        self._current_tab = name
        self._update_tab_selection()
        self.tabChanged.emit(name)

    def _rebuild_hex_modes(self) -> None:
        while self._hex_mode_layout.count():
            item = self._hex_mode_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self._hex_mode_buttons = {}
        d = self.detail
        if d is None:
            return
        specs: list[tuple[str, str]] = []
        if d.primary_label == "去转义后" and d.mapping_ok:
            specs.append(("primary", f"去转义后 {len(d.primary_bytes)} B"))
            specs.append(("raw", f"原始线上 {len(d.raw)} B"))
        else:
            specs.append(("primary", f"{d.primary_label} {len(d.primary_bytes)} B"))
        for mode, text in specs:
            btn = QToolButton(self._hex_mode_box)
            btn.setObjectName("hexModeBtn")
            btn.setProperty("mode", mode)
            btn.setProperty("selected", "true" if mode == self._hex_mode else "false")
            btn.setText(text)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, m=mode: self.set_hex_mode(m))
            self._hex_mode_layout.addWidget(btn)
            self._hex_mode_buttons[mode] = btn

    def _update_hex_mode_buttons(self) -> None:
        for mode, btn in self._hex_mode_buttons.items():
            btn.setProperty("selected", "true" if mode == self._hex_mode else "false")
            repolish(btn)

    def _update_copy_hex_enabled(self) -> None:
        has_data = self.detail is not None and bool(self.hex_view.data())
        self.copy_hex_button.setEnabled(has_data)

    def clear(self) -> None:
        self.set_detail(None)

    def _sync_readings_spans(self) -> None:
        self.readings_view.clearSpans()
        for i, row in enumerate(self.readings_model.rows):
            if row.kind == "sep":
                self.readings_view.setSpan(i, 0, 1, 3)

    def set_detail(self, detail: EventDetail | None) -> None:
        self.detail = detail
        self._picked_field_index = None
        self._highlight_primary_span = None
        self._cursor_primary = None
        self._hex_mode = "primary"
        self._handling = True
        try:
            self.readings_view.clearSelection()
            self.fields_view.clearSelection()
            if detail is None:
                self.readings_model.set_rows(())
                self.fields_model.set_rows(())
                self._sync_readings_spans()
                self.hex_view.set_data(b"")
                self.hex_view.set_highlight(None)
                self.hex_view.set_cursor(None)
                self._rebuild_hex_modes()
                self._update_tab_texts()
                self._update_header("")
                self._set_hex_note("")
            else:
                self.readings_model.set_rows(detail.readings)
                self.fields_model.set_rows(detail.fields)
                self._sync_readings_spans()
                self.hex_view.set_data(detail.primary_bytes)
                self.hex_view.set_highlight(None)
                self.hex_view.set_cursor(None)
                self._rebuild_hex_modes()
                self._update_tab_texts()
                self._update_header(detail.header_text)
                self._set_hex_note(self.DEFAULT_NOTE)
            self._update_copy_hex_enabled()
            self.hex_view.verticalScrollBar().setValue(0)
            self.hex_view.horizontalScrollBar().setValue(0)
            self._update_tab_selection()
        finally:
            self._handling = False

    # ------------------------------------------------------------- hex mode
    def set_hex_mode(self, mode: str) -> None:
        if mode not in ("primary", "raw"):
            return
        if mode == "raw":
            d = self.detail
            if not (d is not None and d.mapping_ok and d.primary_label == "去转义后"):
                return
        if self._hex_mode == mode:
            self._update_hex_mode_buttons()
            return
        self._hex_mode = mode
        self._apply_hex_highlight()
        self._update_hex_mode_buttons()

    def _apply_hex_highlight(self) -> None:
        d = self.detail
        if d is None:
            return
        if self._hex_mode == "primary":
            if self.hex_view.data() != d.primary_bytes:
                self.hex_view.set_data(d.primary_bytes)
            self.hex_view.set_highlight(self._highlight_primary_span)
            self.hex_view.set_cursor(self._cursor_primary)
            return
        maps = self._maps()
        raw_span = None
        if self._highlight_primary_span is not None:
            raw_span = primary_span_to_raw_span(maps, self._highlight_primary_span)
        raw_cursor = None
        mp = d.primary_to_raw
        if (self._cursor_primary is not None and mp is not None
                and 0 <= self._cursor_primary < len(mp)):
            val = mp[self._cursor_primary]
            raw_cursor = val if val >= 0 else None
        if self.hex_view.data() != d.raw:
            self.hex_view.set_data(d.raw)
        self.hex_view.set_highlight(raw_span)
        self.hex_view.set_cursor(raw_cursor)

    # ---------------------------------------------------------- table signals
    def _on_readings_current_changed(self, current, previous) -> None:
        if self._handling:
            return
        if current.isValid():
            self._activate_reading_row(current.row())

    def _on_fields_current_changed(self, current, previous) -> None:
        if self._handling:
            return
        if current.isValid():
            self._activate_field_row(current.row())
        else:
            self._activate_field_row(-1)

    # ---------------------------------------------------------- reading logic
    def select_reading_row(self, row: int) -> bool:
        rows = self.readings_model.rows
        if self.detail is None or row < 0 or row >= len(rows):
            return False
        self._handling = True
        try:
            self.readings_view.selectRow(row)
            idx = self.readings_model.index(row, 0)
            self.readings_view.scrollTo(idx)
        finally:
            self._handling = False
        self._activate_reading_row(row)
        return True

    def _activate_reading_row(self, row: int) -> None:
        rows = self.readings_model.rows
        if row < 0 or row >= len(rows):
            return
        r: ReadingRow = rows[row]
        self.readingActivated.emit(row)
        d = self.detail
        if d is None:
            return
        if r.kind == "relation":
            return
        if r.kind in ("sep", "integrity"):
            return
        if r.decoded_span is None:
            self._set_hex_note(f"读数「{r.label}」无字节区间")
            return
        maps = self._maps()
        fi = find_field_for_span(d.fields, r.decoded_span)
        if fi is not None:
            self._handling = True
            try:
                self.fields_view.selectRow(fi)
                self.fields_view.scrollTo(self.fields_model.index(fi, 0))
            finally:
                self._handling = False
            self._picked_field_index = fi
            if d.mapping_ok:
                self._highlight_primary_span = r.decoded_span
                self._cursor_primary = r.decoded_span[0]
                self._set_hex_note(hex_note_for_field(
                    d.fields, self.readings_model.rows, fi, maps))
            else:
                self._highlight_primary_span = None
                self._cursor_primary = None
                self._set_hex_note("该帧缺少字节映射，仅定位字段行")
            self._apply_hex_highlight()
            self.set_current_tab("fields")
            self.fieldSelected.emit(fi)
        else:
            self._handling = True
            try:
                self.fields_view.clearSelection()
            finally:
                self._handling = False
            self._picked_field_index = None
            self._highlight_primary_span = None
            self._cursor_primary = None
            self._set_hex_note("该读数缺少对应字段映射")
            self._apply_hex_highlight()
            self.fieldSelected.emit(-1)

    # ------------------------------------------------------------ field logic
    def select_field_row(self, row: int) -> bool:
        if self.detail is None:
            return False
        if row < 0:
            self._handling = True
            try:
                self.fields_view.clearSelection()
            finally:
                self._handling = False
            self._picked_field_index = None
            self._highlight_primary_span = None
            self._cursor_primary = None
            self._set_hex_note(self.DEFAULT_NOTE)
            self._apply_hex_highlight()
            self.fieldSelected.emit(-1)
            return False
        if row >= len(self.detail.fields):
            return False
        self._handling = True
        try:
            self.fields_view.selectRow(row)
            self.fields_view.scrollTo(self.fields_model.index(row, 0))
        finally:
            self._handling = False
        self._activate_field_row(row)
        return True

    def _activate_field_row(self, row: int) -> None:
        d = self.detail
        if d is None:
            return
        if row < 0:
            self._picked_field_index = None
            self._highlight_primary_span = None
            self._cursor_primary = None
            self._set_hex_note(self.DEFAULT_NOTE)
            self._apply_hex_highlight()
            self.fieldSelected.emit(-1)
            return
        if row >= len(d.fields):
            return
        f = d.fields[row]
        self._picked_field_index = row
        if f.decoded_span is None:
            self._highlight_primary_span = None
            self._cursor_primary = None
            self._set_hex_note(
                f"选中 {f.name}（字段 #{f.index + 1}）· 该字段无独立字节区间")
            self._apply_hex_highlight()
            self.fieldSelected.emit(row)
            return
        if d.mapping_ok:
            maps = self._maps()
            self._highlight_primary_span = f.decoded_span
            self._cursor_primary = f.decoded_span[0]
            self._set_hex_note(hex_note_for_field(
                d.fields, self.readings_model.rows, row, maps))
            self._apply_hex_highlight()
            self.fieldSelected.emit(row)
            return
        self._highlight_primary_span = None
        self._cursor_primary = None
        self._set_hex_note("该帧缺少字节映射，仅定位字段行")
        self._apply_hex_highlight()
        self.fieldSelected.emit(row)

    # -------------------------------------------------------------- hex click
    def _on_hex_byte_clicked(self, idx_current: int) -> None:
        d = self.detail
        if d is None:
            return
        mode = self._hex_mode
        label = "去转义后" if mode == "primary" else "原始线上"
        if mode == "primary":
            primary_idx = idx_current
        else:
            r2p = d.raw_to_primary
            if r2p is not None and 0 <= idx_current < len(r2p):
                primary_idx = r2p[idx_current]
            else:
                primary_idx = -1
        if primary_idx < 0:
            self._handling = True
            try:
                self.fields_view.clearSelection()
            finally:
                self._handling = False
            self._picked_field_index = None
            self._highlight_primary_span = None
            self._cursor_primary = None
            if mode == "raw" and d.mapping_ok:
                self._set_hex_note(BYTE_DELIMITER_NOTE)
            else:
                self._set_hex_note("该字节不属于主字节视图")
            self.hex_view.set_highlight(None)
            self.hex_view.set_cursor(idx_current)
            self.fieldSelected.emit(-1)
            self.hexByteClicked.emit(primary_idx)
            return
        maps = self._maps()
        fi = field_for_byte(d.fields, primary_idx)
        if fi is not None:
            self._handling = True
            try:
                self.fields_view.selectRow(fi)
                self.fields_view.scrollTo(self.fields_model.index(fi, 0))
            finally:
                self._handling = False
            self._picked_field_index = fi
            self._highlight_primary_span = d.fields[fi].decoded_span
            self._cursor_primary = primary_idx
            self._set_hex_note(hex_note_for_byte(
                d.fields, primary_idx, maps, view_label=label))
            self._apply_hex_highlight()
            self.fieldSelected.emit(fi)
            self.hexByteClicked.emit(primary_idx)
            return
        self._handling = True
        try:
            self.fields_view.clearSelection()
        finally:
            self._handling = False
        self._picked_field_index = None
        self._highlight_primary_span = None
        self._cursor_primary = primary_idx
        self._set_hex_note(hex_note_for_byte(
            d.fields, primary_idx, maps, view_label=label))
        self._apply_hex_highlight()
        self.fieldSelected.emit(-1)
        self.hexByteClicked.emit(primary_idx)


class OverviewPanel(QFrame):
    rowActivated = Signal(object)
    collapseToggled = Signal(bool)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("overviewPanel")
        self._collapsed = False
        self._overview: Overview | None = None
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.header = QFrame(self)
        self.header.setObjectName("overviewHeader")
        hl = QHBoxLayout(self.header)
        hl.setContentsMargins(8, 0, 6, 0)
        hl.setSpacing(4)
        self.header_label = QLabel("核对概览", self.header)
        self.header_label.setObjectName("overviewTitle")
        self._header_collapse_button = QToolButton(self.header)
        self._header_collapse_button.setObjectName("overviewCollapse")
        self._header_collapse_button.setText("折叠 ›")
        self._header_collapse_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._header_collapse_button.clicked.connect(
            lambda: self.collapseToggled.emit(True))
        hl.addWidget(self.header_label)
        hl.addStretch(1)
        hl.addWidget(self._header_collapse_button)

        self.list_view = QListView(self)
        self.list_view.setObjectName("overviewList")
        self.model = OverviewModel(self)
        self.list_view.setModel(self.model)
        self.list_view.setItemDelegate(OverviewItemDelegate(self.list_view))
        self.list_view.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.list_view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.list_view.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list_view.setUniformItemSizes(True)
        self.list_view.setMouseTracking(True)
        self.list_view.setSpacing(0)
        self.list_view.clicked.connect(self._on_clicked)

        self.empty_label = QLabel("", self)
        self.empty_label.setObjectName("overviewEmpty")
        self.empty_label.setWordWrap(True)
        self.empty_label.setAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.empty_label.hide()

        self.footer_label = QLabel("", self)
        self.footer_label.setObjectName("overviewFooter")
        self.footer_label.setWordWrap(True)

        self.rail = QFrame(self)
        self.rail.setObjectName("overviewRail")
        rl = QVBoxLayout(self.rail)
        rl.setContentsMargins(0, 4, 0, 4)
        rl.setSpacing(0)
        self.rail_button = QToolButton(self.rail)
        self.rail_button.setObjectName("overviewRailButton")
        self.rail_button.setText("»\n核\n对\n概\n览")
        self.rail_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rail_button.setToolTip("展开核对概览")
        self.rail_button.clicked.connect(lambda: self.collapseToggled.emit(False))
        rl.addWidget(self.rail_button, 0, Qt.AlignmentFlag.AlignHCenter)
        rl.addStretch(1)
        self.rail.hide()

        outer.addWidget(self.header)
        outer.addWidget(self.list_view, 1)
        outer.addWidget(self.empty_label)
        outer.addWidget(self.footer_label)
        outer.addWidget(self.rail, 1)

        self.collapse_button = self._header_collapse_button

    @property
    def collapsed(self) -> bool:
        return self._collapsed

    def set_overview(self, overview: Overview) -> None:
        self._overview = overview
        self.model.set_overview(overview)
        self.footer_label.setText(overview.footer or "")
        if self._collapsed:
            return
        self.footer_label.show()
        if overview.groups:
            self.empty_label.setText("")
            self.empty_label.hide()
            self.list_view.show()
        else:
            self.list_view.hide()
            if overview.empty_message:
                self.empty_label.setText(overview.empty_message)
                self.empty_label.show()
            else:
                self.empty_label.setText("")
                self.empty_label.hide()

    def set_active_filter(self, key: str | None) -> None:
        self.model.set_active_filter(key)

    def set_collapsed(self, collapsed: bool) -> None:
        self._collapsed = bool(collapsed)
        if self._collapsed:
            self.header.hide()
            self.list_view.hide()
            self.empty_label.hide()
            self.footer_label.hide()
            self.rail.show()
            self.collapse_button = self.rail_button
            self.setFixedWidth(theme.SIZES["sidebar_collapsed_w"])
        else:
            self.rail.hide()
            self.header.show()
            self.footer_label.show()
            self.setMinimumWidth(0)
            self.setMaximumWidth(16777215)
            if self._overview is not None:
                self.set_overview(self._overview)
            self.collapse_button = self._header_collapse_button

    def row_rect(self, row: int) -> QRect:
        index = self.model.index(row, 0)
        if not index.isValid():
            return QRect()
        self.list_view.scrollTo(index)
        try:
            self.list_view.doItemsLayout()
        except Exception:
            pass
        return QRect(self.list_view.visualRect(index))

    def _on_clicked(self, index) -> None:
        if index.isValid():
            self.activate_row(index.row())

    def activate_row(self, row: int) -> None:
        row_obj = self.model.row_at(row)
        if row_obj is not None and row_obj.kind in ("all", "filter", "more"):
            self.rowActivated.emit(row_obj)


class StatusBar(QFrame):
    historyClicked = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("statusBar")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(9, 0, 9, 0)
        lay.setSpacing(10)
        self.left_label = QLabel("", self)
        self.left_label.setObjectName("statusLeft")
        self.left_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.mid_label = QLabel("离线 · 仅读取所选日志", self)
        self.mid_label.setObjectName("statusMid")
        self.right_label = QLabel("", self)
        self.right_label.setObjectName("statusRight")
        self.right_label.setCursor(Qt.CursorShape.PointingHandCursor)
        self.right_label.setToolTip("点击查看版本更新记录")
        self.right_label.mousePressEvent = self._on_right_press
        lay.addWidget(self.left_label, 1)
        lay.addWidget(self.mid_label, 0)
        lay.addWidget(self.right_label, 0)

    def _on_right_press(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.historyClicked.emit()
        event.accept()

    def set_left(self, text: str) -> None:
        self.left_label.setText(text)
