"""Version history dialog: lists what changed in each version (from CHANGELOG.md)."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QPushButton, QTextBrowser, QVBoxLayout,
)

from .. import APP_NAME, VERSION
from . import changelog
from . import theme


class VersionHistoryDialog(QDialog):
    """Modal dialog showing all changelog sections, newest first."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("historyDialog")
        self.setWindowTitle(f"{APP_NAME} V{VERSION} — 版本记录")
        self.resize(760, 620)
        self.setMinimumSize(520, 420)

        self.sections = changelog.load_sections()
        self.html = changelog.sections_to_html(self.sections, current_version=VERSION)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(8)

        head = QHBoxLayout()
        title = QLabel(f"版本记录 · 当前 V{VERSION}", self)
        title.setObjectName("historyTitle")
        head.addWidget(title, 1)
        lay.addLayout(head)

        self.browser = QTextBrowser(self)
        self.browser.setObjectName("historyBrowser")
        self.browser.setOpenExternalLinks(True)
        text_color = theme.TOKENS["text"]
        self.browser.setHtml(
            "<html><body style='font-family:Microsoft YaHei UI;font-size:12px;"
            f"color:{text_color};line-height:1.5'>" + self.html + "</body></html>")
        lay.addWidget(self.browser, 1)

        foot = QHBoxLayout()
        note = QLabel("数据来自发布包内 CHANGELOG.md；只读展示，不联网。", self)
        note.setObjectName("historyNote")
        foot.addWidget(note, 1)
        close = QPushButton("关闭", self)
        close.setObjectName("historyClose")
        close.clicked.connect(self.accept)
        foot.addWidget(close)
        lay.addLayout(foot)


def show_version_history(parent=None) -> VersionHistoryDialog:
    dlg = VersionHistoryDialog(parent)
    dlg.exec()
    return dlg
