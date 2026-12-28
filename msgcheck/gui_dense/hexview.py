"""Hex byte view: scrollable canvas with byte-level highlight, cursor and clicks."""
from __future__ import annotations

from PySide6.QtCore import QEvent, QPoint, QRect, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import QScrollArea, QWidget

from . import theme

ROW_H = 16
LEFT_PAD = 9
OFF_W = 66
CELL_W = 22
CELL_GAP = 1
ASC_GAP = 10
BYTES_W = 16 * CELL_W
ASCII_X = LEFT_PAD + OFF_W + BYTES_W + ASC_GAP
TOP_PAD = 5


class _HexCanvas(QWidget):
    def __init__(self, view: "HexView") -> None:
        super().__init__(view)
        self._view = view
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAutoFillBackground(False)

    def paintEvent(self, event) -> None:  # noqa: N802
        self._view._paint_canvas(self, event)


class HexView(QScrollArea):
    byteClicked = Signal(int)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("hexScroll")
        self.setWidgetResizable(False)
        self.setFrameShape(QScrollArea.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self._data = b""
        self._highlight: tuple[int, int] | None = None
        self._cursor: int | None = None
        self._mono = QFont("Consolas")
        self._mono.setPixelSize(11)
        self._canvas = _HexCanvas(self)
        self._canvas.setFont(self._mono)
        self.setWidget(self._canvas)
        self._update_canvas_size()
        self.viewport().installEventFilter(self)

    @property
    def canvas(self) -> QWidget:
        return self._canvas

    def set_data(self, data: bytes) -> None:
        self._data = bytes(data or b"")
        if self._highlight is not None:
            s, e = self._highlight
            if s >= len(self._data) or e <= s:
                self._highlight = None
        if self._cursor is not None and not (0 <= self._cursor < len(self._data)):
            self._cursor = None
        self._update_canvas_size()
        self._canvas.update()

    def data(self) -> bytes:
        return self._data

    def set_highlight(self, span: tuple[int, int] | None) -> None:
        if span is None:
            self._highlight = None
        else:
            s, e = int(span[0]), int(span[1])
            self._highlight = (s, e) if e > s else None
        self._canvas.update()

    def highlight_span(self) -> tuple[int, int] | None:
        return self._highlight

    def set_cursor(self, index: int | None) -> None:
        if index is None:
            self._cursor = None
        else:
            idx = int(index)
            self._cursor = idx if 0 <= idx < len(self._data) else None
        self._canvas.update()

    def cursor_index(self) -> int | None:
        return self._cursor

    def _row_count(self) -> int:
        return (len(self._data) + 15) // 16

    def _update_canvas_size(self) -> None:
        rows = self._row_count()
        fm = QFontMetrics(self._mono)
        char_w = max(6, fm.horizontalAdvance("0"))
        width = ASCII_X + 17 * char_w + 12
        height = TOP_PAD * 2 + max(1, rows) * ROW_H
        self._canvas.setMinimumSize(QSize(width, height))
        self._canvas.resize(max(width, self.viewport().width()),
                            max(height, self.viewport().height()))

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._update_canvas_size()

    def _cell_rect_canvas(self, index: int) -> QRect:
        if index < 0 or index >= len(self._data):
            return QRect()
        row, col = divmod(index, 16)
        x = LEFT_PAD + OFF_W + col * CELL_W
        y = TOP_PAD + row * ROW_H
        return QRect(x, y, CELL_W - CELL_GAP, ROW_H - 1)

    def cell_rect(self, index: int) -> QRect:
        """Byte cell rectangle in viewport coordinates."""
        rect = self._cell_rect_canvas(index)
        if rect.isNull():
            return QRect()
        return rect.translated(-QPoint(self.horizontalScrollBar().value(),
                                       self.verticalScrollBar().value()))

    def _ascii_rect_canvas(self, index: int) -> QRect:
        if index < 0 or index >= len(self._data):
            return QRect()
        row, col = divmod(index, 16)
        char_w = max(6, QFontMetrics(self._mono).horizontalAdvance("0"))
        x = ASCII_X + col * char_w
        y = TOP_PAD + row * ROW_H
        return QRect(x, y, char_w, ROW_H - 1)

    def byte_index_at(self, pos: QPoint) -> int | None:
        if not self._data:
            return None
        p = QPoint(pos) + QPoint(self.horizontalScrollBar().value(),
                                 self.verticalScrollBar().value())
        row = (p.y() - TOP_PAD) // ROW_H
        if p.y() < TOP_PAD or row < 0 or row >= self._row_count():
            return None
        if LEFT_PAD + OFF_W <= p.x() < LEFT_PAD + OFF_W + BYTES_W:
            col = (p.x() - (LEFT_PAD + OFF_W)) // CELL_W
        elif ASCII_X <= p.x():
            char_w = max(6, QFontMetrics(self._mono).horizontalAdvance("0"))
            col = (p.x() - ASCII_X) // char_w
        else:
            return None
        if col < 0 or col >= 16:
            return None
        idx = row * 16 + col
        if idx >= len(self._data):
            return None
        return int(idx)

    def eventFilter(self, obj, ev) -> bool:  # noqa: N802
        if (obj is self.viewport()
                and ev.type() == QEvent.Type.MouseButtonPress
                and ev.button() == Qt.MouseButton.LeftButton):
            pos = ev.position().toPoint()
            idx = self.byte_index_at(pos)
            if idx is not None:
                self.byteClicked.emit(idx)
            return True
        if obj is self.viewport() and ev.type() == QEvent.Type.Resize:
            self._update_canvas_size()
        return super().eventFilter(obj, ev)

    def _paint_canvas(self, widget: QWidget, event) -> None:
        painter = QPainter(widget)
        painter.fillRect(event.rect(), QColor(theme.TOKENS["surface"]))
        mono = self._mono
        painter.setFont(mono)
        fm = QFontMetrics(mono)
        data = self._data
        hl = self._highlight
        cursor = self._cursor
        char_w = max(6, fm.horizontalAdvance("0"))
        rows = self._row_count()
        first_row = max(0, (event.rect().top() - TOP_PAD) // ROW_H)
        last_row = min(rows, (event.rect().bottom() - TOP_PAD) // ROW_H + 2)
        for row in range(first_row, last_row):
            y = TOP_PAD + row * ROW_H
            off = row * 16
            painter.setPen(QColor(theme.TOKENS["text-3"]))
            painter.drawText(QRect(LEFT_PAD, y, OFF_W - 4, ROW_H),
                             int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                             f"{off:08X}")
            for col in range(16):
                idx = off + col
                if idx >= len(data):
                    break
                cell = self._cell_rect_canvas(idx)
                is_hl = hl is not None and hl[0] <= idx < hl[1]
                is_cur = cursor == idx
                if is_hl:
                    painter.fillRect(cell, QColor(theme.EXTRA["hex_main"]))
                if is_cur:
                    pen = QPen(QColor(theme.TOKENS["accent"]), 1.5)
                    painter.setPen(pen)
                    painter.setBrush(Qt.BrushStyle.NoBrush)
                    painter.drawRect(cell.adjusted(0, 0, 0, 0))
                bold = QFont(mono)
                bold.setBold(is_hl)
                painter.setFont(bold)
                if is_hl:
                    painter.setPen(QColor(theme.EXTRA["warn_text"]))
                else:
                    painter.setPen(QColor(theme.TOKENS["text"]))
                painter.drawText(cell, int(Qt.AlignmentFlag.AlignCenter),
                                 f"{data[idx]:02X}")
            painter.setFont(mono)
            # ASCII column
            asc_x = ASCII_X
            painter.setPen(QColor(theme.TOKENS["border-soft"]))
            painter.drawLine(asc_x - 6, y + 1, asc_x - 6, y + ROW_H - 2)
            for col in range(16):
                idx = off + col
                if idx >= len(data):
                    break
                b = data[idx]
                ch = chr(b) if 32 <= b < 127 else "·"
                x = asc_x + col * char_w
                cell = QRect(x, y, char_w, ROW_H - 1)
                is_hl = hl is not None and hl[0] <= idx < hl[1]
                if is_hl:
                    painter.fillRect(self._ascii_rect_canvas(idx),
                                     QColor(theme.EXTRA["hex_main"]))
                    bold = QFont(mono)
                    bold.setBold(True)
                    painter.setFont(bold)
                else:
                    painter.setFont(mono)
                painter.setPen(QColor(theme.EXTRA["warn_text"] if is_hl
                                      else theme.TOKENS["text-2"]))
                painter.drawText(cell, int(Qt.AlignmentFlag.AlignCenter), ch)
            painter.setFont(mono)
        painter.end()
