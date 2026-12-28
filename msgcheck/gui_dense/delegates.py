"""Item delegates for the compact workbench views."""
from __future__ import annotations

from PySide6.QtCore import QPoint, QRect, QSize, Qt
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPen, QPolygon
from PySide6.QtWidgets import QStyle, QStyledItemDelegate, QStyleOptionViewItem

from . import theme
from .models import (
    OVERVIEW_ACTIVE_ROLE, OVERVIEW_BAR_ROLE,
    OVERVIEW_COUNT_ROLE, OVERVIEW_KIND_ROLE, OVERVIEW_TAG_ROLE,
    OVERVIEW_TONE_ROLE, STATUS_ROLE,
)

_SKELETON_WIDTHS = (18, 86, 42, 70, 24, 54, 220)


class StatusBadgeDelegate(QStyledItemDelegate):
    """Paints the four-state status badge in the status column and the
    bold type name + mono message id in the type column."""

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index) -> None:
        col = index.column()
        if col == 5:
            self._paint_badge(painter, option, index)
            return
        if col == 1:
            self._paint_type(painter, option, index)
            return
        super().paint(painter, option, index)

    def _paint_badge(self, painter: QPainter, option: QStyleOptionViewItem,
                     index) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        status = index.data(STATUS_ROLE) or "ok"
        text = opt.text or ""
        fg, bg, border = theme.STATUS_COLORS.get(
            status, theme.STATUS_COLORS["structural"])
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if opt.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(opt.rect, QColor(theme.TOKENS["accent-soft"]))
        elif opt.state & QStyle.StateFlag.State_MouseOver:
            painter.fillRect(opt.rect, QColor(theme.EXTRA["row_hover"]))
        fm = QFontMetrics(opt.font)
        text_w = fm.horizontalAdvance(text)
        badge_w = 6 + 3 + text_w + 10
        badge_h = 18
        x = opt.rect.left() + 7
        y = opt.rect.top() + (opt.rect.height() - badge_h) // 2
        rect = QRect(x, y, badge_w, badge_h)
        painter.setPen(QPen(QColor(border), 1))
        painter.setBrush(QColor(bg))
        painter.drawRoundedRect(rect, 3, 3)
        painter.setBrush(QColor(fg))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(QRect(x + 5, y + (badge_h - 6) // 2, 6, 6))
        painter.setPen(QColor(fg))
        painter.drawText(QRect(x + 14, y, badge_w - 14, badge_h),
                         int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                         text)
        painter.restore()

    def _paint_type(self, painter: QPainter, option: QStyleOptionViewItem,
                    index) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text = opt.text or ""
        label, _, mid = text.partition(" ")
        painter.save()
        if opt.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(opt.rect, QColor(theme.TOKENS["accent-soft"]))
        elif opt.state & QStyle.StateFlag.State_MouseOver:
            painter.fillRect(opt.rect, QColor(theme.EXTRA["row_hover"]))
        fg = index.data(Qt.ItemDataRole.ForegroundRole)
        text_color = fg if isinstance(fg, QColor) else QColor(theme.TOKENS["text"])
        rect = opt.rect.adjusted(7, 0, -7, 0)
        bold_font = QFont(opt.font)
        bold_font.setBold(True)
        painter.setFont(bold_font)
        painter.setPen(text_color)
        fm = QFontMetrics(bold_font)
        left = rect.left()
        max_w = rect.width()
        label_w = fm.horizontalAdvance(label)
        if mid:
            painter.drawText(QRect(left, rect.top(), min(label_w, max_w),
                                   rect.height()),
                             int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                             label)
            mono = QFont("Consolas")
            mono.setPixelSize(10)
            mfm = QFontMetrics(mono)
            mx = left + label_w + 5
            if mx < rect.right():
                painter.setFont(mono)
                painter.setPen(QColor(theme.TOKENS["text-3"]))
                painter.drawText(
                    QRect(mx, rect.top(), rect.right() - mx, rect.height()),
                    int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                    mid)
        else:
            elided = fm.elidedText(text, Qt.TextElideMode.ElideRight, max_w)
            painter.drawText(rect,
                             int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                             elided)
        painter.restore()


class SkeletonDelegate(QStyledItemDelegate):
    """Paints placeholder bars while the first parse is running."""

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index) -> None:
        col = index.column()
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(theme.EXTRA["skeleton_bar"]))
        width = _SKELETON_WIDTHS[col] if col < len(_SKELETON_WIDTHS) else 60
        width = min(width, max(6, option.rect.width() - 14))
        y = option.rect.top() + (option.rect.height() - 9) // 2
        x = option.rect.left() + 7
        painter.drawRoundedRect(QRect(x, y, width, 9), 2, 2)
        painter.restore()


class RowAccentDelegate(QStyledItemDelegate):
    """Paints model BackgroundRole fills and the 2px accent bar on selected rows.

    With the QSS ``QTableView::item`` padding the Fusion style ignores the
    model's BackgroundRole; this delegate paints it explicitly (used by the
    readings rows for separator/relation rows) and draws the selection accent
    bar regardless of the active style.
    """

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        selected = bool(opt.state & QStyle.StateFlag.State_Selected)
        bg = index.data(Qt.ItemDataRole.BackgroundRole)
        painted_bg = False
        painter.save()
        if selected:
            painter.fillRect(option.rect, QColor(theme.TOKENS["accent-soft"]))
            painted_bg = True
        elif isinstance(bg, QColor):
            painter.fillRect(option.rect, bg)
            painted_bg = True
        painter.restore()
        if painted_bg:
            base = QStyleOptionViewItem(option)
            self.initStyleOption(base, index)
            base.state &= ~QStyle.StateFlag.State_Selected
            base.state &= ~QStyle.StateFlag.State_MouseOver
            super().paint(painter, base, index)
        else:
            super().paint(painter, option, index)
        if selected:
            painter.save()
            if index.column() == 0:
                painter.fillRect(
                    QRect(option.rect.left(), option.rect.top(), 2,
                          option.rect.height()),
                    QColor(theme.TOKENS["accent"]))
            painter.restore()


class MessageDelegate(StatusBadgeDelegate):
    """Message table delegate: skeleton while loading, status badge, type text."""

    def __init__(self, model, parent=None) -> None:
        super().__init__(parent)
        self._model = model

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index) -> None:
        if getattr(self._model, "loading", False):
            SkeletonDelegate.paint(self, painter, option, index)
            return
        super().paint(painter, option, index)
        if (index.column() == 0
                and option.state & QStyle.StateFlag.State_Selected):
            painter.save()
            painter.fillRect(
                QRect(option.rect.left(), option.rect.top(), 2,
                      option.rect.height()),
                QColor(theme.TOKENS["accent"]))
            painter.restore()



class FieldNameDelegate(QStyledItemDelegate):
    """Draws the field-tree indent and the expand caret for parent rows."""

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        if index.column() != 0:
            super().paint(painter, option, index)
            return
        row = index.data(int(Qt.ItemDataRole.UserRole))
        name = opt.text or ""
        depth = getattr(row, "depth", 0) or 0
        has_children = bool(getattr(row, "has_children", False))
        painter.save()
        if opt.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(opt.rect, QColor(theme.TOKENS["accent-soft"]))
            painter.fillRect(QRect(opt.rect.left(), opt.rect.top(), 2,
                                   opt.rect.height()),
                             QColor(theme.TOKENS["accent"]))
        indent = 9 + depth * 15
        rect = opt.rect.adjusted(indent, 0, -4, 0)
        left = rect.left()
        if has_children:
            caret_rect = QRect(left, rect.top(), 12, rect.height())
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.TOKENS["text-3"]))
            cy = rect.top() + rect.height() // 2
            painter.drawPolygon(QPolygon([
                QPoint(caret_rect.left() + 2, cy - 3),
                QPoint(caret_rect.left() + 10, cy - 3),
                QPoint(caret_rect.left() + 6, cy + 3),
            ]))
            left += 13
        font = QFont(opt.font)
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(QColor(theme.TOKENS["text"]))
        fm = QFontMetrics(font)
        text = fm.elidedText(name, Qt.TextElideMode.ElideRight,
                             max(0, rect.right() - left))
        painter.drawText(QRect(left, rect.top(), rect.right() - left, rect.height()),
                         int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                         text)
        painter.restore()

    def sizeHint(self, option, index) -> QSize:  # noqa: N802
        size = super().sizeHint(option, index)
        return QSize(size.width() + 24, theme.SIZES["detail_row_h"])


class OverviewItemDelegate(QStyledItemDelegate):
    """Paints the overview sidebar rows (group titles, filters, more)."""

    def sizeHint(self, option, index) -> QSize:  # noqa: N802
        kind = index.data(OVERVIEW_KIND_ROLE) or "filter"
        return QSize(180, 22)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem,
              index) -> None:
        row = index.data(int(Qt.ItemDataRole.UserRole))
        if row is None:
            return
        kind = index.data(OVERVIEW_KIND_ROLE) or row.kind
        active = bool(index.data(OVERVIEW_ACTIVE_ROLE))
        tone = index.data(OVERVIEW_TONE_ROLE) or ""
        tag = index.data(OVERVIEW_TAG_ROLE) or ""
        count = index.data(OVERVIEW_COUNT_ROLE) or 0
        bar = float(index.data(OVERVIEW_BAR_ROLE) or 0.0)
        rect = option.rect
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if kind == "title":
            painter.fillRect(rect, QColor(theme.TOKENS["surface"]))
            small = QFont(option.font)
            small.setPixelSize(11)
            small.setBold(True)
            painter.setFont(small)
            tri = QPolygon([
                QPoint(rect.left() + 10, rect.top() + 7),
                QPoint(rect.left() + 16, rect.top() + 7),
                QPoint(rect.left() + 13, rect.top() + 12),
            ])
            painter.setBrush(QColor(theme.TOKENS["text-3"]))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawPolygon(tri)
            painter.setPen(QColor(theme.TOKENS["text-3"]))
            painter.drawText(rect.adjusted(20, 0, -8, 0),
                             int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                             row.label)
            painter.restore()
            return

        # Row background
        if active:
            painter.fillRect(rect, QColor(theme.TOKENS["accent-soft"]))
            painter.fillRect(QRect(rect.left(), rect.top(), 2, rect.height()),
                             QColor(theme.TOKENS["accent"]))
        elif option.state & QStyle.StateFlag.State_MouseOver:
            painter.fillRect(rect, QColor(theme.TOKENS["surface-2"]))

        num_w = 28
        right = rect.right() - 6
        num_rect = QRect(right - num_w + 1, rect.top(), num_w - 1, rect.height())
        left = rect.left() + 14
        content_right = num_rect.left() - 4

        # Count
        num_font = QFont(option.font)
        num_font.setBold(tone not in ("muted", ""))
        if tone == "muted":
            num_font.setBold(False)
        painter.setFont(num_font)
        if kind == "more":
            num_color = theme.TOKENS["text-3"]
        elif tone == "danger":
            num_color = theme.TOKENS["danger"]
        elif tone == "warn":
            num_color = theme.TOKENS["warn"]
        elif tone == "muted":
            num_color = theme.TOKENS["text-3"]
        elif active:
            num_color = theme.TOKENS["accent-ink"]
        else:
            num_color = theme.TOKENS["accent-ink"]
        painter.setPen(QColor(num_color))
        num_text = "" if kind == "more" else str(count)
        painter.drawText(num_rect,
                         int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight),
                         num_text)

        # Tag
        if tag:
            tag_font = QFont(option.font)
            tag_font.setPixelSize(10)
            tag_font.setBold(False)
            painter.setFont(tag_font)
            tfm = QFontMetrics(tag_font)
            tw = tfm.horizontalAdvance(tag) + 8
            tag_rect = QRect(content_right - tw, rect.top() + (rect.height() - 16) // 2,
                             tw, 16)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.TOKENS["surface-2"]))
            painter.drawRoundedRect(tag_rect, 2, 2)
            painter.setPen(QColor(theme.TOKENS["text-3"]))
            painter.drawText(tag_rect, int(Qt.AlignmentFlag.AlignCenter), tag)
            content_right = tag_rect.left() - 5

        # Bar (message types)
        if bar:
            bar_w, bar_h = 34, 4
            bar_rect = QRect(content_right - bar_w, rect.top() + (rect.height() - bar_h) // 2,
                             bar_w, bar_h)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.EXTRA["bar_track"]))
            painter.drawRoundedRect(bar_rect, 2, 2)
            fill_w = max(3, int(round(bar * bar_w)))
            fill_color = theme.TOKENS["accent"] if active else theme.EXTRA["bar_fill"]
            painter.setBrush(QColor(fill_color))
            painter.drawRoundedRect(QRect(bar_rect.left(), bar_rect.top(), fill_w, bar_h), 2, 2)
            content_right = bar_rect.left() - 6

        # Label
        label_font = QFont(option.font)
        label_font.setPixelSize(11 if not active else 12)
        label_font.setBold(active)
        if kind == "more":
            label_font.setItalic(True)
        painter.setFont(label_font)
        if kind == "more":
            label_color = theme.TOKENS["text-3"]
        elif active:
            label_color = theme.TOKENS["accent-ink"]
        else:
            label_color = theme.TOKENS["text"]
        painter.setPen(QColor(label_color))
        fm = QFontMetrics(label_font)
        width = max(0, content_right - left)
        text = fm.elidedText(row.label, Qt.TextElideMode.ElideRight, width)
        painter.drawText(QRect(left, rect.top(), width, rect.height()),
                         int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                         text)
        painter.restore()
