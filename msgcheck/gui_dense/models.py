"""Qt item models and the sort/filter proxy for the workbench views."""
from __future__ import annotations

from PySide6.QtCore import (
    QAbstractListModel, QAbstractTableModel, QModelIndex, QSortFilterProxyModel,
    Qt, Signal,
)
from PySide6.QtGui import QColor, QFont

from ..presentation import (
    EMPTY_QUERY, STATUS_RANK, FieldRow, Overview, OverviewRow, Query,
    ReadingRow, RowView, field_offset_text, matches_filter, matches_query,
)
from . import theme

FRAME_INDEX_ROLE = int(Qt.ItemDataRole.UserRole)
STATUS_ROLE = FRAME_INDEX_ROLE + 1
ROW_ROLE = int(Qt.ItemDataRole.UserRole)

OVERVIEW_ROW_ROLE = int(Qt.ItemDataRole.UserRole)
OVERVIEW_COUNT_ROLE = OVERVIEW_ROW_ROLE + 1
OVERVIEW_BAR_ROLE = OVERVIEW_ROW_ROLE + 2
OVERVIEW_TONE_ROLE = OVERVIEW_ROW_ROLE + 3
OVERVIEW_TAG_ROLE = OVERVIEW_ROW_ROLE + 4
OVERVIEW_KIND_ROLE = OVERVIEW_ROW_ROLE + 5
OVERVIEW_ACTIVE_ROLE = OVERVIEW_ROW_ROLE + 6


class MessageTableModel(QAbstractTableModel):
    COLUMNS = (
        ("#", 46), ("类型", 138), ("方向", 78), ("终端", 104),
        ("流水", 48), ("状态", 92), ("关键读数", 240),
    )

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._rows: tuple[RowView, ...] = ()
        self._loading = False
        self._placeholder_rows = 9

    @property
    def rows(self) -> tuple[RowView, ...]:
        return self._rows

    @property
    def loading(self) -> bool:
        return self._loading

    def set_rows(self, rows) -> None:
        self.beginResetModel()
        self._rows = tuple(rows or ())
        self._loading = False
        self.endResetModel()

    def set_loading(self, loading: bool, placeholder_rows: int | None = None) -> None:
        self.beginResetModel()
        self._loading = bool(loading)
        if placeholder_rows is not None:
            self._placeholder_rows = max(1, int(placeholder_rows))
        self.endResetModel()

    def row_at(self, source_row: int) -> RowView | None:
        if self._loading:
            return None
        if 0 <= source_row < len(self._rows):
            return self._rows[source_row]
        return None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        if self._loading:
            return self._placeholder_rows
        return len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return len(self.COLUMNS)

    def headerData(self, section: int, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section][0]
        if role == Qt.ItemDataRole.TextAlignmentRole and orientation == Qt.Orientation.Horizontal:
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        return None

    def flags(self, index: QModelIndex):
        if not index.isValid():
            return Qt.ItemFlag.NoItemFlags
        if self._loading:
            return Qt.ItemFlag.ItemIsEnabled
        return Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        if self._loading:
            if role == Qt.ItemDataRole.DisplayRole:
                return ""
            return None
        row = self.row_at(index.row())
        if row is None:
            return None
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return f"#{row.frame_index}"
            if col == 1:
                return f"{row.label} {row.message_id_text}".strip()
            if col == 2:
                return row.direction_text
            if col == 3:
                return row.terminal_short
            if col == 4:
                return row.serial_text
            if col == 5:
                return row.status_text
            if col == 6:
                return row.key_line
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if col in (0, 4):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        elif role == Qt.ItemDataRole.ToolTipRole:
            if col == 1:
                return (f"{row.label}\n消息 ID：{row.message_id_text or '—'}"
                        f"\n类型：{row.kind}")
            if col == 2:
                return row.direction_text
            if col == 3:
                tip = row.terminal_display or "—"
                if row.terminal_raw_hex:
                    tip += f"\n终端原始标识：{row.terminal_raw_hex}"
                return tip
            if col == 4:
                return row.serial_text
            if col == 5:
                return f"{row.status_text}（{row.status}）"
            if col == 6:
                return row.key_line
            return None
        elif role == Qt.ItemDataRole.ForegroundRole:
            if row.status == "fail":
                return QColor(theme.EXTRA["danger_text"])
            return None
        elif role == FRAME_INDEX_ROLE:
            return row.frame_index
        elif role == STATUS_ROLE:
            return row.status
        return None


class MessageFilterProxy(QSortFilterProxyModel):
    criteriaChanged = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._filter_key: str | None = None
        self._query: Query = EMPTY_QUERY
        self.setDynamicSortFilter(True)

    def set_source(self, model: MessageTableModel) -> None:
        self.setSourceModel(model)

    def filter_key(self) -> str | None:
        return self._filter_key

    def query(self) -> Query:
        return self._query

    def set_filter_key(self, key: str | None) -> None:
        if key == self._filter_key:
            return
        self.beginFilterChange()
        self._filter_key = key
        self.endFilterChange()
        self.criteriaChanged.emit()

    def set_query(self, query: Query) -> None:
        if query == self._query:
            return
        self.beginFilterChange()
        self._query = query
        self.endFilterChange()
        self.criteriaChanged.emit()

    def filterAcceptsRow(self, source_row: int, source_parent) -> bool:  # noqa: N802
        source = self.sourceModel()
        if not isinstance(source, MessageTableModel):
            return True
        row = source.row_at(source_row)
        if row is None:
            return True
        return (matches_filter(row, self._filter_key)
                and matches_query(row, self._query))

    def _key_for(self, column: int, row: RowView):
        if column == 0:
            return (row.frame_index,)
        if column == 1:
            return (row.label, row.frame_index)
        if column == 2:
            return (row.direction_text, row.frame_index)
        if column == 3:
            return (row.terminal_display, row.frame_index)
        if column == 4:
            if row.header_serial is None:
                return (1, row.frame_index, row.frame_index)
            return (0, row.header_serial, row.frame_index)
        if column == 5:
            return (STATUS_RANK.get(row.status, 99), row.frame_index)
        return (row.key_line, row.frame_index)

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:  # noqa: N802
        source = self.sourceModel()
        if not isinstance(source, MessageTableModel):
            return False
        a = source.row_at(left.row())
        b = source.row_at(right.row())
        if a is None or b is None:
            return left.row() < right.row()
        col = self.sortColumn() if self.sortColumn() >= 0 else 0
        if col >= len(MessageTableModel.COLUMNS):
            col = 0
        return self._key_for(col, a) < self._key_for(col, b)

    def row_at(self, proxy_row: int) -> RowView | None:
        if proxy_row < 0 or proxy_row >= self.rowCount():
            return None
        source = self.sourceModel()
        if not isinstance(source, MessageTableModel):
            return None
        src_index = self.mapToSource(self.index(proxy_row, 0))
        if not src_index.isValid():
            return None
        return source.row_at(src_index.row())

    def source_row_for(self, frame_index: int) -> int | None:
        source = self.sourceModel()
        if not isinstance(source, MessageTableModel):
            return None
        for i, row in enumerate(source.rows):
            if row.frame_index == frame_index:
                return i
        return None

    def proxy_row_for(self, frame_index: int) -> int | None:
        src_row = self.source_row_for(frame_index)
        if src_row is None:
            return None
        source = self.sourceModel()
        proxy_index = self.mapFromSource(source.index(src_row, 0))
        if not proxy_index.isValid():
            return None
        return proxy_index.row()


class ReadingsTableModel(QAbstractTableModel):
    HEADERS = ("项目", "有效值 / 口径", "原始值")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._rows: tuple[ReadingRow, ...] = ()

    @property
    def rows(self) -> tuple[ReadingRow, ...]:
        return self._rows

    def set_rows(self, rows) -> None:
        self.beginResetModel()
        self._rows = tuple(rows or ())
        self.endResetModel()

    def row_at(self, i: int) -> ReadingRow | None:
        if 0 <= i < len(self._rows):
            return self._rows[i]
        return None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return 3

    def headerData(self, section: int, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.HEADERS):
                return self.HEADERS[section]
        return None

    def span(self, index: QModelIndex):
        if index.isValid():
            row = self.row_at(index.row())
            if row is not None and row.kind == "sep":
                return (index.row(), 0, 1, 3)
        return super().span(index)

    def flags(self, index: QModelIndex):
        if not index.isValid():
            return Qt.ItemFlag.NoItemFlags
        row = self.row_at(index.row())
        if row is not None and row.kind == "sep":
            return Qt.ItemFlag.ItemIsEnabled
        return Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self.row_at(index.row())
        if row is None:
            return None
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if row.kind == "sep":
                return row.label if col == 0 else ""
            if row.kind == "integrity":
                return {0: row.label, 1: row.value, 2: row.raw}.get(col, "")
            if row.kind == "relation":
                return {0: "字段匹配", 1: row.label, 2: row.raw}.get(col, "")
            if col == 0:
                if row.kind == "candidate":
                    return f"〔参考候选〕{row.label}"
                return row.label
            if col == 1:
                if row.qualifier:
                    return f"{row.value}  {row.qualifier}"
                return row.value
            if col == 2:
                return row.raw
        elif role == Qt.ItemDataRole.ToolTipRole:
            if row.kind == "relation":
                return row.qualifier or "仅证明协议字段指向请求"
            if row.kind == "candidate":
                tip = row.value
                if row.qualifier:
                    tip += "\n" + row.qualifier
                tip += "\n不覆盖核心标准事实"
                return tip
            if row.kind == "item":
                tip = row.value
                if row.qualifier:
                    tip += "\n" + row.qualifier
                return tip
            if row.kind in ("integrity", "sep"):
                return row.value or row.label
        elif role == Qt.ItemDataRole.BackgroundRole:
            if row.kind == "sep":
                return QColor(theme.EXTRA["structural_bg"])
            if row.kind == "relation":
                return QColor(theme.TOKENS["accent-soft"])
        elif role == Qt.ItemDataRole.ForegroundRole:
            if row.kind == "sep":
                return QColor(theme.TOKENS["text-3"])
            if row.kind == "relation":
                return QColor(theme.TOKENS["accent-ink"])
            if row.kind == "integrity":
                return QColor(theme.TOKENS["danger"])
            if row.warning:
                return QColor(theme.TOKENS["warn"])
        return None


class FieldsTableModel(QAbstractTableModel):
    HEADERS = ("字段", "值", "偏移 / 口径")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._rows: tuple[FieldRow, ...] = ()

    @property
    def rows(self) -> tuple[FieldRow, ...]:
        return self._rows

    def set_rows(self, rows) -> None:
        self.beginResetModel()
        self._rows = tuple(rows or ())
        self.endResetModel()

    def row_at(self, i: int) -> FieldRow | None:
        if 0 <= i < len(self._rows):
            return self._rows[i]
        return None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return 3

    def headerData(self, section: int, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.HEADERS):
                return self.HEADERS[section]
        return None

    def flags(self, index: QModelIndex):
        if not index.isValid():
            return Qt.ItemFlag.NoItemFlags
        return Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self.row_at(index.row())
        if row is None:
            return None
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return row.name
            if col == 1:
                return row.value_text
            if col == 2:
                return field_offset_text(row)
        elif role == Qt.ItemDataRole.ToolTipRole:
            if col == 0:
                tip = row.name
                if row.note:
                    tip += f"\n备注：{row.note}"
                return tip
            if col == 1:
                tip = row.value_text
                if row.note:
                    tip += f"\n备注：{row.note}"
                return tip
            parts = [field_offset_text(row)]
            if row.offset is not None:
                parts.append(f"offset={row.offset}")
            if row.wire_offset is not None:
                parts.append(f"wire_offset={row.wire_offset}")
            if row.note:
                parts.append(row.note)
            return "\n".join(p for p in parts if p)
        elif role == Qt.ItemDataRole.FontRole:
            if col in (1, 2):
                font = QFont("Consolas")
                font.setPixelSize(11)
                return font
            if col == 0:
                font = QFont()
                font.setBold(True)
                return font
        elif role == ROW_ROLE:
            return row
        return None


class OverviewModel(QAbstractListModel):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._rows: list[OverviewRow] = []
        self._active_key: str | None = None

    def set_overview(self, overview: Overview) -> None:
        self.beginResetModel()
        rows: list[OverviewRow] = []
        for group in overview.groups:
            rows.append(OverviewRow(
                label=group.title, count=0, filter_key=None, kind="title"))
            rows.extend(group.rows)
        self._rows = rows
        self.endResetModel()

    def set_active_filter(self, key: str | None) -> None:
        self._active_key = key
        if self._rows:
            self.dataChanged.emit(
                self.index(0, 0), self.index(len(self._rows) - 1, 0),
                [OVERVIEW_ROW_ROLE, OVERVIEW_ACTIVE_ROLE,
                 Qt.ItemDataRole.BackgroundRole])

    def _is_active(self, row: OverviewRow) -> bool:
        if row.kind == "all":
            return self._active_key is None
        if row.kind == "filter":
            return self._active_key is not None and row.filter_key == self._active_key
        return False

    def row_at(self, i: int) -> OverviewRow | None:
        if 0 <= i < len(self._rows):
            base = self._rows[i]
            return OverviewRow(
                label=base.label, count=base.count, filter_key=base.filter_key,
                kind=base.kind, tone=base.tone, tag=base.tag, bar=base.bar,
                active=self._is_active(base),
            )
        return None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return len(self._rows)

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self.row_at(index.row())
        if row is None:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return row.label
        if role == OVERVIEW_ROW_ROLE:
            return row
        if role == OVERVIEW_COUNT_ROLE:
            return int(row.count)
        if role == OVERVIEW_BAR_ROLE:
            return float(row.bar)
        if role == OVERVIEW_TONE_ROLE:
            return row.tone
        if role == OVERVIEW_TAG_ROLE:
            return row.tag
        if role == OVERVIEW_KIND_ROLE:
            return row.kind
        if role == OVERVIEW_ACTIVE_ROLE:
            return bool(row.active)
        if role == Qt.ItemDataRole.BackgroundRole:
            if row.active:
                return QColor(theme.TOKENS["accent-soft"])
            return None
        return None
