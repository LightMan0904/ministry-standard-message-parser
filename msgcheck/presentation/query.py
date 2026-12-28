"""Search query parsing and row matching for the workbench message table."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .rows import RowView

FIELD_ALIASES = {
    "类型": "type", "type": "type",
    "id": "id", "消息id": "id",
    "流水": "serial", "serial": "serial",
    "终端": "terminal", "terminal": "terminal",
    "状态": "status", "status": "status",
}
STATUS_QUERY_ALIASES = {
    "错误": "fail", "校验失败": "fail", "fail": "fail", "error": "fail",
    "注意": "attention", "需注意": "attention", "attention": "attention",
    "完整": "ok", "完整通过": "ok", "ok": "ok",
    "仅结构": "structural", "仅结构解码": "structural", "structural": "structural",
    "参考": "reference", "参考语义": "reference", "reference": "reference",
    "未定位": "unlocated", "unlocated": "unlocated",
    "报警": "alarm", "报警位": "alarm", "alarm": "alarm",
}

_PREFIX_RE = re.compile(r"^([^:：]+)[:：](.+)$")


@dataclass(frozen=True)
class Term:
    field: str | None   # None | "type" | "id" | "serial" | "terminal" | "status"
    value: str          # strip().lower()
    raw: str = ""


@dataclass(frozen=True)
class Query:
    raw: str = ""
    terms: tuple[Term, ...] = ()

    @property
    def is_empty(self) -> bool:
        return not self.terms


EMPTY_QUERY = Query()


def parse_query(text: str) -> Query:
    raw = (text or "").strip()
    if not raw:
        return Query()
    terms: list[Term] = []
    for tok in raw.split():
        m = _PREFIX_RE.match(tok)
        if m and m.group(1).strip().lower() in FIELD_ALIASES:
            field = FIELD_ALIASES[m.group(1).strip().lower()]
            value = m.group(2).strip().lower()
            if value:
                terms.append(Term(field, value, tok))
            else:
                terms.append(Term(None, tok.lower(), tok))
        else:
            terms.append(Term(None, tok.lower(), tok))
    return Query(raw=raw, terms=tuple(terms))


def _norm_hex(value: str) -> str | None:
    v = (value or "").lower().strip()
    if v.startswith("0x"):
        v = v[2:]
    v = v.lstrip("0")
    if v == "":
        return None
    return v


def _match_term(row: "RowView", term: Term) -> bool:
    if term.field is None:
        return term.value in row.search_blob
    if term.field == "type":
        return term.value in (row.label or "").lower()
    if term.field == "id":
        a = _norm_hex(term.value)
        b = _norm_hex(row.message_id_text)
        return a is not None and b is not None and a == b
    if term.field == "serial":
        if term.value.isdigit():
            return (row.header_serial is not None
                    and str(row.header_serial) == term.value)
        return term.value in row.serial_text.lower()
    if term.field == "terminal":
        return term.value in (row.terminal_display.lower() + "\n"
                              + row.terminal_raw_hex.lower())
    if term.field == "status":
        key = STATUS_QUERY_ALIASES.get(term.value)
        if key is None:
            return False
        if key == "unlocated":
            return row.unlocated
        if key == "alarm":
            return row.has_alarm
        return row.status == key
    return False


def matches_query(row: "RowView", query: Query) -> bool:
    if query.is_empty:
        return True
    return all(_match_term(row, t) for t in query.terms)
