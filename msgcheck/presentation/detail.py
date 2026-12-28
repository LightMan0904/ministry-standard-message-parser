"""Detail panel pure logic: reading rows, flattened field tree and lookups."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .byteview import build_byte_maps, primary_span_to_raw_span, spaced_hex_bytes
from .rows import DIRECTION_TEXT, origin_text

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..insight.bulk import BulkReport
    from ..insight.model import Event

READING_GROUPS = (
    ("readings", "关键读数"),
    ("alarm", "报警位"),
    ("state", "状态位（关键）"),
    ("extensions", "附加项"),
)

# group(1) is the single-record local frame number written by semantics; it
# is parsed but never used to filter (see B.1 in implementation spec).
_REF_DECODED_RE = re.compile(r"^frame:(-?\d+):decoded:(\d+):(\d+)$")
_REF_WIRE_RE = re.compile(r"^frame:(-?\d+):wire:(\d+):(\d+)$")


@dataclass(frozen=True)
class ReadingRow:
    kind: str                 # sep | item | relation | integrity | candidate
    label: str
    value: str = ""
    raw: str = ""
    path: str | None = None
    group: str = ""
    qualifier: str = ""
    warning: bool = False
    obs_id: str | None = None
    decoded_span: tuple[int, int] | None = None
    candidate: bool = False


@dataclass(frozen=True)
class FieldRow:
    index: int
    depth: int
    name: str
    value_text: str
    note: str
    raw_len: int
    offset: int | None
    wire_offset: int | None
    decoded_span: tuple[int, int] | None
    wire_span: tuple[int, int] | None
    has_children: bool
    parent_index: int | None


@dataclass(frozen=True)
class EventDetail:
    event_id: str
    frame_index: int
    header_text: str
    readings: tuple[ReadingRow, ...]
    fields: tuple[FieldRow, ...]
    frame: object | None
    raw: bytes
    decoded: bytes
    primary_bytes: bytes
    primary_label: str
    mapping_ok: bool
    raw_to_primary: tuple[int, ...] | None
    primary_to_raw: tuple[int, ...] | None
    modeled: bool
    integrity: str
    tab_suffix: str


def span_from_refs(refs, frame_index: int = 0) -> tuple[int, int] | None:
    for r in refs or ():
        if getattr(r, "kind", None) != "field":
            continue
        m = _REF_DECODED_RE.match(getattr(r, "ref", "") or "")
        if m:
            s, e = int(m.group(2)), int(m.group(3))
            if e > s:
                return (s, e)
    return None


def wire_span_from_refs(refs, frame_index: int = 0) -> tuple[int, int] | None:
    for r in refs or ():
        if getattr(r, "kind", None) != "raw_span":
            continue
        m = _REF_WIRE_RE.match(getattr(r, "ref", "") or "")
        if m:
            s, e = int(m.group(2)), int(m.group(3))
            if e > s:
                return (s, e)
    return None


def _validated_span(refs, frame_index: int,
                    field_spans: set[tuple[int, int]] | None
                    ) -> tuple[int, int] | None:
    span = span_from_refs(refs, frame_index)
    if span is not None and field_spans is not None and span not in field_spans:
        span = None
    return span


def build_reading_rows(report: "BulkReport", event: "Event", *,
                       field_spans: set[tuple[int, int]] | None = None
                       ) -> tuple[ReadingRow, ...]:
    if event.integrity != "pass":
        gaps = event.gaps or [event.integrity]
        return tuple(ReadingRow("integrity", "完整性问题", str(g), "")
                     for g in gaps)
    if event.semantic_level == "reference":
        refs = [o for o in event.observations if o.authority == "reference"]
        if not refs:
            return (ReadingRow(
                "item", "1078 报批稿参考",
                "仅结构解码，本消息类型暂无参考读数；见字段明细/原始字节", ""),)
        rows = [ReadingRow("sep", "1078 报批稿参考语义（非正式标准符合性，不覆盖核心标准事实）")]
        for o in refs:
            rows.append(ReadingRow(
                "item", o.label, o.display, o.raw_hex,
                path=o.path, group="reference", qualifier=o.qualifier,
                obs_id=o.id,
                decoded_span=_validated_span(o.refs, event.frame_index, field_spans),
            ))
        return tuple(rows)
    if not event.modeled:
        return (ReadingRow(
            "item", "业务摘要",
            "仅结构解码，本消息类型暂无业务读数；见字段明细/原始字节", ""),)
    main = [
        o for o in event.observations
        if o.authority == "core"
        and (o.prominent or o.group in ("alarm", "readings", "extensions"))
    ]
    rows: list[ReadingRow] = []
    if event.kind == "ack.general":
        for r in report.relations:
            if r.response_event == event.id:
                rows.append(ReadingRow(
                    "relation", "字段匹配", r.label, r.id, group="relation",
                    qualifier="仅证明协议字段指向请求"))
    for g, title in READING_GROUPS:
        arr = [o for o in main if o.group == g]
        if not arr:
            continue
        rows.append(ReadingRow("sep", f"{title}（{len(arr)}）"))
        for o in arr:
            rows.append(ReadingRow(
                "item", o.label, o.display, o.raw_hex,
                path=o.path, group=o.group, qualifier=o.qualifier,
                warning=(o.path == "state.positioned" and o.value is False),
                obs_id=o.id,
                decoded_span=_validated_span(o.refs, event.frame_index, field_spans),
            ))
    for b in report.candidates_for(event):
        if not b.observations:
            continue
        rows.append(ReadingRow("sep", "1078 报批稿参考候选（不覆盖核心标准事实）"))
        for o in b.observations:
            rows.append(ReadingRow(
                "candidate", o.label, o.display, o.raw_hex,
                path=o.path, group="reference", qualifier=o.qualifier,
                obs_id=o.id,
                decoded_span=_validated_span(o.refs, event.frame_index, field_spans),
                candidate=True,
            ))
    return tuple(rows)


def build_field_rows(event, frame, *, byte_maps=None) -> tuple[FieldRow, ...]:
    if frame is None:
        return ()
    rows: list[FieldRow] = []

    def walk(fields, depth: int, parent_index: int | None) -> None:
        for f in fields or ():
            raw = f.raw or b""
            raw_len = len(raw) if raw else (f.length or 0)
            if f.value is not None:
                value_text = str(f.value)
            elif raw:
                value_text = spaced_hex_bytes(raw)
            else:
                value_text = ""
            value_text = value_text[:240]
            offset = f.offset
            length = f.length or 0
            decoded_span = ((offset, offset + length)
                            if (offset is not None and length > 0) else None)
            if byte_maps is not None and byte_maps.mapping_ok:
                wire_span = primary_span_to_raw_span(byte_maps, decoded_span)
            elif byte_maps is not None:
                wire_span = None
            else:
                wire_span = ((f.wire_offset, f.wire_offset + length)
                             if (f.wire_offset is not None and length > 0) else None)
            index = len(rows)
            rows.append(FieldRow(
                index=index,
                depth=depth,
                name=f.name,
                value_text=value_text,
                note=f.note or "",
                raw_len=raw_len,
                offset=offset,
                wire_offset=f.wire_offset,
                decoded_span=decoded_span,
                wire_span=wire_span,
                has_children=bool(f.children),
                parent_index=parent_index,
            ))
            if f.children:
                walk(f.children, depth + 1, index)

    walk(frame.fields, 0, None)
    return tuple(rows)


def header_text(report, event) -> str:
    mid = f" 0x{event.message_id:04X}" if event.message_id is not None else ""
    return (f"#{event.frame_index} {event.label}{mid} · "
            f"{DIRECTION_TEXT.get(event.direction, '—')} · {origin_text(event)}")


def build_event_detail(report: "BulkReport", event: "Event") -> EventDetail:
    frame = report.frames.get(event.frame_index)
    maps = build_byte_maps(frame)
    fields = build_field_rows(event, frame, byte_maps=maps)
    field_spans = {f.decoded_span for f in fields
                   if f.raw_len > 0 and f.decoded_span is not None}
    readings = build_reading_rows(report, event, field_spans=field_spans)
    raw = frame.raw if frame else b""
    decoded = frame.decoded if frame else b""
    tab_suffix = ("" if (event.modeled and event.integrity == "pass")
                  else " 参考" if event.semantic_level == "reference"
                  else " 仅结构")
    return EventDetail(
        event_id=event.id,
        frame_index=event.frame_index,
        header_text=header_text(report, event),
        readings=readings,
        fields=fields,
        frame=frame,
        raw=raw,
        decoded=decoded,
        primary_bytes=maps.primary_bytes,
        primary_label=maps.primary_label,
        mapping_ok=maps.mapping_ok,
        raw_to_primary=maps.raw_to_primary,
        primary_to_raw=maps.primary_to_raw,
        modeled=event.modeled,
        integrity=event.integrity,
        tab_suffix=tab_suffix,
    )


def find_field_for_span(fields, span) -> int | None:
    cands = [f for f in fields
             if f.raw_len > 0 and f.decoded_span == span]
    if not cands:
        return None
    best = min(cands, key=lambda f: (f.depth, f.index))
    return best.index


def find_reading_for_span(readings, span) -> ReadingRow | None:
    for r in readings:
        if r.kind in ("item", "candidate") and r.decoded_span == span:
            return r
    return None


def field_for_byte(fields, index: int) -> int | None:
    cands = []
    for f in fields:
        span = f.decoded_span
        if f.raw_len > 0 and span is not None and span[0] <= index < span[1]:
            cands.append(f)
    if not cands:
        return None
    best = min(cands, key=lambda f: (f.decoded_span[1] - f.decoded_span[0],
                                     -f.depth, f.index))
    return best.index


def field_offset_text(row: FieldRow) -> str:
    if row.wire_offset is not None:
        prefix = f"线上@0x{row.wire_offset:04X}"
    elif row.offset is not None:
        prefix = f"@0x{row.offset:04X}"
    else:
        prefix = ""
    if prefix and row.raw_len > 0:
        return f"{prefix} · {row.raw_len}B"
    return prefix
