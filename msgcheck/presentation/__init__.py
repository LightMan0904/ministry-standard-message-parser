"""Pure-logic presentation layer for the workbench UI (no Qt imports).

Everything here turns a :class:`~msgcheck.insight.bulk.BulkReport` into
plain, immutable view data: table rows, query matching, overview groups,
metric chips, detail readings/fields, byte maps and hex rows.
"""
from __future__ import annotations

from .byteview import (
    BYTE_DELIMITER_NOTE,
    HEX_WIDTH,
    ByteMaps,
    HexRow,
    build_byte_maps,
    build_hex_rows,
    hex_dump_text,
    hex_note_for_byte,
    hex_note_for_field,
    map_span,
    primary_span_to_raw_span,
    raw_span_to_primary_span,
    spaced_hex_bytes,
)
from .detail import (
    READING_GROUPS,
    EventDetail,
    FieldRow,
    ReadingRow,
    build_event_detail,
    build_field_rows,
    build_reading_rows,
    field_for_byte,
    field_offset_text,
    find_field_for_span,
    find_reading_for_span,
    header_text,
    span_from_refs,
    wire_span_from_refs,
)
from .overview import (
    UNKNOWN_MORE_LIMIT,
    MetricChip,
    Overview,
    OverviewGroup,
    OverviewRow,
    build_empty_chips,
    build_metric_chips,
    build_overview,
    compact_headline,
    filter_description,
    matches_filter,
    no_frames_banner,
    summary_tone,
    unknown_group_display,
)
from .query import (
    EMPTY_QUERY,
    FIELD_ALIASES,
    STATUS_QUERY_ALIASES,
    Query,
    Term,
    matches_query,
    parse_query,
)
from .rows import (
    DIRECTION_TEXT,
    STATUS_RANK,
    STATUS_TEXT,
    RowView,
    build_row_views,
    event_status,
    key_line_text,
    origin_text,
    terminal_short,
)

__all__ = [
    "RowView", "build_row_views", "key_line_text", "origin_text",
    "terminal_short", "event_status", "DIRECTION_TEXT", "STATUS_TEXT",
    "STATUS_RANK",
    "Term", "Query", "EMPTY_QUERY", "parse_query", "matches_query",
    "matches_filter", "filter_description", "FIELD_ALIASES",
    "STATUS_QUERY_ALIASES",
    "OverviewRow", "OverviewGroup", "Overview", "MetricChip",
    "build_overview", "build_metric_chips", "build_empty_chips",
    "compact_headline", "summary_tone", "unknown_group_display",
    "no_frames_banner", "UNKNOWN_MORE_LIMIT",
    "ReadingRow", "FieldRow", "EventDetail", "build_reading_rows",
    "build_field_rows", "build_event_detail", "find_field_for_span",
    "find_reading_for_span", "field_for_byte", "field_offset_text",
    "header_text", "span_from_refs", "wire_span_from_refs",
    "READING_GROUPS",
    "HexRow", "ByteMaps", "build_hex_rows", "hex_dump_text",
    "spaced_hex_bytes", "build_byte_maps", "primary_span_to_raw_span",
    "raw_span_to_primary_span", "map_span", "hex_note_for_field",
    "hex_note_for_byte", "HEX_WIDTH", "BYTE_DELIMITER_NOTE",
]
