"""Hex rows, decoded↔wire byte mapping and hex note texts (pure logic)."""
from __future__ import annotations

from dataclasses import dataclass

HEX_WIDTH = 16
BYTE_DELIMITER_NOTE = "该字节为定界符或转义填充字节，不属于去转义后内容"


@dataclass(frozen=True)
class HexRow:
    offset: int          # index of the first byte in this row (0, 16, 32 ...)
    data: bytes          # bytes of this row (<= HEX_WIDTH)
    start_index: int     # same as offset (kept as a semantic alias)

    @property
    def hex_cells(self) -> tuple[str, ...]:
        return tuple(f"{b:02X}" for b in self.data)

    @property
    def ascii_text(self) -> str:
        return "".join(chr(b) if 32 <= b < 127 else "." for b in self.data)

    @property
    def byte_offsets(self) -> tuple[int, ...]:
        return tuple(range(self.offset, self.offset + len(self.data)))


@dataclass(frozen=True)
class ByteMaps:
    primary_bytes: bytes
    primary_label: str      # "去转义后" | "原始线上"
    raw_bytes: bytes
    primary_to_raw: tuple[int, ...] | None
    raw_to_primary: tuple[int, ...] | None
    mapping_ok: bool


def build_hex_rows(data: bytes, *, width: int = HEX_WIDTH) -> tuple[HexRow, ...]:
    data = bytes(data or b"")
    if width <= 0:
        width = HEX_WIDTH
    rows: list[HexRow] = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        rows.append(HexRow(offset=off, data=chunk, start_index=off))
    return tuple(rows)


def spaced_hex_bytes(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in (data or b""))


def hex_dump_text(data: bytes) -> str:
    lines: list[str] = []
    data = bytes(data or b"")
    for off in range(0, len(data), HEX_WIDTH):
        ch = data[off:off + HEX_WIDTH]
        hx = " ".join(f"{b:02X}" for b in ch)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in ch)
        lines.append(f"{off:08X}  {hx:<47}  |{asc}|")
    return "\n".join(lines)


def _empty_maps() -> ByteMaps:
    return ByteMaps(b"", "原始线上", b"", None, None, False)


def build_byte_maps(frame) -> ByteMaps:
    if frame is None:
        return _empty_maps()
    raw = bytes(frame.raw or b"")
    dec = bytes(frame.decoded or b"")
    protocol = getattr(frame, "protocol", "") or ""
    if protocol == "legacy":
        ident = tuple(range(len(raw)))
        return ByteMaps(raw, "原始线上", raw, ident, ident, True)
    if (protocol == "jt808" and len(raw) >= 2
            and raw[:1] == b"\x7e" and raw[-1:] == b"\x7e" and dec):
        from ..framing.jt808 import unescape
        d2, wire_map, err = unescape(raw[1:-1])
        if err is None and d2 == dec:
            p2r = tuple(wire_map)
            r2p = [-1] * len(raw)
            for di, wi in enumerate(wire_map):
                if 0 <= wi < len(raw):
                    r2p[wi] = di
            return ByteMaps(dec, "去转义后", raw, p2r, tuple(r2p), True)
    if (dec and len(raw) >= 2 and raw[0] == 0x7E and raw[-1] == 0x7E
            and raw[1:-1] == dec):
        p2r = tuple(range(1, len(dec) + 1))
        r2p = [-1] * len(raw)
        for i in range(len(dec)):
            r2p[i + 1] = i
        return ByteMaps(dec, "去转义后", raw, p2r, tuple(r2p), True)
    # Fallback: primary view is raw bytes; a decoded-only frame (no raw)
    # keeps decoded bytes so the hex view still has content.
    primary = raw if raw else dec
    return ByteMaps(primary, "原始线上", raw, None, None, False)


def map_span(span, mapping) -> tuple[int, int] | None:
    if span is None or mapping is None:
        return None
    try:
        s, e = span
    except (TypeError, ValueError):
        return None
    if e <= s:
        return None
    start = max(0, s)
    stop = min(e, len(mapping))
    if stop <= start:
        return None
    vals = [mapping[i] for i in range(start, stop) if mapping[i] >= 0]
    if not vals:
        return None
    return (min(vals), max(vals) + 1)


def primary_span_to_raw_span(maps: ByteMaps, span) -> tuple[int, int] | None:
    if not maps.mapping_ok or maps.primary_to_raw is None:
        return None
    return map_span(span, maps.primary_to_raw)


def raw_span_to_primary_span(maps: ByteMaps, span) -> tuple[int, int] | None:
    if not maps.mapping_ok or maps.raw_to_primary is None:
        return None
    return map_span(span, maps.raw_to_primary)


def hex_note_for_field(fields, readings, row_index: int, maps: ByteMaps) -> str:
    row = fields[row_index]
    span = row.decoded_span
    if span is None:
        return f"选中 {row.name}（字段 #{row.index + 1}）· 该字段无独立字节区间"
    s, e = span
    data = bytes(maps.primary_bytes[s:min(e, len(maps.primary_bytes))])
    shown = data[:24]
    hx = spaced_hex_bytes(shown) + (" …" if len(data) > 24 else "")
    note = (f"选中 {row.name}（字段 #{row.index + 1}）· {maps.primary_label}字节 "
            f"[{s},{e}) · {hx}")
    matches = [r for r in readings
               if r.kind == "item" and r.decoded_span == span and r.value]
    if len(matches) == 1:
        note += f" → {matches[0].value}"
    note += " · 点击任意字节可反查所属字段"
    return note


def hex_note_for_byte(fields, primary_index: int, maps: ByteMaps, *,
                      view_label: str) -> str:
    from .detail import field_for_byte
    idx = field_for_byte(fields, primary_index)
    if 0 <= primary_index < len(maps.primary_bytes):
        hexval = spaced_hex_bytes(maps.primary_bytes[primary_index:primary_index + 1])
    else:
        hexval = ""
    body = f"字节 0x{primary_index:04X}（{view_label}）"
    if idx is None:
        if hexval:
            return f"{body} · {hexval} 未归属于已解码字段"
        return f"{body} · 未归属于已解码字段"
    row = fields[idx]
    s, e = row.decoded_span
    return (f"{body}· {hexval} → {row.name}（字段 #{row.index + 1}）"
            f"· 字节区间 [{s},{e})")
