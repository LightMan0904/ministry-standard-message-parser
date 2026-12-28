"""Pure-Python row views and per-frame status for the workbench message table.

This module must stay free of Qt/GUI imports so it can be unit-tested and
reused by both the GUI and the command line helpers.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..insight.bulk import BulkReport
    from ..insight.model import Event

DIRECTION_TEXT = {
    "terminal_to_platform": "终端→平台",
    "platform_to_terminal": "平台→终端",
    "unknown": "—",
}
STATUS_TEXT = {
    "ok": "完整",
    "attention": "注意",
    "fail": "校验失败",
    "structural": "仅结构",
    "reference": "参考",
}
# Sort order for the status column: most severe first.
STATUS_RANK = {"fail": 0, "attention": 1, "structural": 2, "reference": 3, "ok": 4}


@dataclass(frozen=True)
class RowView:
    frame_index: int
    event_id: str                 # Event.id verbatim, e.g. "evt:1"
    kind: str                     # Event.kind, e.g. "location.report"
    label: str                    # Event.label
    message_id: int | None
    message_id_text: str          # "0x0200"; "" when None
    message_name: str
    direction: str                # raw direction code
    direction_text: str
    terminal_display: str
    terminal_raw_hex: str
    terminal_short: str
    header_serial: int | None
    serial_text: str              # str(serial) or "—"
    integrity: str                # pass / fail / incomplete / ambiguous
    integrity_pass: bool
    modeled: bool
    status: str                   # ok / attention / fail / structural
    status_text: str
    key_line: str
    origin_text: str
    origin_line: int | None
    matched: bool                 # ack.general confirmed field match
    unmatched: bool               # ack.general with unmatched/ambiguous relation
    is_location: bool
    unlocated: bool
    has_alarm: bool
    has_error_finding: bool
    has_attention_finding: bool
    unknown_keys: tuple[str, ...]  # "code:label", excluding relation.*
    relation_ids: tuple[str, ...]
    search_blob: str               # lower-cased full-text search blob
    is_reference: bool = False     # decoded by 1078 draft reference only


def terminal_short(text: str, *, head: int = 4, tail: int = 4,
                   threshold: int = 12) -> str:
    if not text:
        return "—"
    if len(text) <= threshold:
        return text
    return text[:head] + "…" + text[-tail:]


def origin_text(event: "Event") -> str:
    if not event.origin:
        return "来源未知"
    o = event.origin[0] or {}
    func = o.get("function_raw") or o.get("category") or "记录"
    header_line = o.get("header_line")
    if header_line is not None:
        return f"{func} L{header_line}"
    return str(func)


def key_line_text(event: "Event") -> str:
    if event.integrity != "pass":
        return "未通过完整性：" + (event.gaps[0] if event.gaps else event.integrity)
    if event.semantic_level == "reference":
        displays = [o.display for o in event.observations
                    if o.prominent and o.authority == "reference"][:4]
        if not displays:
            displays = [o.display for o in event.observations[:3]]
        text = "；".join(displays) if displays else "无摘要"
        return "1078 参考：" + text
    if not event.modeled:
        return "仅结构解码，无业务摘要"
    if event.kind == "location.report":
        by = {o.path: o for o in event.observations}
        pos = by.get("state.positioned")
        unlocated = pos is not None and pos.value is False
        encrypted = bool(event.data.get("encrypted"))
        parts: list[str] = []
        if unlocated:
            parts.append("未定位")
        if (not unlocated and not encrypted
                and "position.latitude" in by and "position.longitude" in by):
            parts.append(by["position.latitude"].display)
            parts.append(by["position.longitude"].display)
        if "motion.speed" in by:
            parts.append(by["motion.speed"].display)
        for o in event.observations:
            if o.group == "state" and o.prominent and o.path != "state.positioned":
                d = o.display
                if o.path == "state.motion":
                    d = d.replace("车辆行驶状态：", "")
                parts.append(d)
        alarm = by.get("alarm.active")
        if alarm is not None and alarm.value:
            parts.append("报警：" + "、".join(alarm.value))
        if unlocated:
            parts.append("坐标仅原值")
        return " · ".join(parts) if parts else "无关键读数"
    if event.kind == "ack.general":
        a = event.data.get("ack") or {}
        if not a:
            return "应答字段缺失"
        label = a.get("result_label") or "未定义结果"
        return (f"应答流水 {a.get('serial')} → {a.get('response_id_hex')} · "
                f"{a.get('result')}（{label}）")
    displays = [o.display for o in event.observations[:3]]
    return "；".join(displays) if displays else "无摘要"


def event_status(event: "Event", *, error_frames: set[int],
                 attention_frames: set[int]) -> str:
    if event.integrity != "pass" or event.frame_index in error_frames:
        return "fail"
    if event.frame_index in attention_frames:
        return "attention"
    if event.semantic_level == "reference":
        return "reference"
    if not event.modeled:
        return "structural"
    return "ok"


def build_row_views(report: "BulkReport") -> tuple[RowView, ...]:
    events = list(report.events)
    frame_of = {e.id: e.frame_index for e in events}
    error_frames: set[int] = set()
    attention_frames: set[int] = set()
    for f in report.findings:
        if f.severity == "error":
            error_frames.update(f.frame_ids)
        elif f.severity == "attention":
            attention_frames.update(f.frame_ids)
    matched_frames = {
        frame_of[r.response_event]
        for r in report.relations
        if r.status == "confirmed" and r.response_event in frame_of
    }
    unmatched_frames = {
        i for g in report.unknown_groups
        if g.get("code") in ("relation.unmatched_ack", "relation.ambiguous_ack")
        for i in g.get("frames", [])
    }
    search_unknowns = [
        g for g in report.unknown_groups
        if not (g.get("code") or "").startswith("relation.")
    ]
    findings = list(report.findings)
    relations = list(report.relations)

    rows: list[RowView] = []
    for e in events:
        message_id_text = f"0x{e.message_id:04X}" if e.message_id is not None else ""
        direction_text = DIRECTION_TEXT.get(e.direction, "—")
        serial_text = str(e.header_serial) if e.header_serial is not None else "—"
        status = event_status(e, error_frames=error_frames,
                              attention_frames=attention_frames)
        status_text = STATUS_TEXT[status]
        key_line = key_line_text(e)
        origin = origin_text(e)
        origin_line = (e.origin[0] or {}).get("header_line") if e.origin else None
        is_location = e.kind == "location.report"
        by = {o.path: o for o in e.observations}
        pos = by.get("state.positioned")
        unlocated = pos is not None and pos.value is False
        alarm_obs = by.get("alarm.active")
        has_alarm = (alarm_obs is not None
                     and isinstance(alarm_obs.value, list)
                     and len(alarm_obs.value) > 0)
        my_unknowns = [g for g in search_unknowns
                       if e.frame_index in g.get("frames", [])]
        unknown_keys = tuple(
            f"{g.get('code', '')}:{g.get('label', '')}" for g in my_unknowns)
        my_findings = [f for f in findings if e.frame_index in f.frame_ids]
        has_error = any(f.severity == "error" for f in my_findings)
        has_attention = any(f.severity == "attention" for f in my_findings)
        relation_ids = tuple(
            r.id for r in relations
            if r.request_event == e.id or r.response_event == e.id)
        matched = e.kind == "ack.general" and e.frame_index in matched_frames
        unmatched = e.kind == "ack.general" and e.frame_index in unmatched_frames
        terminal_display = e.terminal_display or ""
        terminal_raw_hex = e.terminal_raw_hex or ""

        fragments = [
            e.label, e.message_name, e.kind, message_id_text, e.direction,
            direction_text, terminal_display, terminal_raw_hex, serial_text,
            e.integrity, status, status_text, key_line, origin,
        ]
        for g in my_unknowns:
            fragments.append(g.get("label", ""))
            fragments.append(g.get("code", ""))
        for f in my_findings:
            fragments.append(f.title)
            fragments.append(f.detail)
        search_blob = "\n".join(x for x in fragments if x).lower()

        rows.append(RowView(
            frame_index=e.frame_index,
            event_id=e.id,
            kind=e.kind,
            label=e.label,
            message_id=e.message_id,
            message_id_text=message_id_text,
            message_name=e.message_name,
            direction=e.direction,
            direction_text=direction_text,
            terminal_display=terminal_display,
            terminal_raw_hex=terminal_raw_hex,
            terminal_short=terminal_short(terminal_display),
            header_serial=e.header_serial,
            serial_text=serial_text,
            integrity=e.integrity,
            integrity_pass=e.integrity == "pass",
            modeled=bool(e.modeled),
            status=status,
            status_text=status_text,
            key_line=key_line,
            origin_text=origin,
            origin_line=origin_line,
            matched=matched,
            unmatched=unmatched,
            is_location=is_location,
            unlocated=unlocated,
            has_alarm=has_alarm,
            has_error_finding=has_error,
            has_attention_finding=has_attention,
            unknown_keys=unknown_keys,
            relation_ids=relation_ids,
            search_blob=search_blob,
            is_reference=(e.semantic_level == "reference"),
        ))
    return tuple(rows)
