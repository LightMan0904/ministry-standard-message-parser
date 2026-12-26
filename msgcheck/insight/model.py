"""Serializable diagnostic objects.

Raw decoded fields remain in ``Report`` evidence.  This model stores typed
readings and explicit inference metadata; it never parses prose notes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .. import APP_NAME, INSIGHT_SCHEMA_VERSION, PRODUCT_STAGE, VERSION
from ..report import Report, jsonable


@dataclass
class EvidenceRef:
    kind: str                 # frame | field | raw_span | log_line | relation
    ref: str
    detail: str = ""

    def to_dict(self):
        return {"kind": self.kind, "ref": self.ref, "detail": self.detail}


@dataclass
class Observation:
    id: str
    event_id: str
    path: str
    label: str
    display: str
    raw_value: Any = None
    raw_hex: str = ""
    value: Any = None
    unit: str = ""
    value_type: str = "text"  # quantity|identifier|datetime|bool|enum|bitset|bytes|text
    qualifier: str = "按定义解码"
    authority: str = "core"
    certainty: str = "confirmed"
    prominent: bool = False
    group: str = "readings"   # readings | state | alarm | extension | reference
    refs: list[EvidenceRef] = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    def to_dict(self):
        return {
            "id": self.id, "event_id": self.event_id, "path": self.path,
            "label": self.label, "display": self.display,
            "raw_value": jsonable(self.raw_value), "raw_hex": self.raw_hex,
            "value": jsonable(self.value), "unit": self.unit,
            "value_type": self.value_type, "qualifier": self.qualifier,
            "authority": self.authority, "certainty": self.certainty,
            "prominent": self.prominent, "group": self.group,
            "refs": [r.to_dict() for r in self.refs], "extra": jsonable(self.extra),
        }


@dataclass
class CandidateBlock:
    id: str
    event_id: str
    profile: str
    label: str
    authority: str = "reference"
    status: str = "candidate"  # candidate | selected_reference
    observations: list[Observation] = field(default_factory=list)
    boundary: str = ""

    def to_dict(self):
        return {
            "id": self.id, "event_id": self.event_id, "profile": self.profile,
            "label": self.label, "authority": self.authority, "status": self.status,
            "boundary": self.boundary,
            "observations": [o.to_dict() for o in self.observations],
        }


@dataclass
class Event:
    id: str
    frame_index: int
    kind: str
    label: str
    message_id: int | None = None
    message_name: str = ""
    direction: str = ""       # terminal_to_platform | platform_to_terminal | unknown
    protocol: str = ""
    envelope: str = ""
    version: str = ""
    schema_profile: str = "core"
    integrity: str = ""
    body_status: str = ""
    source_id: int = 0
    source_name: str = ""
    modeled: bool = False
    semantic_level: str = "structural_only"  # rich | structural_only | unparsed
    terminal_raw_hex: str = ""
    terminal_display: str = ""
    header_serial: int | None = None
    observations: list[Observation] = field(default_factory=list)
    candidate_ids: list[str] = field(default_factory=list)
    origin: list[dict] = field(default_factory=list)
    raw_hex: str = ""
    gaps: list[str] = field(default_factory=list)
    data: dict = field(default_factory=dict)

    def prominent(self, group=None):
        return [o for o in self.observations if o.prominent and
                (group is None or o.group == group)]

    def to_dict(self):
        return {
            "id": self.id, "frame_index": self.frame_index, "kind": self.kind,
            "label": self.label,
            "message_id": None if self.message_id is None else f"0x{self.message_id:04X}",
            "message_name": self.message_name, "direction": self.direction,
            "protocol": self.protocol, "envelope": self.envelope,
            "version": self.version, "schema_profile": self.schema_profile,
            "integrity": self.integrity, "body": self.body_status,
            "source_id": self.source_id, "source_name": self.source_name,
            "modeled": self.modeled, "semantic_level": self.semantic_level,
            "terminal_raw_hex": self.terminal_raw_hex,
            "terminal_display": self.terminal_display,
            "header_serial": self.header_serial,
            "observations": [o.to_dict() for o in self.observations],
            "candidate_ids": list(self.candidate_ids), "origin": jsonable(self.origin),
            "raw_hex": self.raw_hex, "gaps": list(self.gaps),
            "data": jsonable(self.data),
        }


@dataclass
class Finding:
    id: str
    code: str
    severity: str              # error | attention | info
    title: str
    detail: str
    rule: str
    frame_ids: list[int] = field(default_factory=list)
    refs: list[EvidenceRef] = field(default_factory=list)
    certainty: str = "confirmed"
    basis: str = "protocol_rule"

    def to_dict(self):
        return {
            "id": self.id, "code": self.code, "severity": self.severity,
            "title": self.title, "detail": self.detail, "rule": self.rule,
            "frame_ids": list(self.frame_ids),
            "refs": [r.to_dict() for r in self.refs],
            "certainty": self.certainty, "basis": self.basis,
        }


@dataclass
class Unknown:
    id: str
    code: str
    title: str
    detail: str
    frame_ids: list[int] = field(default_factory=list)
    refs: list[EvidenceRef] = field(default_factory=list)
    authority: str = "unmodeled"
    impact: str = ""
    candidate_ids: list[str] = field(default_factory=list)

    def to_dict(self):
        return {
            "id": self.id, "code": self.code, "title": self.title,
            "detail": self.detail, "frame_ids": list(self.frame_ids),
            "refs": [r.to_dict() for r in self.refs], "authority": self.authority,
            "impact": self.impact, "candidate_ids": list(self.candidate_ids),
        }


@dataclass
class Relation:
    id: str
    type: str
    request_event: str
    response_event: str
    status: str                # confirmed | candidate | indeterminate
    label: str
    basis: str = "protocol_rule"
    rule: str = "ack_link@1"
    fields: dict = field(default_factory=dict)
    boundary: str = ""
    refs: list[EvidenceRef] = field(default_factory=list)

    def to_dict(self):
        return {
            "id": self.id, "type": self.type, "request": self.request_event,
            "response": self.response_event, "status": self.status,
            "label": self.label, "basis": self.basis, "rule": self.rule,
            "fields": jsonable(self.fields), "boundary": self.boundary,
            "refs": [r.to_dict() for r in self.refs],
        }


@dataclass
class InsightReport:
    raw_report: Report
    captures: list[Any]
    protocol: str = "auto"
    version: str = "auto"
    profile: str = "core"
    snapshot: str = ""
    events: list[Event] = field(default_factory=list)
    relations: list[Relation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    unknowns: list[Unknown] = field(default_factory=list)
    candidates: list[CandidateBlock] = field(default_factory=list)
    headline: str = ""
    coverage: dict = field(default_factory=dict)
    schema_version: int = INSIGHT_SCHEMA_VERSION

    def event(self, event_id):
        for e in self.events:
            if e.id == event_id:
                return e
        return None

    def errors(self):
        return [f for f in self.findings if f.severity == "error"]

    def attentions(self):
        return [f for f in self.findings if f.severity == "attention"]

    def to_dict(self, include_evidence=True):
        d = {
            "schema_version": 2,
            "tool": {"name": APP_NAME, "version": VERSION, "stage": PRODUCT_STAGE},
            "context": {
                "protocol": self.protocol, "version": self.version,
                "profile": self.profile, "snapshot": self.snapshot,
                "inputs": [c.summary() for c in self.captures],
            },
            "headline": self.headline,
            "coverage": jsonable(self.coverage),
            "events": [e.to_dict() for e in self.events],
            "relations": [r.to_dict() for r in self.relations],
            "findings": [f.to_dict() for f in self.findings],
            "unknowns": [u.to_dict() for u in self.unknowns],
            "candidates": [c.to_dict() for c in self.candidates],
        }
        if include_evidence:
            d["evidence"] = {
                "raw_report": self.raw_report.to_dict(),
                "captures": [c.to_dict() for c in self.captures],
            }
        return d

