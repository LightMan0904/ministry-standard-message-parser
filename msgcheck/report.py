"""Plain, serialization-friendly report model.

No rendering or GUI code lives here.  Renderers consume these objects and
never reimplement verdicts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import JSON_SCHEMA_VERSION

INTEGRITY_PASS = "pass"
INTEGRITY_FAIL = "fail"
INTEGRITY_INCOMPLETE = "incomplete"
INTEGRITY_AMBIGUOUS = "ambiguous"

BODY_FULL = "full"
BODY_PARTIAL = "partial"
BODY_UNSUPPORTED = "unsupported"

SEVERITY_ORDER = {"error": 0, "warning": 1, "info": 2}


def bytes_hex(data: bytes) -> str:
    return data.hex().upper()


def spaced_hex(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


@dataclass
class Field:
    name: str
    raw: bytes = b""
    value: Any = None
    note: str = ""
    offset: int | None = None       # decoded frame offset, header byte = 0
    length: int | None = None       # raw span length; defaults to len(raw)
    wire_offset: int | None = None  # offset relative to the on-wire frame
    children: list["Field"] = field(default_factory=list)

    def __post_init__(self):
        if self.length is None:
            self.length = len(self.raw)

    def to_dict(self):
        d = {"name": self.name, "raw_hex": bytes_hex(self.raw),
             "length": self.length}
        if self.value is not None:
            d["value"] = jsonable(self.value)
        if self.note:
            d["note"] = self.note
        if self.offset is not None:
            d["offset"] = self.offset
        if self.wire_offset is not None:
            d["wire_offset"] = self.wire_offset
        if self.children:
            d["children"] = [c.to_dict() for c in self.children]
        return d


@dataclass
class FrameResult:
    raw: bytes = b""          # original on-wire bytes
    decoded: bytes = b""      # unescaped frame content (legacy: frame body)
    protocol: str = ""        # legacy | jt808
    envelope: str = ""        # legacy | jt808-old | jt808-2019 | jt808-unknown
    version: str = ""         # 2013-reference | 2019 | draft-1078 ...
    schema_profile: str = "core"
    input_index: int = 0      # 1-based index within its input source
    source: str = ""
    wire_start: int = 0
    wire_end: int = 0
    integrity: str = INTEGRITY_PASS
    body_status: str = BODY_UNSUPPORTED
    message_id: int | None = None
    message_name: str = ""
    direction: str = ""
    summary: str = ""
    fields: list[Field] = field(default_factory=list)
    diagnostics: list[Any] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    @property
    def ok(self):
        return self.integrity == INTEGRITY_PASS

    def add(self, diag):
        self.diagnostics.append(diag)
        return diag

    def errors(self):
        return [d for d in self.diagnostics if d.severity == "error"]

    def warnings(self):
        return [d for d in self.diagnostics if d.severity == "warning"]

    def has_code(self, code):
        return any(d.code == code for d in self.diagnostics)

    def to_dict(self):
        return {
            "index": self.input_index,
            "source": self.source,
            "protocol": self.protocol,
            "envelope": self.envelope,
            "version": self.version,
            "schema_profile": self.schema_profile,
            "wire_start": self.wire_start,
            "wire_end": self.wire_end,
            "raw_hex": bytes_hex(self.raw),
            "decoded_hex": bytes_hex(self.decoded),
            "integrity": self.integrity,
            "body": self.body_status,
            "message_id": None if self.message_id is None else f"0x{self.message_id:04X}",
            "message_name": self.message_name,
            "direction": self.direction,
            "summary": self.summary,
            "fields": [f.to_dict() for f in self.fields],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "metadata": jsonable(self.metadata),
        }


@dataclass
class BodyResult:
    name: str
    status: str = BODY_UNSUPPORTED
    fields: list[Field] = field(default_factory=list)
    diagnostics: list[Any] = field(default_factory=list)


@dataclass
class NoiseRegion:
    source: str
    wire_start: int
    wire_end: int
    detail: str = ""

    @property
    def length(self):
        return self.wire_end - self.wire_start

    def to_dict(self):
        return {"source": self.source, "wire_start": self.wire_start,
                "wire_end": self.wire_end, "length": self.length,
                "detail": self.detail}


@dataclass
class MessageGroup:
    group_id: str
    key: tuple
    protocol: str = "jt808"
    envelope: str = ""
    version: str = ""
    schema_profile: str = "core"
    terminal_hex: str = ""
    message_id: int | None = None
    message_name: str = ""
    direction: str = ""
    total: int = 0
    expected_first_serial: int | None = None
    fragment_numbers: list[int] = field(default_factory=list)  # frame indices, 1-based
    received_indices: list[int] = field(default_factory=list)
    missing_indices: list[int] = field(default_factory=list)
    duplicate_count: int = 0
    status: str = "incomplete"  # assembled | incomplete | conflict | limit
    body_status: str = BODY_UNSUPPORTED
    assembled_body: bytes = b""
    fields: list[Field] = field(default_factory=list)
    diagnostics: list[Any] = field(default_factory=list)
    message: str = ""

    def to_dict(self):
        return {
            "group_id": self.group_id,
            "protocol": self.protocol,
            "envelope": self.envelope,
            "version": self.version,
            "schema_profile": self.schema_profile,
            "terminal_hex": self.terminal_hex,
            "message_id": None if self.message_id is None else f"0x{self.message_id:04X}",
            "message_name": self.message_name,
            "direction": self.direction,
            "total": self.total,
            "expected_first_serial": self.expected_first_serial,
            "frames": list(self.fragment_numbers),
            "received_indices": list(self.received_indices),
            "missing_indices": list(self.missing_indices),
            "duplicate_count": self.duplicate_count,
            "status": self.status,
            "body": self.body_status,
            "assembled_body_hex": bytes_hex(self.assembled_body),
            "fields": [f.to_dict() for f in self.fields],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "message": self.message,
        }


@dataclass
class Report:
    frames: list[FrameResult] = field(default_factory=list)
    groups: list[MessageGroup] = field(default_factory=list)
    noise: list[NoiseRegion] = field(default_factory=list)
    diagnostics: list[Any] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    protocol_mode: str = "auto"
    version_mode: str = "auto"
    profile: str = "core"
    exit_code: int = 0
    headline: str = ""

    def counts(self):
        c = {"frames": len(self.frames), "integrity_pass": 0, "integrity_fail": 0,
             "integrity_incomplete": 0, "integrity_ambiguous": 0,
             "body_full": 0, "body_partial": 0, "body_unsupported": 0,
             "groups_assembled": 0, "groups_incomplete": 0,
             "groups_conflict": 0}
        for f in self.frames:
            c["integrity_" + f.integrity] = c.get("integrity_" + f.integrity, 0) + 1
            c["body_" + f.body_status] = c.get("body_" + f.body_status, 0) + 1
        for g in self.groups:
            c["groups_" + ("assembled" if g.status == "assembled" else
                           "incomplete" if g.status == "incomplete" else "conflict")] += 1
        return c

    def compute_exit(self):
        hard = any(f.integrity == "fail" for f in self.frames)
        hard |= any(d.severity == "error" for f in self.frames
                    for d in f.diagnostics)
        hard |= any(g.status == "assembled" and any(
            d.severity == "error" for d in g.diagnostics) for g in self.groups)
        soft = any(f.integrity in ("incomplete", "ambiguous") for f in self.frames)
        soft |= any(g.status in ("incomplete", "conflict", "limit") for g in self.groups)
        soft |= any(f.body_status in (BODY_PARTIAL, BODY_UNSUPPORTED)
                    for f in self.frames if f.integrity == INTEGRITY_PASS)
        soft |= any(g.status == "assembled" and g.body_status in (BODY_PARTIAL, BODY_UNSUPPORTED)
                    for g in self.groups)
        soft |= any(d.code in (ENCRYPTED_BODY, UNKNOWN_PROTOCOL_VERSION,
                               DIRECTORY_ONLY)
                    for f in self.frames for d in f.diagnostics)
        soft |= any(g.status == "assembled" and any(
            d.code in (ENCRYPTED_BODY, UNKNOWN_PROTOCOL_VERSION)
            for d in g.diagnostics) for g in self.groups)
        if hard:
            return 1
        if soft:
            return 3
        return 0

    def to_dict(self):
        return {
            "schema_version": JSON_SCHEMA_VERSION,
            "protocol_mode": self.protocol_mode,
            "version_mode": self.version_mode,
            "profile": self.profile,
            "exit_code": self.exit_code,
            "sources": self.sources,
            "counts": self.counts(),
            "frames": [f.to_dict() for f in self.frames],
            "groups": [g.to_dict() for g in self.groups],
            "noise": [n.to_dict() for n in self.noise],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


def jsonable(obj):
    if isinstance(obj, bytes):
        return bytes_hex(obj)
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [jsonable(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


# Imported at the end to avoid a cycle at module import time.
from .diagnostics import (  # noqa: E402
    ENCRYPTED_BODY, UNKNOWN_PROTOCOL_VERSION, DIRECTORY_ONLY, SOURCE_ERRATUM,
)
