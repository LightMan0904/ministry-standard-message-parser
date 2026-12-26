"""Line-aware, loss-preserving capture model used by the V0.9.0 workbench.

The legacy ``inputs.extract_hex`` entry remains as a low-level compatibility
adapter.  Product code uses ``CaptureDocument`` instead, so a frame can be
traced back to its original log records/lines and non-payload context is not
silently thrown away.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import re
from typing import Any

from .diagnostics import ODD_HEX_DIGIT, Diagnostic, WARNING
from .inputs import InputSource, _token_hex, extract_hex
from .report import bytes_hex

SERIAL_RE = re.compile(
    r"^\s*(?P<channel>\S+)\s+(?P<time>\d{1,2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+"
    r"(?P<category>[A-Za-z]+)\s+(?P<content>.*)$"
)
HEADER_LEN_RE = re.compile(r"\.Len=(?P<n>\d+)")
ADDR_RE = re.compile(r"Addr=(?P<addr>[^,\s]+)")


def _clean_hex(content: str):
    """Return (bytes, raw-normalized hex, warning) for a pure hex payload."""
    s = content.strip().strip(" \t\r\n")
    h = _token_hex(s)
    if not h or len(h) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", h):
        return None
    return bytes.fromhex(h), h.upper(), None


@dataclass
class PayloadSegment:
    line_no: int
    record_id: str
    raw_text: str
    char_start: int
    char_end: int
    byte_start: int          # global normalized payload offset
    byte_end: int
    record_byte_start: int
    record_byte_end: int

    def to_dict(self):
        return self.__dict__.copy()


@dataclass
class LogRecord:
    record_id: str
    source_id: int
    channel: str = ""
    log_time: str = ""
    category: str = ""
    kind: str = "unparsed"   # text_payload | internal_trace | text_context | unparsed | implicit_hex | raw
    function_raw: str = ""
    header_line: int | None = None
    payload_lines: list[int] = field(default_factory=list)
    line_numbers: list[int] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)
    raw_text: str = ""
    declared_len: int | None = None
    addr_raw: str = ""
    metadata_raw: str = ""
    payload: bytes = b""
    segments: list[PayloadSegment] = field(default_factory=list)
    global_start: int = 0
    global_end: int = 0
    complete: bool = True
    diagnostics: list[str] = field(default_factory=list)
    context_only: bool = False

    @property
    def observed_len(self):
        return len(self.payload)

    def to_dict(self):
        return {
            "record_id": self.record_id, "source_id": self.source_id,
            "channel": self.channel, "log_time": self.log_time,
            "category": self.category, "kind": self.kind,
            "function_raw": self.function_raw, "header_line": self.header_line,
            "payload_lines": list(self.payload_lines),
            "line_numbers": list(self.line_numbers),
            "raw_text": self.raw_text, "declared_len": self.declared_len,
            "observed_len": self.observed_len, "addr_raw": self.addr_raw,
            "metadata_raw": self.metadata_raw,
            "payload_hex": bytes_hex(self.payload),
            "byte_range": [self.global_start, self.global_end],
            "complete": self.complete, "diagnostics": list(self.diagnostics),
            "context_only": self.context_only,
        }


@dataclass
class CaptureDocument:
    source_name: str
    source_id: int
    payload: bytes
    records: list[LogRecord]
    diagnostics: list[Diagnostic] = field(default_factory=list)
    raw_bytes: bool = False
    sha256: str = ""
    input_format: str = "text"
    original_size: int = 0
    format_meta: dict = field(default_factory=dict)

    @property
    def text_records(self):
        return [r for r in self.records if r.kind in ("text_payload", "implicit_hex")]

    @property
    def context_records(self):
        return [r for r in self.records if r.kind == "internal_trace"]

    @property
    def unparsed_records(self):
        return [r for r in self.records if r.kind in ("unparsed", "text_context")]

    def to_input_source(self) -> InputSource:
        return InputSource(name=self.source_name, data=self.payload,
                           binary=self.raw_bytes,
                           diagnostics=list(self.diagnostics))

    def origin_for(self, wire_start: int, wire_end: int) -> list[dict]:
        """Map a half-open range in the normalized payload to log origins."""
        out = []
        for rec in self.records:
            if not rec.segments:
                continue
            segs = [s for s in rec.segments
                    if s.byte_start < wire_end and s.byte_end > wire_start]
            if not segs:
                continue
            out.append({
                "record_id": rec.record_id, "function_raw": rec.function_raw,
                "category": rec.category, "channel": rec.channel,
                "log_time": rec.log_time,
                "header_line": rec.header_line,
                "payload_lines": sorted({s.line_no for s in segs}),
                "declared_len": rec.declared_len, "record_len": rec.observed_len,
                "complete": rec.complete, "byte_range": [wire_start, wire_end],
            })
        return out

    def summary(self) -> dict:
        return {
            "source_name": self.source_name, "payload_bytes": len(self.payload),
            "sha256": self.sha256,
            "text_records": len(self.text_records),
            "context_records": len(self.context_records),
            "unparsed_records": len(self.unparsed_records),
        }

    def to_dict(self):
        return {
            "source_name": self.source_name, "source_id": self.source_id,
            "sha256": self.sha256, "payload_hex": bytes_hex(self.payload),
            "payload_bytes": len(self.payload), "raw_bytes": self.raw_bytes,
            "input_format": self.input_format, "original_size": self.original_size,
            "format_meta": self.format_meta,
            "records": [r.to_dict() for r in self.records],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


def _new_record(records: list[LogRecord], source_id: int, **kw) -> LogRecord:
    rec = LogRecord(record_id=f"R{len(records) + 1}", source_id=source_id, **kw)
    records.append(rec)
    return rec


def _finish_text_record(rec: LogRecord):
    if rec.kind != "text_payload":
        return
    rec.raw_text = "\n".join(rec.raw_lines)
    rec.complete = True
    if rec.declared_len is not None and rec.observed_len != rec.declared_len:
        rec.complete = False
        rec.diagnostics.append(
            f"日志声明 Len={rec.declared_len}，从 Text 行还原 {rec.observed_len} 字节，不一致")
    if not rec.payload:
        rec.complete = False
        rec.diagnostics.append("载荷记录未找到可还原的十六进制续行")


def _parse_serial_text(text: str, source_name: str, source_id: int) -> CaptureDocument | None:
    records: list[LogRecord] = []
    diags: list[Diagnostic] = []
    current: LogRecord | None = None
    saw_serial = False
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        if not raw_line.strip():
            continue
        m = SERIAL_RE.match(raw_line)
        if not m:
            # Unknown non-empty line: preserve, never feed to byte payload.
            if current is not None and current.kind == "text_payload":
                _finish_text_record(current)
            current = None
            rec = _new_record(records, source_id, kind="unparsed",
                              raw_lines=[raw_line], raw_text=raw_line,
                              line_numbers=[line_no],
                              complete=False, context_only=True)
            rec.diagnostics.append("不匹配串口日志前缀，按上下文原文保留，未提取字节")
            continue
        saw_serial = True
        channel, log_time, category, content = (
            m.group("channel"), m.group("time"), m.group("category"), m.group("content"))
        if category.lower() == "text":
            h = HEADER_LEN_RE.search(content)
            if h and content.rstrip().endswith("Data="):
                if current is not None:
                    _finish_text_record(current)
                addr = ADDR_RE.search(content)
                rec = _new_record(
                    records, source_id, channel=channel, log_time=log_time,
                    category=category, kind="text_payload", header_line=line_no,
                    raw_lines=[raw_line], declared_len=int(h.group("n")),
                    line_numbers=[line_no],
                    function_raw=content.split(".Len=", 1)[0].strip(),
                    addr_raw=addr.group("addr") if addr else "",
                    metadata_raw=content.strip(),
                )
                current = rec
                continue
            hx = _clean_hex(content)
            if hx is not None:
                data, normalized, _ = hx
                if current is None or (current.kind == "text_payload" and
                                       current.declared_len is not None and
                                       current.observed_len >= current.declared_len):
                    if current is not None:
                        _finish_text_record(current)
                    current = _new_record(
                        records, source_id, channel=channel, log_time=log_time,
                        category=category, kind="implicit_hex", line_numbers=[line_no],
                    )
                rec = current
                local_start = len(rec.payload)
                rec.payload += data
                local_end = len(rec.payload)
                if rec.kind == "text_payload":
                    rec.payload_lines.append(line_no)
                else:
                    rec.payload_lines.append(line_no)
                rec.line_numbers.append(line_no)
                rec.raw_lines.append(raw_line)
                # char span locates the hex content inside the original line.
                char_start = raw_line.find(content)
                rec.segments.append(PayloadSegment(
                    line_no=line_no, record_id=rec.record_id, raw_text=raw_line,
                    char_start=char_start, char_end=char_start + len(content),
                    byte_start=0, byte_end=0,
                    record_byte_start=local_start, record_byte_end=local_end,
                ))
                rec.raw_text = "\n".join(rec.raw_lines)
                continue
            # Text but neither a data header nor pure hex: preserve context.
            if current is not None:
                _finish_text_record(current)
            current = None
            rec = _new_record(records, source_id, channel=channel, log_time=log_time,
                              category=category, kind="text_context",
                              raw_lines=[raw_line], raw_text=raw_line,
                              line_numbers=[line_no],
                              complete=False, context_only=True)
            rec.diagnostics.append("Text 行既不是数据记录头也不是纯十六进制，仅保留原文")
            continue
        # Hand or other categories: internal/opaque context, never payload.
        if current is not None:
            _finish_text_record(current)
        current = None
        rec = _new_record(records, source_id, channel=channel, log_time=log_time,
                          category=category, kind="internal_trace",
                          raw_lines=[raw_line], raw_text=raw_line,
                          line_numbers=[line_no],
                          complete=True, context_only=True)
        rec.diagnostics.append("设备内部/其他日志上下文，保留原文，不参与协议字节与结论")
    if current is not None:
        _finish_text_record(current)
    # Close implicit records: they have no declared length; record whether a
    # balanced frame delimiter exists only as contextual information.
    for rec in records:
        if rec.kind == "implicit_hex" and not rec.payload:
            rec.complete = False
    if not saw_serial:
        return None
    payload = bytearray()
    for rec in records:
        rec.global_start = len(payload)
        for seg in rec.segments:
            gs = len(payload) + seg.record_byte_start
            ge = len(payload) + seg.record_byte_end
            seg.byte_start, seg.byte_end = gs, ge
        payload += rec.payload
        rec.global_end = len(payload)
    data = bytes(payload)
    return CaptureDocument(source_name=source_name, source_id=source_id,
                           payload=data, records=records, diagnostics=diags,
                           raw_bytes=False,
                           sha256=hashlib.sha256(data).hexdigest())


def capture_from_text(text: str, source_name: str, source_id: int = 1) -> CaptureDocument:
    parsed = _parse_serial_text(text, source_name, source_id)
    if parsed is not None:
        return parsed
    # Strict hex without serial records: one implicit provenance segment over
    # the whole original text.  The legacy extractor defines the byte intent.
    data, diags = extract_hex(text)
    content_span = (0, len(text))
    rec = LogRecord(record_id="R1", source_id=source_id, category="hex",
                    kind="raw", raw_text=text, raw_lines=text.splitlines(),
                    line_numbers=list(range(1, max(2, len(text.splitlines()) + 1))),
                    payload=data, global_end=len(data), complete=True)
    if data:
        rec.segments.append(PayloadSegment(
            line_no=1, record_id="R1", raw_text=text, char_start=0,
            char_end=len(text), byte_start=0, byte_end=len(data),
            record_byte_start=0, record_byte_end=len(data)))
    return CaptureDocument(source_name=source_name, source_id=source_id,
                           payload=data, records=[rec], diagnostics=diags,
                           raw_bytes=False,
                           sha256=hashlib.sha256(data).hexdigest())


def capture_from_raw(raw: bytes, source_name: str, source_id: int = 1) -> CaptureDocument:
    rec = LogRecord(record_id="R1", source_id=source_id, category="raw",
                    kind="raw", declared_len=len(raw), payload=raw,
                    line_numbers=[1],
                    global_end=len(raw), raw_text="", raw_lines=[], complete=True)
    rec.segments.append(PayloadSegment(
        line_no=1, record_id="R1", raw_text="", char_start=0, char_end=0,
        byte_start=0, byte_end=len(raw), record_byte_start=0,
        record_byte_end=len(raw)))
    return CaptureDocument(source_name=source_name, source_id=source_id,
                           payload=raw, records=[rec], diagnostics=[],
                           raw_bytes=True, sha256=hashlib.sha256(raw).hexdigest())


def capture_from_bytes(data: bytes, source_name: str, source_id: int = 1) -> CaptureDocument:
    """Sniff RTF regardless of extension, otherwise decode as UTF-8/GB18030 log."""
    from .rtf import decode_rtf, looks_like_rtf
    from .inputs import decode_log_bytes
    if looks_like_rtf(data):
        rtf = decode_rtf(data)
        cap = capture_from_text(rtf.text, source_name, source_id)
        cap.input_format = "rtf"
        cap.original_size = len(data)
        cap.format_meta = rtf.to_dict()
        return cap
    text, _enc = decode_log_bytes(data)
    cap = capture_from_text(text, source_name, source_id)
    cap.input_format = "text"
    cap.original_size = len(data)
    return cap
