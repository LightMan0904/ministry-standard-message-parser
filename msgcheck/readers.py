"""Small binary readers shared by JT808 / JT1078 message decoders."""
from __future__ import annotations

from dataclasses import dataclass, field
import struct
from typing import Any, Callable

from .diagnostics import (
    BODY_TRAILING_BYTES, INVALID_BCD, INVALID_ENCODING, OPAQUE_PAYLOAD,
    PENDING_CONFIRMATION, Diagnostic, error, warning,
)
from .report import (
    BODY_FULL, BODY_PARTIAL, BodyResult, Field, spaced_hex,
)


class BodyError(Exception):
    """A confirmed, deterministic message-body error."""

    def __init__(self, code, message, offset=None, length=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.offset = offset
        self.length = length


class PartialStop(Exception):
    """Stop at an unresolved standard ambiguity; everything after stays raw."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class DecodeContext:
    version: str = "2013"
    profile: str = "core"
    message_id: int | None = None
    base_offset: int = 0
    envelope: str = ""


@dataclass
class BodyCursor:
    data: bytes
    base: int = 0
    ctx: DecodeContext = field(default_factory=DecodeContext)
    fields: list[Field] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    pos: int = 0
    _last: Field | None = None

    # -------------------------------------------------------------- cursor
    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos

    @property
    def at_end(self) -> bool:
        return self.pos == len(self.data)

    @property
    def offset(self) -> int:
        return self.base + self.pos

    def _need(self, n: int, what: str):
        if n < 0:
            raise ValueError("negative read length")
        if self.remaining < n:
            raise BodyError(
                "BODY_TRUNCATED",
                f"{what} 需要 {n} 字节，仅剩 {self.remaining} 字节",
                self.offset, self.remaining,
            )

    def _take(self, n: int, what: str) -> tuple[bytes, int]:
        self._need(n, what)
        start = self.pos
        chunk = self.data[start:start + n]
        self.pos += n
        return chunk, self.base + start

    def add_field(self, f: Field) -> Field:
        self.fields.append(f)
        self._last = f
        return f

    def raw(self, n: int, name: str, note: str = "", value: Any = None):
        chunk, off = self._take(n, name)
        self.add_field(Field(name=name, raw=chunk, value=value,
                             offset=off, note=note))
        return chunk

    def rest(self, name: str, note: str = "", value: Any = None):
        return self.raw(self.remaining, name, note=note, value=value)

    def skip(self, n: int, what: str):
        self._take(n, what)

    # --------------------------------------------------------- numeric types
    def u8(self, name: str, note: str = "") -> int:
        raw, off = self._take(1, name)
        v = raw[0]
        self.add_field(Field(name=name, raw=raw, value=v, offset=off, note=note))
        return v

    def i8(self, name: str, note: str = "") -> int:
        raw, off = self._take(1, name)
        v = struct.unpack(">b", raw)[0]
        self.add_field(Field(name=name, raw=raw, value=v, offset=off, note=note))
        return v

    def u16(self, name: str, note: str = "") -> int:
        raw, off = self._take(2, name)
        v = struct.unpack(">H", raw)[0]
        self.add_field(Field(name=name, raw=raw, value=v, offset=off, note=note))
        return v

    def i16(self, name: str, note: str = "") -> int:
        raw, off = self._take(2, name)
        v = struct.unpack(">h", raw)[0]
        self.add_field(Field(name=name, raw=raw, value=v, offset=off, note=note))
        return v

    def u24(self, name: str, note: str = "") -> int:
        raw, off = self._take(3, name)
        v = int.from_bytes(raw, "big")
        self.add_field(Field(name=name, raw=raw, value=v, offset=off, note=note))
        return v

    def u32(self, name: str, note: str = "") -> int:
        raw, off = self._take(4, name)
        v = struct.unpack(">I", raw)[0]
        self.add_field(Field(name=name, raw=raw, value=v, offset=off, note=note))
        return v

    def i32(self, name: str, note: str = "") -> int:
        raw, off = self._take(4, name)
        v = struct.unpack(">i", raw)[0]
        self.add_field(Field(name=name, raw=raw, value=v, offset=off, note=note))
        return v

    def u64(self, name: str, note: str = "") -> int:
        raw, off = self._take(8, name)
        v = struct.unpack(">Q", raw)[0]
        self.add_field(Field(name=name, raw=raw, value=v, offset=off, note=note))
        return v

    # ----------------------------------------------------------- text / BCD
    def bcd(self, n: int, name: str, note: str = "") -> str:
        raw, off = self._take(n, name)
        try:
            digits = "".join(f"{b >> 4:X}{b & 0x0F:X}" for b in raw)
            invalid = any(c not in "0123456789" for c in digits)
        except Exception:
            invalid = True
            digits = ""
        self.add_field(Field(name=name, raw=raw, value=digits, offset=off, note=note))
        if invalid:
            self._raise_or_record(
                INVALID_BCD, f"{name} 含非十进制 BCD 半字节：{spaced_hex(raw)}",
                off, len(raw), fatal=True,
            )
        return digits

    def string(self, n: int, name: str, encoding: str = "gbk",
               trim_nul: bool = True, note: str = "") -> str:
        raw, off = self._take(n, name)
        return self._decode_text(raw, off, name, encoding, trim_nul, note)

    def remaining_string(self, name: str, encoding: str = "gbk",
                         trim_nul: bool = True, note: str = "") -> str:
        return self.string(self.remaining, name, encoding, trim_nul, note)

    def _decode_text(self, raw, off, name, encoding, trim_nul, note):
        payload = raw
        if trim_nul:
            payload = payload.rstrip(b"\x00")
        try:
            text = payload.decode(encoding, errors="strict")
        except UnicodeDecodeError:
            self.add_field(Field(name=name + "（解码失败，保留原始字节）",
                                 raw=raw, value=spaced_hex(raw), offset=off,
                                 note=note or "文本不是合法 " + encoding))
            self._raise_or_record(
                INVALID_ENCODING,
                f"{name} 不是合法的 {encoding} 字节序列，已保留原始字节",
                off, len(raw), fatal=False,
            )
            return ""
        self.add_field(Field(name=name, raw=raw, value=text, offset=off,
                             note=note))
        return text

    # ---------------------------------------------------------- annotations
    def note_last(self, extra: str, append: bool = True):
        if self._last is not None:
            self._last.note = (self._last.note + "；" + extra
                               if append and self._last.note else extra)
        return self._last

    def last(self) -> Field | None:
        return self._last

    def add_child(self, name: str, raw: bytes = b"", value: Any = None,
                  note: str = "", offset: int | None = None,
                  children: list[Field] | None = None,
                  parent: Field | None = None) -> Field:
        f = Field(name=name, raw=raw, value=value, note=note,
                  offset=self.offset if offset is None else offset,
                  children=children or [])
        if parent is not None:
            parent.children.append(f)
        return f

    # -------------------------------------------------------------- verdicts
    def warn(self, code: str, message: str, start=None, end=None, layer="body"):
        self.diagnostics.append(warning(code, message, layer, start, end))

    def error(self, code: str, message: str, start=None, end=None, layer="body"):
        self.diagnostics.append(error(code, message, layer, start, end))

    def info(self, code: str, message: str, start=None, end=None, layer="body"):
        from .diagnostics import info as mk_info
        self.diagnostics.append(mk_info(code, message, layer, start, end))

    def _raise_or_record(self, code, message, off, length, fatal):
        # For invalid BCD/structure inside a body, stop immediately: bytes of
        # later fields cannot be trusted.  Text decoding failure has a known
        # span, so it is recorded and decoding may continue.
        if fatal:
            raise BodyError(code, message, off, length)
        self.error(code, message, off, None)

    def full(self) -> BodyResult:
        name = self.ctx.message_id
        if self.remaining:
            raw = self.raw(self.remaining, "未归属的尾部字节",
                           note="已确认规则未覆盖，按原始字节保留")
            self.warn(BODY_TRAILING_BYTES,
                      f"解码已确认字段后剩余 {len(raw)} 字节，未继续猜测",
                      self.last().offset, None)
            return BodyResult(self._name(), BODY_PARTIAL, self.fields,
                              self.diagnostics)
        if any(d.severity == "error" for d in self.diagnostics):
            return BodyResult(self._name(), BODY_PARTIAL, self.fields,
                              self.diagnostics)
        return BodyResult(self._name(), BODY_FULL, self.fields, self.diagnostics)

    def partial_rest(self, name: str, code: str, message: str, note: str = "",
                     value: Any = None) -> BodyResult:
        if self.remaining:
            self.raw(self.remaining, name, note=note or message, value=value)
        self.warn(code, message, self._last.offset if self._last else self.base)
        return BodyResult(self._name(), BODY_PARTIAL, self.fields, self.diagnostics)

    def raw_body(self, note: str) -> BodyResult:
        if self.remaining:
            self.raw(self.remaining, "消息体原始字节", note=note)
        return BodyResult(self._name(), "unsupported", self.fields, self.diagnostics)

    def _name(self):
        return self.ctx.__dict__.get("_name", "") or ""


def decode_with(schema_decoder: Callable[[BodyCursor], BodyResult],
                body: bytes, ctx: DecodeContext, name: str):
    """Run a decoder and convert deterministic failures into partial reports."""
    r = BodyCursor(body, base=ctx.base_offset, ctx=ctx)
    r.ctx._name = name
    try:
        res = schema_decoder(r)
        if not isinstance(res, BodyResult):
            raise TypeError("decoder returned no BodyResult")
        res.name = name
        return res
    except PartialStop as exc:
        r.warn(exc.code, exc.message,
               r.fields[-1].offset if r.fields else ctx.base_offset)
        r.raw(r.remaining, "待确认部分（原始字节）",
              note="争议字节及之后不再解码")
        code = PENDING_CONFIRMATION if exc.code not in (
            PENDING_CONFIRMATION,) else exc.code
        # Keep the caller's specific code as a note-level warning and add the
        # canonical pending marker unless it is already the same code.
        if code != exc.code:
            r.warn(code, "原文存在未决冲突，消息体不能判为完整",
                   r.fields[0].offset if r.fields else ctx.base_offset)
        return BodyResult(name, BODY_PARTIAL, r.fields, r.diagnostics)
    except BodyError as exc:
        r.error(exc.code, exc.message, exc.offset, exc.length)
        # Any unconsumed bytes stay visible but are not decoded as fields.
        if r.remaining:
            r.raw(r.remaining, "错误后未继续解析的字节",
                  note="前序字段已确定错误，后续仅保留原始字节")
        return BodyResult(name, BODY_PARTIAL, r.fields, r.diagnostics)
