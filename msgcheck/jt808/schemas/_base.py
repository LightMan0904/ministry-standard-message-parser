"""Schema registration primitives (deliberately small, no DSL)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ...readers import BodyCursor, DecodeContext, decode_with
from ...report import BodyResult


@dataclass(frozen=True)
class Schema:
    version: str        # "2013" | "2019"
    message_id: int
    name: str
    decoder: Callable[[BodyCursor], BodyResult]
    module: str = ""


def schema(version: str, message_id: int, name: str):
    def deco(fn):
        return Schema(version, message_id, name, fn, module=fn.__module__)
    return deco


def decode_schema(schema_obj: Schema, body: bytes, *, version: str,
                  profile: str = "core", message_id: int | None = None,
                  base_offset: int = 0, envelope: str = "") -> BodyResult:
    ctx = DecodeContext(version=version, profile=profile,
                        message_id=message_id or schema_obj.message_id,
                        base_offset=base_offset, envelope=envelope)
    return decode_with(schema_obj.decoder, body, ctx, schema_obj.name)
