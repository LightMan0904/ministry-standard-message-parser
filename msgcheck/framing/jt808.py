"""JT/T 808 wire escaping, delimiter handling and frame validation."""
from __future__ import annotations

from dataclasses import dataclass

from ..diagnostics import (
    CHECKSUM_MISMATCH, INVALID_ESCAPE, LENGTH_MISMATCH, VERSION_CONFLICT,
    error,
)
from ..jt808.header import (
    HeaderInfo, SCHEMA_2013, SCHEMA_2019, direction_for, inspect_content,
)
from ..report import (
    BODY_UNSUPPORTED, INTEGRITY_FAIL, INTEGRITY_PASS, FrameResult, Field,
    spaced_hex,
)

DELIM = 0x7E


@dataclass
class EnvelopeResult:
    frame: FrameResult
    header: HeaderInfo | None
    body: bytes
    wire_map: list[int]


def unescape(raw_inner: bytes):
    """Single-pass reversal; returns decoded bytes, wire offsets, error text."""
    decoded = bytearray()
    mapping: list[int] = []
    i = 0
    n = len(raw_inner)
    while i < n:
        b = raw_inner[i]
        if b == 0x7D:
            if i + 1 >= n:
                return bytes(decoded), mapping, "末尾孤立 0x7D，缺少转义后继字节"
            nxt = raw_inner[i + 1]
            if nxt == 0x01:
                decoded.append(0x7D)
            elif nxt == 0x02:
                decoded.append(0x7E)
            else:
                return bytes(decoded), mapping, (
                    f"非法转义序列 7D {nxt:02X}（仅允许 7D01/7D02）")
            # +1 because the opening delimiter is wire offset 0.
            mapping.append(i + 1)
            i += 2
        elif b == DELIM:
            return bytes(decoded), mapping, "帧内部出现未转义的 0x7E"
        else:
            decoded.append(b)
            mapping.append(i + 1)
            i += 1
    return bytes(decoded), mapping, None


def attach_wire_offsets(fields, wire_map):
    for f in fields:
        if f.offset is not None and 0 <= f.offset < len(wire_map):
            f.wire_offset = wire_map[f.offset]
        if f.children:
            attach_wire_offsets(f.children, wire_map)


def parse_808_inner(inner_wire: bytes, *, wire_start: int = 0, source: str = "",
                    input_index: int = 0, requested_version: str = "auto") -> EnvelopeResult:
    """Validate an escaped frame between delimiters (delimiters not included)."""
    raw = bytes([DELIM]) + bytes(inner_wire) + bytes([DELIM])
    f = FrameResult(raw=raw, protocol="jt808", source=source,
                    input_index=input_index, wire_start=wire_start,
                    wire_end=wire_start + len(raw), schema_profile="core",
                    integrity=INTEGRITY_FAIL, body_status=BODY_UNSUPPORTED)
    decoded, wire_map, esc_err = unescape(inner_wire)
    f.decoded = decoded
    if esc_err:
        f.add(error(INVALID_ESCAPE, esc_err, "framing"))
        f.summary = "JT808 转义非法"
        return EnvelopeResult(f, None, b"", wire_map)
    header, hdiags = inspect_content(decoded)
    for d in hdiags:
        f.add(d)
    if header is None:
        f.summary = "JT808 消息头不足"
        return EnvelopeResult(f, None, b"", wire_map)
    f.message_id = header.message_id
    f.envelope = header.envelope
    f.version = header.version_label
    f.direction = direction_for(header.message_id)
    f.fields = list(header.fields)
    attach_wire_offsets(f.fields, wire_map)
    f.metadata = {
        "header_len": header.header_len,
        "declared_body_length": header.body_length,
        "actual_decoded_length": len(decoded),
        "expected_decoded_length": header.expected_len,
        "serial": header.serial,
        "phone_raw_hex": header.phone_raw.hex().upper(),
        "schema_version": header.schema_version,
        "encryption_bits": header.encryption_bits,
        "has_subpackage": header.has_subpackage,
        "total_packages": header.total_packages,
        "package_index": header.package_index,
        "wire_map": wire_map,
    }
    hard = False
    if len(decoded) != header.expected_len:
        msg = (
            f"去转义后长度 {len(decoded)} 字节 ≠ 头 {header.header_len} + "
            f"体 {header.body_length} + 校验 1 = {header.expected_len}"
        )
        f.add(error(LENGTH_MISMATCH, msg, "framing", 0, len(decoded)))
        hard = True
    chk_index = header.header_len + header.body_length
    calc = 0
    if len(decoded) >= chk_index + 1:
        for b in decoded[:chk_index]:
            calc ^= b
        chk_in = decoded[chk_index]
        f.metadata["checksum_calculated"] = calc
        f.metadata["checksum_received"] = chk_in
        f.metadata["checksum_covered_bytes"] = chk_index
        if calc != chk_in:
            f.add(error(
                CHECKSUM_MISMATCH,
                f"异或校验计算 {calc:02X} ≠ 帧内 {chk_in:02X}；"
                f"范围：去转义后第 0~{chk_index - 1} 字节，共 {chk_index} 字节",
                "framing", 0, chk_index,
            ))
            hard = True
    else:
        hard = True
    actual_basis = header.schema_version
    if requested_version == "2013" and header.version_flag:
        f.add(error(VERSION_CONFLICT,
                    "显式选择 2013 参考版（旧版头），但线上 bit14=1 使用新版头",
                    "version", 2, 4))
        hard = True
    elif requested_version == "2019" and not header.version_flag:
        f.add(error(VERSION_CONFLICT,
                    "显式选择 2019，但线上 bit14=0 是旧版头（无协议版本字节）",
                    "version", 2, 4))
        hard = True
    elif requested_version == "auto" and header.version_flag:
        # New-header version byte can only select 2019 initial release.
        actual_basis = header.schema_version
    if requested_version == "2019" and header.version_flag and header.protocol_version != 1:
        # Already carries an unknown-version warning; semantics stay unsupported.
        pass
    if not hard and header.structurally_valid:
        f.integrity = INTEGRITY_PASS
    body = b""
    if len(decoded) >= header.body_start + header.body_length:
        body = decoded[header.body_start:header.body_start + header.body_length]
    f.metadata["schema_version"] = actual_basis
    f.summary = "JT808 帧有效" if f.integrity == INTEGRITY_PASS else "JT808 帧未通过"
    return EnvelopeResult(f, header, body, wire_map)


def add_body_fields(frame: FrameResult, body_fields: list[Field], wire_map: list[int]):
    frame.fields.extend(body_fields)
    attach_wire_offsets(body_fields, wire_map)

