"""Independent synthetic frame builders used only by tests.

They deliberately do not call production encoder/framing helpers, so a
parser bug is not hidden by reusing the same code on both sides.
"""
from __future__ import annotations


def xor(data: bytes) -> int:
    v = 0
    for b in data:
        v ^= b
    return v


def bcd_bytes(digits: str) -> bytes:
    assert len(digits) % 2 == 0 and all("0" <= c <= "9" for c in digits)
    return bytes.fromhex(digits)


def escape_bytes(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        if b == 0x7E:
            out += b"\x7d\x02"
        elif b == 0x7D:
            out += b"\x7d\x01"
        else:
            out.append(b)
    return bytes(out)


def frame808(message_id: int, body: bytes = b"", version: str = "2013",
             phone: str | None = None, serial: int = 1,
             total: int | None = None, index: int | None = None,
             encryption_bits: int = 0, protocol_version: int = 1,
             bad_checksum=False, force_version_bit: bool | None = None,
             declared_body_length: int | None = None) -> bytes:
    """Build a complete escaped 7E...7E frame from synthetic parts."""
    new = version == "2019"
    if force_version_bit is not None:
        version_bit = force_version_bit
    else:
        version_bit = new
    length_for_attrs = len(body) if declared_body_length is None else declared_body_length
    attrs = length_for_attrs & 0x03FF
    attrs |= (encryption_bits & 0x7) << 10
    if total is not None:
        attrs |= 0x2000
    if version_bit:
        attrs |= 0x4000
    if phone is None:
        phone = "01234567890123456789" if new else "012345678901"
    if new:
        head = (message_id.to_bytes(2, "big") + attrs.to_bytes(2, "big") +
                bytes([protocol_version]) + bcd_bytes(phone))
    else:
        head = message_id.to_bytes(2, "big") + attrs.to_bytes(2, "big") + bcd_bytes(phone)
    head += serial.to_bytes(2, "big")
    if total is not None:
        head += total.to_bytes(2, "big") + (index or 1).to_bytes(2, "big")
    content = head + body
    checksum = xor(content)
    if bad_checksum:
        checksum ^= 0x01
    return b"\x7e" + escape_bytes(content + bytes([checksum])) + b"\x7e"


def frame808_raw_inner(message_id: int, body: bytes = b"", version: str = "2013",
                       phone: str | None = None, serial: int = 1) -> bytes:
    wire = frame808(message_id, body, version=version, phone=phone, serial=serial)
    # Only safe when content needed no escaping; tests use it on simple bytes.
    return wire[1:-1]


def ambiguous_legacy_jt808_heartbeat() -> bytes:
    """One candidate that is both a valid legacy heartbeat and valid JT808-old frame.

    Legacy: 7E 01 05 <16 CSQ bytes> 04 7E.
    JT808-old interpretation: msgID 0x0105, attrs 0x0006 (length 6),
    BCD phone and 2-byte serial inside CSQ, XOR over all but EOT = 0x04.
    """
    csq = bytearray.fromhex("0006123456789000AABBCCDDEEFF0011")
    # First ten bytes above determine the JT header; adjust an unused trailing
    # CSQ byte so XOR(all CSQ bytes) == 0 and JT checksum sees EOT 0x04.
    csq[-1] = xor(bytes(csq[:-1]))
    inner = bytes([0x01, 0x05]) + bytes(csq) + bytes([0x04])
    return b"\x7e" + inner + b"\x7e"


def parse_hex(text: str) -> bytes:
    return bytes.fromhex(text)

