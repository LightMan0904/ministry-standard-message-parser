"""Version-aware JT/T 808 message header inspection.

Wire facts are taken from the supplied 2013 reference text (old header,
BCD[6]) and the published JT/T 808-2019 (version flag + protocol version
byte + BCD[10]).  The protocol version byte itself is never used to guess
that a frame is 2019.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import struct

from ..diagnostics import (
    Diagnostic, INVALID_BCD, INVALID_SUBPACKAGE, OLD_HEADER_NOT_PROVEN_2013,
    RESERVED_BIT, SINGLE_PACKET_FLAGGED, TOO_SHORT, UNKNOWN_PROTOCOL_VERSION,
    VERSION_CONFLICT, error, warning,
)
from ..report import Field, spaced_hex

SCHEMA_2013 = "2013"
SCHEMA_2019 = "2019"
VERSION_LABEL_2013 = "2013-reference"
VERSION_LABEL_2019 = "2019"


def _bcd_digits(raw: bytes):
    out = []
    for b in raw:
        hi, lo = b >> 4, b & 0x0F
        if hi > 9 or lo > 9:
            return None
        out.append(str(hi))
        out.append(str(lo))
    return "".join(out)


@dataclass
class HeaderInfo:
    message_id: int
    attrs: int
    body_length: int
    version_flag: bool
    header_len: int
    base_len: int
    schema_version: str
    version_label: str
    envelope: str
    protocol_version: int | None
    phone_raw: bytes
    phone_digits: str | None
    serial: int
    has_subpackage: bool
    total_packages: int | None = None
    package_index: int | None = None
    encryption_bits: int = 0
    reserved_bit: bool = False
    expected_len: int = 0
    body_start: int = 0
    fields: list[Field] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    structurally_valid: bool = True

    @property
    def encrypted(self):
        return self.encryption_bits != 0


def inspect_content(content: bytes) -> tuple[HeaderInfo | None, list[Diagnostic]]:
    """Inspect unescaped frame content, independent of checksum validity."""
    diags: list[Diagnostic] = []
    if len(content) < 4:
        diags.append(error(TOO_SHORT, "不足 4 字节，无法读取消息 ID/属性",
                           "header", 0, len(content)))
        return None, diags
    msg_id, attrs = struct.unpack(">HH", content[:4])
    new = bool(attrs & 0x4000)
    has_pkg = bool(attrs & 0x2000)
    base_len = 17 if new else 12
    header_len = base_len + (4 if has_pkg else 0)
    fields: list[Field] = []

    def hfield(name, raw, value, offset, note=""):
        fields.append(Field(name=name, raw=raw, value=value, offset=offset,
                            note=note))

    hfield("消息ID", content[0:2], f"0x{msg_id:04X}", 0)
    hfield("消息体属性", content[2:4], f"0x{attrs:04X}", 2)
    if new:
        proto = content[4] if len(content) > 4 else None
        hfield("协议版本号", content[4:5], proto, 4,
               "2019 新头；初始版本为 1")
        phone_off = 5
        serial_off = 15
    else:
        proto = None
        phone_off = 4
        serial_off = 10
    if len(content) < header_len:
        diags.append(error(
            TOO_SHORT,
            f"消息头至少需 {header_len} 字节，仅收到 {len(content)} 字节",
            "header", 0, len(content),
        ))
        return None, diags
    phone_raw = content[phone_off:phone_off + (10 if new else 6)]
    digits = _bcd_digits(phone_raw)
    serial = struct.unpack(">H", content[serial_off:serial_off + 2])[0]
    hfield("终端手机号", phone_raw, digits if digits is not None else
           spaced_hex(phone_raw), phone_off,
           f"BCD[{10 if new else 6}]")
    hfield("消息流水号", content[serial_off:serial_off + 2], serial, serial_off)
    total = index = None
    pkg_off = base_len
    if has_pkg:
        total, index = struct.unpack(">HH", content[pkg_off:pkg_off + 4])
        hfield("消息总包数", content[pkg_off:pkg_off + 2], total, pkg_off)
        hfield("包序号", content[pkg_off + 2:pkg_off + 4], index,
               pkg_off + 2)
    body_len = attrs & 0x03FF
    enc = (attrs >> 10) & 0x07
    reserved15 = bool(attrs & 0x8000)
    expected_len = header_len + body_len + 1
    if new:
        if proto == 1:
            schema_version, version_label, envelope = (
                SCHEMA_2019, VERSION_LABEL_2019, "jt808-2019")
        else:
            schema_version = f"unknown-{proto}"
            version_label = f"unknown-protocol-version-{proto}"
            envelope = f"jt808-unknown-{proto}"
            diags.append(warning(
                UNKNOWN_PROTOCOL_VERSION,
                f"协议版本字节为 {proto}，本实现只定义初始版本 1；不套用 2019 消息体",
                "header", 4, 5,
            ))
    else:
        schema_version = SCHEMA_2013
        version_label = VERSION_LABEL_2013
        envelope = "jt808-old"
        diags.append(warning(
            OLD_HEADER_NOT_PROVEN_2013,
            "旧版头无法区分 2011 与 2013；以 2013 参考语义解码仅为推断，不是版本证明",
            "header", 2, 4,
        ))
    structurally_valid = True
    if digits is None:
        diags.append(error(
            INVALID_BCD,
            f"终端手机号含非十进制 BCD 半字节：{spaced_hex(phone_raw)}",
            "header", phone_off, phone_off + len(phone_raw),
        ))
        structurally_valid = False
    if has_pkg and (not total or not index or index > total):
        diags.append(error(
            INVALID_SUBPACKAGE,
            f"分包元数据不合法：总包数={total}，包序号={index}（序号从 1 开始）",
            "header", pkg_off, pkg_off + 4,
        ))
        structurally_valid = False
    if has_pkg and total == 1 and index == 1:
        diags.append(warning(
            SINGLE_PACKET_FLAGGED,
            "设置了分包标志但总包数为 1；保留单帧结果，不强制报损坏",
            "header", pkg_off, pkg_off + 2,
        ))
    if reserved15:
        diags.append(warning(RESERVED_BIT, "消息体属性 bit15 保留位非零",
                             "header", 2, 4))
    if enc not in (0, 1):
        diags.append(warning(
            RESERVED_BIT,
            f"加密标识位为 {enc}（仅 000 不加密、001/bit10 RSA 有定义），按不支持处理",
            "header", 2, 4,
        ))
    return HeaderInfo(
        message_id=msg_id, attrs=attrs, body_length=body_len,
        version_flag=new, header_len=header_len, base_len=base_len,
        schema_version=schema_version, version_label=version_label,
        envelope=envelope, protocol_version=proto, phone_raw=phone_raw,
        phone_digits=digits, serial=serial, has_subpackage=has_pkg,
        total_packages=total, package_index=index, encryption_bits=enc,
        reserved_bit=reserved15, expected_len=expected_len,
        body_start=header_len, fields=fields, diagnostics=diags,
        structurally_valid=structurally_valid,
    ), diags


def direction_for(message_id: int) -> str:
    """Direction inferred from the standard's high-bit convention."""
    return "终端→平台" if (message_id & 0x8000) == 0 else "平台→终端"

