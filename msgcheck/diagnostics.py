"""Stable diagnostic codes shared by the engine, renderers and tests.

The human readable message may change; codes must not be reused for a
different meaning.  Severity is independent from the overall verdict.
"""
from __future__ import annotations

from dataclasses import dataclass

ERROR = "error"
WARNING = "warning"
INFO = "info"

# Framing / input
ODD_HEX_DIGIT = "INPUT_ODD_HEX_DIGIT"
NO_DATA = "INPUT_NO_DATA"
UNREADABLE_FILE = "INPUT_UNREADABLE_FILE"
MISSING_DELIMITER = "FRAME_MISSING_DELIMITER"
TRAILING_NOISE = "FRAME_TRAILING_NOISE"
UNCLOSED_FRAME = "FRAME_UNCLOSED"
INVALID_ESCAPE = "FRAME_INVALID_ESCAPE"
LENGTH_MISMATCH = "FRAME_LENGTH_MISMATCH"
CHECKSUM_MISMATCH = "FRAME_CHECKSUM_MISMATCH"
TOO_SHORT = "FRAME_TOO_SHORT"
FRAME_TOO_LONG = "FRAME_TOO_LONG"
AMBIGUOUS_PROTOCOL = "FRAME_AMBIGUOUS_PROTOCOL"
UNKNOWN_STRUCTURE = "FRAME_UNKNOWN_STRUCTURE"

# JT808 header / version
INVALID_BCD = "HEADER_INVALID_BCD"
INVALID_SUBPACKAGE = "HEADER_INVALID_SUBPACKAGE"
RESERVED_BIT = "HEADER_RESERVED_BIT"
OLD_HEADER_NOT_PROVEN_2013 = "VERSION_OLD_HEADER_NOT_PROVEN_2013"
VERSION_CONFLICT = "VERSION_PROFILE_CONFLICT"
UNKNOWN_PROTOCOL_VERSION = "VERSION_UNKNOWN_PROTOCOL_VERSION"
SINGLE_PACKET_FLAGGED = "HEADER_SINGLE_PACKET_FLAGGED"

# Message body
BODY_TRUNCATED = "BODY_TRUNCATED"
BODY_TRAILING_BYTES = "BODY_UNEXPECTED_TRAILING_BYTES"
BODY_FIELD_TOO_LONG = "BODY_FIELD_TOO_LONG"
UNKNOWN_ENUM = "BODY_UNKNOWN_ENUM_VALUE"
INVALID_ENCODING = "BODY_INVALID_TEXT_ENCODING"
UNSUPPORTED_MESSAGE = "BODY_UNSUPPORTED_MESSAGE"
DIRECTORY_ONLY = "BODY_DIRECTORY_ONLY_2019"
ENCRYPTED_BODY = "BODY_ENCRYPTED_NOT_DECODED"
UNSUPPORTED_ENCRYPTION = "BODY_UNSUPPORTED_ENCRYPTION_MODE"
SOURCE_ERRATUM = "SOURCE_ERRATUM_INTERPRETATION"
PENDING_CONFIRMATION = "PENDING_STANDARD_CONFIRMATION"
PROFILE_MISMATCH = "BODY_PROFILE_MISMATCH"
UNKNOWN_TLV = "BODY_UNKNOWN_TLV_PRESERVED"
OPAQUE_PAYLOAD = "BODY_OPAQUE_PAYLOAD"
BODY_PARAM_RESERVED = "BODY_PARAM_RESERVED"
BODY_PARAM_VALUE_LENGTH_MISMATCH = "BODY_PARAM_VALUE_LENGTH_MISMATCH"

# Reassembly
GROUP_INCOMPLETE = "REASSEMBLY_INCOMPLETE"
GROUP_DUPLICATE = "REASSEMBLY_DUPLICATE_FRAGMENT"
GROUP_CONFLICT = "REASSEMBLY_CONFLICT"
GROUP_COMPLETE = "REASSEMBLY_COMPLETE"
GROUP_LIMIT = "REASSEMBLY_LIMIT_EXCEEDED"

# Reference / compatibility
REFERENCE_ONLY = "SCHEMA_REFERENCE_ONLY_DRAFT"
EXPERIMENTAL_COMBINATION = "SCHEMA_EXPERIMENTAL_ENVELOPE_COMBINATION"

# Legacy
LEGACY_HEARTBEAT_NO_CHECKSUM = "LEGACY_HEARTBEAT_NO_CHECKSUM"
LEGACY_GZIP_RAW = "LEGACY_GZIP_NOT_DECODED"
LEGACY_ALT_CHECKSUM = "LEGACY_CHECKSUM_ALTERNATIVE_MATCH"
LEGACY_HEARTBEAT_WARNING = "LEGACY_HEARTBEAT_WARNING"


@dataclass
class Diagnostic:
    code: str
    severity: str
    layer: str
    message: str
    start: int | None = None
    end: int | None = None

    def to_dict(self):
        d = {
            "code": self.code,
            "severity": self.severity,
            "layer": self.layer,
            "message": self.message,
        }
        if self.start is not None:
            d["start"] = self.start
        if self.end is not None:
            d["end"] = self.end
        return d


def error(code, message, layer="frame", start=None, end=None):
    return Diagnostic(code, ERROR, layer, message, start, end)


def warning(code, message, layer="frame", start=None, end=None):
    return Diagnostic(code, WARNING, layer, message, start, end)


def info(code, message, layer="frame", start=None, end=None):
    return Diagnostic(code, INFO, layer, message, start, end)


# One canonical description per code, used by the documentation generator.
CODE_DESCRIPTIONS = {
    ODD_HEX_DIGIT: "十六进制字符总数为奇数，末尾半字节已忽略",
    NO_DATA: "没有从输入中识别出十六进制字节",
    UNREADABLE_FILE: "输入文件不可读",
    MISSING_DELIMITER: "该协议要求首尾 7E 定界符，但输入缺少定界符",
    TRAILING_NOISE: "存在不能构成帧的杂散字节",
    UNCLOSED_FRAME: "帧在输入末尾结束或未找到结束定界符",
    INVALID_ESCAPE: "JT808 转义序列非法或缺少后继字节",
    LENGTH_MISMATCH: "声明的消息体长度与可用字节不符",
    CHECKSUM_MISMATCH: "异或校验计算结果与帧内值不符",
    TOO_SHORT: "字节数不足以读取该协议必需字段",
    FRAME_TOO_LONG: "两个定界符之间的原始候选超过合法最大帧上限",
    AMBIGUOUS_PROTOCOL: "同一候选同时满足多种协议，需显式指定",
    UNKNOWN_STRUCTURE: "字节结构不属于任何已支持协议",
    INVALID_BCD: "BCD 字段含非十进制半字节",
    INVALID_SUBPACKAGE: "分包标志、总包数或包序号不合法",
    RESERVED_BIT: "保留位非零，已按原始值继续",
    OLD_HEADER_NOT_PROVEN_2013: "旧版头无法区分 2011 与 2013，使用 2013 参考语义仅为推断",
    VERSION_CONFLICT: "显式选择的版本或档位与线上结构不符",
    UNKNOWN_PROTOCOL_VERSION: "协议版本字节不是本实现已知的初始版本",
    SINGLE_PACKET_FLAGGED: "设置了分包标志但总包数为 1",
    BODY_TRUNCATED: "已知消息体的必需字段不完整",
    BODY_TRAILING_BYTES: "解码完已确认规则后仍有未能归属的尾部字节",
    BODY_FIELD_TOO_LONG: "字段字节数超过标准规定上限；原文与原始字节完整保留，未截断",
    UNKNOWN_ENUM: "枚举值不在已知集合，保留原值",
    INVALID_ENCODING: "文本字段不能按规定字符集完整解码",
    UNSUPPORTED_MESSAGE: "消息 ID 未收录于当前档位/版本，保留原始消息体",
    DIRECTORY_ONLY: "2019 目录仍列该消息，但正文已不提供数据格式",
    ENCRYPTED_BODY: "消息体加密，工具不尝试解密",
    UNSUPPORTED_ENCRYPTION: "加密属性使用保留/不支持的组合",
    SOURCE_ERRATUM: "按可唯一还原的勘误解释，非原文逐字布局",
    PENDING_CONFIRMATION: "原文存在未消除冲突，争议字节及以后保持原始",
    PROFILE_MISMATCH: "所选语义档不含该消息体定义",
    UNKNOWN_TLV: "未知的 TLV/扩展项已原样保留",
    OPAQUE_PAYLOAD: "内层格式由其他规范或厂商定义，仅保留原始字节",
    BODY_PARAM_RESERVED: "参数在原文参数表中标注为保留但列有数据类型；仅按声明类型读取原始值，不赋予业务语义",
    BODY_PARAM_VALUE_LENGTH_MISMATCH: "已知参数 ID 的值长度与原文声明的数据类型不符；保留原始值，不越过 TLV 边界",
    GROUP_INCOMPLETE: "分包未全部到齐",
    GROUP_DUPLICATE: "重复收到字节完全相同的分包，仅计数",
    GROUP_CONFLICT: "同组分包元数据或重复包内容冲突，不尝试组装",
    GROUP_COMPLETE: "分包已全部到齐并完成组装",
    GROUP_LIMIT: "超过声明的资源上限，停止继续重组",
    REFERENCE_ONLY: "该语义来自报批稿/参考文本，不是正式标准符合性结论",
    EXPERIMENTAL_COMBINATION: "1078 报批稿信令承载于 2019 信封属工程兼容试验组合",
    LEGACY_HEARTBEAT_NO_CHECKSUM: "旧私有格式心跳包没有校验和字段",
    LEGACY_GZIP_RAW: "旧私有格式压缩标识为 Gzip，数据区按原始字节展示",
    LEGACY_ALT_CHECKSUM: "帧内校验值等于一种替代计算口径",
    LEGACY_HEARTBEAT_WARNING: "旧私有格式心跳包的格式提示",
}
