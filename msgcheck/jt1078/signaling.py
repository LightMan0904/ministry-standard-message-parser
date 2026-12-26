"""JT/T 1078 报批稿参考语义档（profile="jt1078-signal"）的信令消息解码。

来源：工作区指定的 ``JTT_1078-2016_视频通信协议.pdf``，实际文本为
JT/T XXXXX—XXXX《道路运输车辆卫星定位系统 视频通讯协议》（报批稿），
其第 4、5 章引用 JT/T 808-2011。本模块所有解释均为报批稿参考语义，
不是正式标准符合性结论；枚举中文、字段顺序和长度均按该报批稿原文，
草案瑕疵与歧义在字段 note / warning 中注明，不静默改写。

范围：
- 仅本文件注册的 19 条视频终端↔视频平台信令消息（``EXTENSIONS``）。
- 0x0200 位置附加信息 TLV 0x14～0x18 与 0x8103 参数 ID
  0x0075/0x0076/0x0077/0x0079/0x007A/0x007B/0x007C 的扩展由
  ``decode_extra_tlv`` / ``decode_extra_parameter`` 两个 hook 提供，
  仅由核心解码器在 jt1078-signal 语义档下调用；它们不是独立消息，
  不进入 ``EXTENSIONS``，也不改变核心档位的解释。
- 表 18 媒体/透传负载、FTP 文件内容、HTTP URL、短信唤醒、809 平台间
  协议、应答配对与流程/流水号关联一律不在本模块；本模块不解析任何
  媒体数据，也不为视频终端/平台通用应答另造 ID。

字段约定（与核心语义档一致）：枚举字段的 ``value`` 保留原始整数，
note 列出原文枚举；位图字段的 ``value`` 保留原始整数（报警标志等
64 位原值用十六进制字符串），note 说明位定义；原始字节始终在 ``raw``。
"""
from __future__ import annotations

from typing import Callable

from ..diagnostics import (
    BODY_TRAILING_BYTES,
    BODY_TRUNCATED,
    INVALID_BCD,
    INVALID_ENCODING,
    PENDING_CONFIRMATION,
    RESERVED_BIT,
    UNKNOWN_ENUM,
)
from ..jt808.schemas._base import Schema
from ..readers import BodyCursor, BodyError
from ..report import BodyResult, Field, spaced_hex
from . import PROFILE


# =====================================================================
# 公共小工具
# =====================================================================
def _join(*parts: str) -> str:
    """用中文分号拼接非空说明片段。"""
    return "；".join(p for p in parts if p)


def _rel(offset: int | None, delta: int) -> int | None:
    """value 相对帧基址的偏移换算；调用方未给基址时保持 None。"""
    return None if offset is None else offset + delta


def _labels_text(labels: dict[int, str]) -> str:
    return "；".join(f"{key}：{val}" for key, val in labels.items())


def _range_out(value: int, lo: int, hi: int, unit: str = "") -> str:
    """范围类约束只附注、不硬拒。"""
    if value < lo or value > hi:
        return f"原值 {value} 超出原文范围 {lo}～{hi}{unit}（仅附注，不硬拒）"
    return ""


def _warn(cursor, code: str, message: str, start=None, end=None) -> None:
    if cursor is not None and hasattr(cursor, "warn"):
        cursor.warn(code, message, start, end)


def _error(cursor, code: str, message: str, start=None, end=None) -> None:
    if cursor is not None and hasattr(cursor, "error"):
        cursor.error(code, message, start, end)


class _ValueReader:
    """对已切出的 value 字节做定长读取，并把偏移锚定到帧内位置。

    仅用于 hook 与消息中的重复记录子结构；不做越界读取，长度在进入
    各解析函数前已逐项核对。``base`` 为 value 首字节的帧内偏移，
    None 表示调用方未提供基址（子字段 offset 也保持 None）。
    """

    def __init__(self, data: bytes, base: int | None):
        self.data = data
        self.base = base
        self.pos = 0

    @property
    def offset(self) -> int | None:
        return None if self.base is None else self.base + self.pos

    def take(self, n: int) -> tuple[bytes, int | None]:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("内部长度核对失效：读取越过 value 边界")
        raw = self.data[self.pos:self.pos + n]
        off = self.offset
        self.pos += n
        return raw, off

    def u8(self, name: str, note: str = "") -> tuple[int, Field]:
        raw, off = self.take(1)
        value = raw[0]
        return value, Field(name=name, raw=raw, value=value, offset=off, note=note)

    def u16(self, name: str, note: str = "") -> tuple[int, Field]:
        raw, off = self.take(2)
        value = int.from_bytes(raw, "big")
        return value, Field(name=name, raw=raw, value=value, offset=off, note=note)

    def u32(self, name: str, note: str = "") -> tuple[int, Field]:
        raw, off = self.take(4)
        value = int.from_bytes(raw, "big")
        return value, Field(name=name, raw=raw, value=value, offset=off, note=note)


def _bcd_reader(reader: _ValueReader, cursor, n: int, name: str, note: str,
                *, fatal: bool = False) -> tuple[str, Field]:
    """BCD 读取：非十进制半字节保留原始字节；消息内记 error，hook 记 warning。"""
    raw, off = reader.take(n)
    digits = "".join(f"{b >> 4:X}{b & 0x0F:X}" for b in raw)
    if any(ch not in "0123456789" for ch in digits):
        msg = f"{name} 含非十进制 BCD 半字节：{spaced_hex(raw)}，仅保留原始字节、不按 BCD 解释"
        if fatal:
            _error(cursor, INVALID_BCD, msg, off, _rel(off, n))
        else:
            _warn(cursor, INVALID_BCD, msg, off, _rel(off, n))
        field = Field(
            name=name, raw=raw, value=spaced_hex(raw), offset=off,
            note=_join(note, "非十进制 BCD 半字节，仅保留原始字节展示"),
        )
        return digits, field
    return digits, Field(name=name, raw=raw, value=digits, offset=off, note=note)


def _alarm64_reader(reader: _ValueReader, name: str, note: str) -> Field:
    raw, off = reader.take(8)
    return Field(name=name, raw=raw, value="0x" + raw.hex().upper(), offset=off, note=note)


# ---------------------------------------------------- 枚举/位域读取小工具
def _u8_enum(r: BodyCursor, name: str, labels: dict[int, str], *, extra: str = "") -> int:
    value = r.u8(name)
    field = r.last()
    field.note = _join("BYTE", extra, _labels_text(labels))
    if value not in labels:
        _warn(r, UNKNOWN_ENUM,
              f"{name} 值 {value} 不在报批稿已知枚举内，保留原值并继续解码",
              field.offset, _rel(field.offset, 1))
    return value


def _u8_labeled(r: BodyCursor, name: str, text: str, ok: Callable[[int], bool],
                *, extra: str = "") -> int:
    value = r.u8(name)
    field = r.last()
    field.note = _join("BYTE", extra, text)
    if not ok(value):
        _warn(r, UNKNOWN_ENUM,
              f"{name} 值 {value} 不在报批稿已知枚举/规定取值内，保留原值并继续解码",
              field.offset, _rel(field.offset, 1))
    return value


def _reader_u8_enum(reader: _ValueReader, cursor, name: str,
                    labels: dict[int, str], *, extra: str = "") -> tuple[int, Field]:
    value, field = reader.u8(name)
    field.note = _join("BYTE", extra, _labels_text(labels))
    if value not in labels:
        _warn(cursor, UNKNOWN_ENUM,
              f"{name} 值 {value} 不在报批稿已知枚举内，保留原值",
              field.offset, _rel(field.offset, 1))
    return value, field


def _reader_u8_labeled(reader: _ValueReader, cursor, name: str, text: str,
                       ok: Callable[[int], bool], *, extra: str = "") -> tuple[int, Field]:
    value, field = reader.u8(name)
    field.note = _join("BYTE", extra, text)
    if not ok(value):
        _warn(cursor, UNKNOWN_ENUM,
              f"{name} 值 {value} 不在报批稿已知枚举/规定取值内，保留原值",
              field.offset, _rel(field.offset, 1))
    return value, field


def _raise_body_length(r: BodyCursor, expected: int, actual: int, layout: str) -> None:
    """变长消息声明长度与实际消息体不一致：严格长度核对，不解析字段。"""
    if actual < expected:
        raise BodyError(
            BODY_TRUNCATED,
            f"{layout}；按声明长度应为 {expected} 字节，实得 {actual} 字节，缺 {expected - actual} 字节；严格长度核对不通过，不解析字段",
            r.base, r.base + actual,
        )
    raise BodyError(
        BODY_TRAILING_BYTES,
        f"{layout}；按声明长度应为 {expected} 字节，实得 {actual} 字节，多 {actual - expected} 字节；严格长度核对不通过，不解析字段",
        r.base, r.base + actual,
    )


# =====================================================================
# 枚举与常量（均按报批稿原文）
# =====================================================================
_SAMPLE_RATES = {0: "8 kHz", 1: "22.05 kHz", 2: "44.1 kHz", 3: "48 kHz"}
_SAMPLE_BITS = {0: "8 位", 1: "16 位", 2: "32 位"}
_AUDIO_OUTPUT = {0: "不支持", 1: "支持"}

# 表19 音视频编码类型定义表：编码 -> (名称, 备注类别)
_PT_TABLE: dict[int, tuple[str, str]] = {
    1: ("G.721", "音频"), 2: ("G.722", "音频"), 3: ("G.723", "音频"),
    4: ("G.728", "音频"), 5: ("G.729", "音频"), 6: ("G.711A", "音频"),
    7: ("G.711U", "音频"), 8: ("G.726", "音频"), 9: ("G.729A", "音频"),
    10: ("DVI4_3", "音频"), 11: ("DVI4_4", "音频"), 12: ("DVI4_8K", "音频"),
    13: ("DVI4_16K", "音频"), 14: ("LPC", "音频"), 15: ("S16BE_STEREO", "音频"),
    16: ("S16BE_MONO", "音频"), 17: ("MPEGAUDIO", "音频"), 18: ("LPCM", "音频"),
    19: ("AAC", "音频"), 20: ("WMA9STD", "音频"), 21: ("HEAAC", "音频"),
    22: ("PCM_VOICE", "音频"), 23: ("PCM_AUDIO", "音频"), 24: ("AACLC", "音频"),
    25: ("MP3", "音频"), 26: ("ADPCMA", "音频"), 27: ("MP4AUDIO", "音频"),
    28: ("AMR", "音频"),
    91: ("透传", "系统"),
    98: ("H.264", "视频"), 99: ("H.265", "视频"), 100: ("AVS", "视频"),
    101: ("SVAC", "视频"),
}
_PT_KIND_CN = {"audio": "音频", "video": "视频"}
_PT_RESERVED_TEXT = "表19：保留/未定义编码（未知枚举，保留原值）"

_REALTIME_DATA_TYPES = {
    0: "音视频", 1: "视频", 2: "双向对讲", 3: "监听", 4: "中心广播", 5: "透传",
}
_REALTIME_CONTROLS = {
    0: "关闭音视频传输指令",
    1: "切换码流（增加暂停和继续）",
    2: "暂停该通道所有流的发送",
    3: "恢复暂停前流的发送，与暂停前的流类型一致",
    4: "关闭双向对讲",
}
_REALTIME_CLOSE_TYPES = {
    0: "关闭该通道有关的音视频数据",
    1: "只关闭该通道有关的音频，保留该通道有关的视频",
    2: "只关闭该通道有关的视频，保留该通道有关的音频",
}
_STREAM_TYPES_MAIN_SUB = {0: "主码流", 1: "子码流"}

_QUERY_RESOURCE_TYPES = {0: "音视频", 1: "音频", 2: "视频", 3: "视频或音视频"}
_QUERY_STREAM_TYPES = {0: "所有码流", 1: "主码流", 2: "子码流"}
_QUERY_STORAGE_TYPES = {0: "所有存储器", 1: "主存储器", 2: "灾备存储器"}

# 表23 终端上传资源列表：资源类型无“3”，码流/存储无“0 所有”
_UPLOAD_RESOURCE_TYPES = {0: "音视频", 1: "音频", 2: "视频"}
_UPLOAD_STREAM_TYPES = {1: "主码流", 2: "子码流"}
_UPLOAD_STORAGE_TYPES = {1: "主存储器", 2: "灾备存储器"}

_PLAYBACK_AV_TYPES = {0: "音视频", 1: "音频", 2: "视频", 3: "视频或音视频"}
_PLAYBACK_STREAM_TYPES = {0: "主码流或子码流", 1: "主码流", 2: "子码流"}
_PLAYBACK_STORAGE_TYPES = {0: "主存储器或灾备存储器", 1: "主存储器", 2: "灾备存储器"}
_PLAYBACK_MODES = {
    0: "正常回放", 1: "快进回放", 2: "关键帧快退回放", 3: "关键帧播放", 4: "单帧上传",
}
_PLAYBACK_SPEEDS = {0: "无效", 1: "1 倍", 2: "2 倍", 3: "4 倍", 4: "8 倍", 5: "16 倍"}
_PLAYBACK_CONTROLS = {
    0: "开始回放", 1: "暂停回放", 2: "结束回放", 3: "快进回放",
    4: "关键帧快退回放", 5: "拖动回放", 6: "关键帧播放",
}

_FTP_RESOURCE_TYPES = {0: "音视频", 1: "音频", 2: "视频", 3: "视频或音视频"}
_FTP_STREAM_TYPES = {0: "主码流或子码流", 1: "主码流", 2: "子码流"}
_FTP_STORAGE_TYPES = {0: "主存储器或灾备存储器", 1: "主存储器", 2: "灾备存储器"}
_FTP_RESULTS = {0: "成功", 1: "失败"}
_FTP_CONTROLS = {0: "暂停", 1: "继续", 2: "取消"}

_PTZ_DIRECTIONS = {0: "停止", 1: "上", 2: "下", 3: "左", 4: "右"}
_PTZ_FOCUS = {0: "焦距调大", 1: "焦距调小"}
_PTZ_APERTURE = {0: "调大", 1: "调小"}
_PTZ_START_STOP = {0: "停止", 1: "启动"}
_PTZ_ZOOM = {0: "调大", 1: "调小"}


def _codec_u8(r: BodyCursor, name: str, kind: str) -> int:
    """表19 音视频编码类型：按字段语义类别给出中文，跨类别/保留值 warning 保留原值。"""
    value = r.u8(name)
    field = r.last()
    entry = _PT_TABLE.get(value)
    if entry is not None:
        label, category = entry
        if category == _PT_KIND_CN[kind]:
            field.note = _join("BYTE", f"表19：{value}＝{label}（{category}）")
            return value
        field.note = _join(
            "BYTE",
            f"表19：{value}＝{label}（{category}），与{_PT_KIND_CN[kind]}编码字段语义不一致；保留原值",
        )
        _warn(r, UNKNOWN_ENUM,
              f"{name} 值 {value} 在表19 中为 {label}（{category}），不属于{_PT_KIND_CN[kind]}编码；保留原值并继续解码",
              field.offset, _rel(field.offset, 1))
        return value
    if 111 <= value <= 127:
        field.note = _join("BYTE", f"表19：{value} 属自定义（111～127）")
        return value
    field.note = _join("BYTE", _PT_RESERVED_TEXT)
    _warn(r, UNKNOWN_ENUM,
          f"{name} 值 {value} 在报批稿表19 中为保留/未定义编码，保留原值并继续解码",
          field.offset, _rel(field.offset, 1))
    return value


# =====================================================================
# 19 条新信令消息体解码
# =====================================================================
def _decode_query_av_attributes(r: BodyCursor) -> BodyResult:
    """0x9003 查询终端音视频属性（P→T）：消息体为空；多余字节由 full() 留尾判 partial。"""
    return r.full()


def _decode_upload_av_attributes(r: BodyCursor) -> BodyResult:
    """0x1003 终端上传音视频属性（T→P）：表11，固定 10 字节。"""
    _codec_u8(r, "输入音频编码方式", "audio")
    r.u8("输入音频声道数", note="BYTE；输入音频声道数（原文未给进一步枚举/范围）")
    _u8_enum(r, "输入音频采样率", _SAMPLE_RATES)
    _u8_enum(r, "输入音频采样位数", _SAMPLE_BITS)
    frame_len = r.u16(
        "音频帧长度",
        note="WORD；报批稿瑕疵：原文范围印为 1～4,294,967,295（DWORD 上限），超出 WORD 可表示范围；按 WORD 解码，不据此硬拒，仅附注",
    )
    if frame_len == 0:
        r.note_last("实得 0，低于原文下限 1（仅附注，不硬拒）")
    _u8_enum(r, "是否支持音频输出", _AUDIO_OUTPUT)
    _codec_u8(r, "视频编码方式", "video")
    r.u8("终端支持的最大音频物理通道数量", note="BYTE；原文未给进一步枚举/范围")
    r.u8("终端支持的最大视频物理通道数量", note="BYTE；原文未给进一步枚举/范围")
    return r.full()


def _decode_passenger_flow(r: BodyCursor) -> BodyResult:
    """0x1005 终端上传乘客流量（T→P）：表15，固定 16 字节。"""
    r.bcd(6, "起始时间", note="BCD[6]；YY-MM-DD-HH-MM-SS（GMT+8 时间）")
    r.bcd(6, "结束时间", note="BCD[6]；YY-MM-DD-HH-MM-SS（GMT+8 时间）")
    r.u16("上车人数", note="WORD；从起始时间到结束时间的上车人数")
    r.u16("下车人数", note="WORD；从起始时间到结束时间的下车人数")
    return r.full()


def _decode_realtime_request(r: BodyCursor) -> BodyResult:
    """0x9101 实时音视频传输请求（P→T）：表16，变长 8+n，严格核对 len==8+n。"""
    actual = len(r.data)
    if actual < 1:
        raise BodyError(BODY_TRUNCATED, "服务器 IP 地址长度 n 需要 1 字节，实得 0 字节；无法计算 8+n 总长", r.base, r.base)
    n = r.data[0]
    expected = 8 + n
    if actual != expected:
        _raise_body_length(r, expected, actual, f"实时音视频传输请求按首字节 IP 长度 n={n} 计算总长 8+n={expected}")
    r.u8("服务器IP地址长度", note="BYTE；n，后随 n 字节服务器 IP 地址字符串")
    r.string(
        n, "服务器IP地址", encoding="ascii", trim_nul=True,
        note=f"STRING；长度 n={n} 字节，按 ASCII 严格解码输出文本（非法字节记 INVALID_ENCODING 并保留原始字节）",
    )
    r.u16("服务器视频通道监听端口号（TCP）", note="WORD；实时视频服务器 TCP 端口号")
    r.u16("服务器视频通道监听端口号（UDP）", note="WORD；实时视频服务器 UDP 端口号")
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（该终端标准不在本工具范围）；原文未声明本字段 0 为所有通道，不做该推断")
    _u8_enum(r, "数据类型", _REALTIME_DATA_TYPES)
    _u8_enum(r, "码流类型", _STREAM_TYPES_MAIN_SUB)
    return r.full()


def _decode_realtime_control(r: BodyCursor) -> BodyResult:
    """0x9102 音视频实时传输控制（P→T）：表17，固定 4 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    control = _u8_enum(r, "控制指令", _REALTIME_CONTROLS)
    _u8_enum(r, "关闭音视频类型", _REALTIME_CLOSE_TYPES)
    close_field = r.last()
    _u8_enum(r, "切换码流类型", _STREAM_TYPES_MAIN_SUB)
    switch_field = r.last()
    # 原文只说明各字段在何种控制指令下有意义，未规定无关字段是否必须置 0：
    # 仅提示，不硬拒、不因无关字段非零而 warning。
    if control != 0:
        close_field.note = _join(
            close_field.note,
            f"仅控制指令为 0（关闭音视频传输）时有关；当前控制指令为 {control}，原文未规定无关字段必须置 0，仅展示原值、不硬拒",
        )
    if control != 1:
        switch_field.note = _join(
            switch_field.note,
            f"仅控制指令为 1（切换码流）时有关；当前控制指令为 {control}，原文未规定无关字段必须置 0，仅展示原值、不硬拒",
        )
    return r.full()


def _decode_realtime_status(r: BodyCursor) -> BodyResult:
    """0x9105 实时音视频传输状态通知（P→T）：表20，固定 2 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    r.u8(
        "丢包率",
        note="BYTE；仅展示原始数值，不换算、不判定。参考口径：原文数值×100取整、口径未定（原文写“数值乘以 100 之后取整数部分”，未说明该整数是百分比、万分比还是其他口径）；本工具不据此换算或判定",
    )
    return r.full()


def _decode_resource_query(r: BodyCursor) -> BodyResult:
    """0x9205 查询资源列表（P→T）：表21，固定 24 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2；0 表示所有通道（原文表21 明确，仅适用于本字段）")
    start = r.bcd(6, "开始时间", note="BCD[6]；YY-MM-DD-HH-MM-SS；全 0 表示无起始时间条件")
    if start == "000000000000":
        r.note_last("当前全 0＝无起始时间条件")
    end = r.bcd(6, "结束时间", note="BCD[6]；YY-MM-DD-HH-MM-SS；全 0 表示无终止时间条件")
    if end == "000000000000":
        r.note_last("当前全 0＝无终止时间条件")
    raw_alarm = r.raw(
        8, "报警标志",
        note="64BITS；bit0～bit31 原文引 JT/T 808-2011 表18 报警标志位定义，bit32～bit63 原文引报批稿表13；全 0 表示无报警类型条件；仅按 64 位原值以十六进制展示，不拆位、不推断高位表号或含义",
    )
    r.last().value = "0x" + raw_alarm.hex().upper()
    _u8_enum(r, "音视频资源类型", _QUERY_RESOURCE_TYPES)
    _u8_enum(r, "码流类型", _QUERY_STREAM_TYPES)
    _u8_enum(r, "存储器类型", _QUERY_STORAGE_TYPES)
    return r.full()


def _decode_upload_resource_list(r: BodyCursor) -> BodyResult:
    """0x1205 终端上传音视频资源列表（T→P）：表22/表23，6+28*N，严格核对。"""
    r.u16(
        "流水号",
        note="WORD；对应查询/回放请求的流水号；可对应 0x9205 查询资源列表或 0x9201 回放请求，单帧无法判断用途，不做判定",
    )
    total = r.u32("音视频资源总数", note="DWORD；N，后随 N 条各 28 字节的资源记录；0 表示没有满足条件的资源")
    actual = len(r.data)
    expected = 6 + 28 * total
    if actual != expected:
        if actual < expected:
            raise BodyError(
                BODY_TRUNCATED,
                f"音视频资源总数 N={total}，表22/表23 要求总长 6+28×N={expected} 字节，实得 {actual} 字节，缺 {expected - actual} 字节；先核对所需长度，不进入列表循环",
                r.base + 6, r.base + actual,
            )
        raise BodyError(
            BODY_TRAILING_BYTES,
            f"音视频资源总数 N={total}，表22/表23 要求总长 6+28×N={expected} 字节，实得 {actual} 字节，多 {actual - expected} 字节；严格长度核对不通过，不解析列表",
            r.base + expected, r.base + actual,
        )
    for index in range(total):
        chunk = r.raw(28, f"音视频资源[{index + 1}]", note="表23；单条资源记录共 28 字节，明细见子字段")
        group = r.last()
        sub = _ValueReader(chunk, group.offset)
        children: list[Field] = []
        _, f = sub.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
        children.append(f)
        _, f = _bcd_reader(sub, r, 6, "开始时间", "BCD[6]；YY-MM-DD-HH-MM-SS", fatal=True)
        children.append(f)
        _, f = _bcd_reader(sub, r, 6, "结束时间", "BCD[6]；YY-MM-DD-HH-MM-SS", fatal=True)
        children.append(f)
        children.append(_alarm64_reader(
            sub, "报警标志",
            "64BITS；bit0～bit31 原文引 JT/T 808-2011 表18，bit32～bit63 原文引报批稿表13；仅按 64 位原值以十六进制展示，不拆位、不推断高位表号或含义",
        ))
        _, f = _reader_u8_enum(sub, r, "音视频资源类型", _UPLOAD_RESOURCE_TYPES)
        children.append(f)
        _, f = _reader_u8_enum(sub, r, "码流类型", _UPLOAD_STREAM_TYPES)
        children.append(f)
        _, f = _reader_u8_enum(sub, r, "存储器类型", _UPLOAD_STORAGE_TYPES)
        children.append(f)
        size, f = sub.u32("文件大小", note="DWORD；单位字节")
        children.append(f)
        group.children = children
    return r.full()


def _decode_playback_request(r: BodyCursor) -> BodyResult:
    """0x9201 平台下发远程录像回放请求（P→T）：表24，变长 23+n，严格核对 len==23+n。"""
    actual = len(r.data)
    if actual < 1:
        raise BodyError(BODY_TRUNCATED, "服务器 IP 地址长度 n 需要 1 字节，实得 0 字节；无法计算 23+n 总长", r.base, r.base)
    n = r.data[0]
    expected = 23 + n
    if actual != expected:
        _raise_body_length(r, expected, actual, f"平台下发远程录像回放请求按首字节 IP 长度 n={n} 计算总长 23+n={expected}")
    r.u8("服务器IP地址长度", note="BYTE；n，后随 n 字节服务器 IP 地址字符串")
    r.string(
        n, "服务器IP地址", encoding="ascii", trim_nul=True,
        note=f"STRING；长度 n={n} 字节，按 ASCII 严格解码输出文本（非法字节记 INVALID_ENCODING 并保留原始字节）",
    )
    r.u16("服务器音视频通道监听端口号（TCP）", note="WORD；实时音视频服务器端口号；原文：不使用 TCP 传输时置 0")
    r.u16("服务器音视频通道监听端口号（UDP）", note="WORD；实时音视频服务器端口号；原文：不使用 UDP 传输时置 0")
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    _u8_enum(r, "音视频类型", _PLAYBACK_AV_TYPES)
    _u8_enum(r, "码流类型", _PLAYBACK_STREAM_TYPES)
    r.note_last("原文：如果此通道只传输音频，此字段置 0")
    _u8_enum(r, "存储器类型", _PLAYBACK_STORAGE_TYPES)
    mode = _u8_enum(r, "回放方式", _PLAYBACK_MODES)
    speed = _u8_enum(r, "快进或快退倍数", _PLAYBACK_SPEEDS)
    speed_field = r.last()
    if mode in (1, 2):
        speed_field.note = _join(
            speed_field.note,
            f"回放方式为 {mode}（{'快进回放' if mode == 1 else '关键帧快退回放'}），此字段有效",
        )
        if speed == 0:
            speed_field.note = _join(speed_field.note, "倍速 0 映射为“无效”；快进/快退回放时取 0 的具体含义原文未进一步说明，仅展示原值")
    else:
        speed_field.note = _join(
            speed_field.note,
            f"仅回放方式为 1（快进回放）或 2（关键帧快退回放）时有效；当前为 {mode}，原文要求此字段置 0"
            + ("（实得 0）" if speed == 0 else f"；实得 {speed}，与原文“否则置0”的要求不一致，仅提示、不硬拒"),
        )
    start_note = "BCD[6]；YY-MM-DD-HH-MM-SS"
    if mode == 4:
        start_note = _join(start_note, "回放方式为 4（单帧上传）时，该字段表示单帧上传时间")
    else:
        start_note = _join(start_note, "开始时间")
    r.bcd(6, "开始时间", note=start_note)
    end_note = "BCD[6]；YY-MM-DD-HH-MM-SS；全 0 表示一直回放"
    if mode == 4:
        end_note = _join(end_note, "回放方式为 4（单帧上传）时该字段无效，仅展示原值、不硬拒")
    r.bcd(6, "结束时间", note=end_note)
    return r.full()


def _decode_playback_control(r: BodyCursor) -> BodyResult:
    """0x9202 平台下发远程录像回放控制（P→T）：表25，固定 9 字节。"""
    r.u8("音视频通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    control = _u8_enum(r, "回放控制", _PLAYBACK_CONTROLS)
    speed = _u8_enum(r, "快进或快退倍数", _PLAYBACK_SPEEDS)
    speed_field = r.last()
    if control in (3, 4):
        speed_field.note = _join(
            speed_field.note,
            f"回放控制为 {control}（{'快进回放' if control == 3 else '关键帧快退回放'}），此字段有效",
        )
        if speed == 0:
            speed_field.note = _join(speed_field.note, "倍速 0 映射为“无效”；快进/快退时取 0 的具体含义原文未进一步说明，仅展示原值")
    else:
        speed_field.note = _join(
            speed_field.note,
            f"仅回放控制为 3（快进回放）或 4（关键帧快退回放）时有效；当前为 {control}，原文要求此字段置 0"
            + ("（实得 0）" if speed == 0 else f"；实得 {speed}，与原文“否则置0”的要求不一致，仅提示、不硬拒"),
        )
    drag = r.bcd(6, "拖动回放位置", note="BCD[6]；YY-MM-DD-HH-MM-SS；仅回放控制为 5（拖动回放）时有效")
    drag_field = r.last()
    if control == 5:
        drag_field.note = _join(drag_field.note, "当前回放控制为 5（拖动回放），此字段有效")
    else:
        drag_field.note = _join(
            drag_field.note,
            f"当前回放控制为 {control}，非拖动回放，此字段按原文无效；仅展示原值，不硬拒",
        )
    return r.full()


def _decode_ftp_upload(r: BodyCursor) -> BodyResult:
    """0x9206 文件上传指令（P→T）：表26，变长 31+k+l+m+n。

    四个字符串的长度由 k/l/m/n 决定；解码任何字符串之前先按长度字段
    走查边界并核对总长，长度不自洽时整体报错并保留原始字节，避免把
    密码/用户名/路径误当合法 GBK 正常解码。
    """
    body = r.data
    total = len(body)
    if total < 31:
        raise BodyError(
            BODY_TRUNCATED,
            f"文件上传指令最短 31 字节（k=l=m=n=0 时），实得 {total} 字节，缺 {31 - total} 字节；严格长度核对不通过，不解码字符串",
            r.base, r.base + total,
        )
    k = body[0]
    pos = 1 + k
    if pos + 3 > total:
        raise BodyError(
            BODY_TRUNCATED,
            f"文件上传指令按服务器地址长度 k={k} 读取端口与用户名长度越界：至少需 {pos + 3} 字节，实得 {total} 字节；严格长度核对不通过，不解码字符串",
            r.base, r.base + total,
        )
    pos += 2
    l = body[pos]
    pos += 1
    if pos + l + 1 > total:
        raise BodyError(
            BODY_TRUNCATED,
            f"文件上传指令按 k={k}, l={l} 读取用户名与密码长度越界：至少需 {pos + l + 1} 字节，实得 {total} 字节；严格长度核对不通过，不解码字符串",
            r.base, r.base + total,
        )
    pos += l
    m = body[pos]
    pos += 1
    if pos + m + 1 > total:
        raise BodyError(
            BODY_TRUNCATED,
            f"文件上传指令按 k={k}, l={l}, m={m} 读取密码与路径长度越界：至少需 {pos + m + 1} 字节，实得 {total} 字节；严格长度核对不通过，不解码字符串",
            r.base, r.base + total,
        )
    pos += m
    n = body[pos]
    pos += 1
    expected = 31 + k + l + m + n
    if pos + n + 25 > total:
        raise BodyError(
            BODY_TRUNCATED,
            f"文件上传指令按 k={k}, l={l}, m={m}, n={n} 计算总长 31+k+l+m+n={expected} 字节，实得 {total} 字节，缺 {expected - total} 字节；严格长度核对不通过，不解码字符串",
            r.base, r.base + total,
        )
    if total != expected:
        raise BodyError(
            BODY_TRAILING_BYTES,
            f"文件上传指令按 k={k}, l={l}, m={m}, n={n} 计算总长 31+k+l+m+n={expected} 字节，实得 {total} 字节，多 {total - expected} 字节；严格长度核对不通过，不解码字符串",
            r.base, r.base + total,
        )

    r.u8("服务器地址长度", note=f"BYTE；k，服务器地址字节数（本帧 k={k}）；总长 31+k+l+m+n")
    r.string(
        k, "服务器地址", encoding="gbk", trim_nul=True,
        note=f"STRING；长度 k={k}；GBK 严格解码（非法字节序列记 INVALID_ENCODING 并保留原始字节）",
    )
    r.u16("端口", note="WORD；FTP 服务器端口号")
    r.u8("用户名长度", note=f"BYTE；l，用户名字节数（本帧 l={l}）")
    r.string(
        l, "用户名", encoding="gbk", trim_nul=True,
        note=f"STRING；长度 l={l}；GBK 严格解码（非法字节序列记 INVALID_ENCODING 并保留原始字节）",
    )
    r.u8("密码长度", note=f"BYTE；m，密码字节数（本帧 m={m}）")
    r.string(
        m, "密码（敏感，勿写入日志）", encoding="gbk", trim_nul=True,
        note=f"STRING；长度 m={m}；GBK 严格解码；敏感凭据：字段值与 raw 均按原文保留以便核对，请勿写入日志或对外转发报告",
    )
    r.u8("文件上传路径长度", note=f"BYTE；n，文件上传路径字节数（本帧 n={n}）")
    r.string(
        n, "文件上传路径", encoding="gbk", trim_nul=True,
        note=f"STRING；长度 n={n}；GBK 严格解码（非法字节序列记 INVALID_ENCODING 并保留原始字节）",
    )
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    r.bcd(6, "开始时间", note="BCD[6]；YY-MM-DD-HH-MM-SS")
    r.bcd(6, "结束时间", note="BCD[6]；YY-MM-DD-HH-MM-SS")
    raw_alarm = r.raw(
        8, "报警标志",
        note="64BITS；bit0～bit31 原文引 JT/T 808-2011 表18，bit32～bit63 原文印为报批稿表12（与 0x9205 的表13 引用不同）；全 0 表示不指定是否有报警；仅按 64 位原值以十六进制展示，不拆位、不推断高位表号或含义",
    )
    r.last().value = "0x" + raw_alarm.hex().upper()
    _u8_enum(r, "音视频资源类型", _FTP_RESOURCE_TYPES)
    _u8_enum(r, "码流类型", _FTP_STREAM_TYPES)
    _u8_enum(r, "存储位置", _FTP_STORAGE_TYPES)
    r.u8(
        "任务执行条件",
        note="BYTE；用 bit 位表示任务执行条件，为 1 表示该连接方式下可下载：bit0 WIFI；bit1 LAN；bit2 3G/4G；bit3～bit7 报批稿未定义",
    )
    task = r.last().value
    task_offset = r.last().offset
    undefined = task & 0xF8
    if undefined:
        _warn(r, RESERVED_BIT,
              f"任务执行条件 未定义位 bit3～bit7 非零：0x{undefined:02X}（原值 0x{task:02X}），保留原值并继续解码",
              task_offset, _rel(task_offset, 1))
        r.note_last(f"未定义位 bit3～bit7 非零：0x{undefined:02X}（保留原值）")
    return r.full()


def _decode_ftp_done(r: BodyCursor) -> BodyResult:
    """0x1206 文件上传完成通知（T→P）：表27，固定 3 字节。"""
    r.u16("应答流水号", note="WORD；对应平台文件上传消息的流水号")
    _u8_enum(r, "结果", _FTP_RESULTS)
    return r.full()


def _decode_ftp_control(r: BodyCursor) -> BodyResult:
    """0x9207 文件上传控制（P→T）：表28，固定 3 字节。"""
    r.u16("应答流水号", note="WORD；对应平台文件上传消息的流水号")
    _u8_enum(r, "上传控制", _FTP_CONTROLS)
    return r.full()


def _decode_ptz_rotate(r: BodyCursor) -> BodyResult:
    """0x9301 云台旋转（P→T）：表29，固定 3 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    _u8_enum(r, "方向", _PTZ_DIRECTIONS)
    r.u8("速度", note="BYTE；0～255")
    return r.full()


def _decode_ptz_focus(r: BodyCursor) -> BodyResult:
    """0x9302 云台调整焦距控制（P→T）：表30，固定 2 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    _u8_enum(r, "焦距调整方向", _PTZ_FOCUS)
    return r.full()


def _decode_ptz_aperture(r: BodyCursor) -> BodyResult:
    """0x9303 云台调整光圈控制（P→T）：表31，固定 2 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    _u8_enum(r, "光圈调整方式", _PTZ_APERTURE)
    return r.full()


def _decode_ptz_wiper(r: BodyCursor) -> BodyResult:
    """0x9304 云台雨刷控制（P→T）：表32，固定 2 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    _u8_enum(r, "启停标识", _PTZ_START_STOP)
    return r.full()


def _decode_ptz_infrared(r: BodyCursor) -> BodyResult:
    """0x9305 红外补光控制（P→T）：表33，固定 2 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    _u8_enum(r, "启停标识", _PTZ_START_STOP)
    return r.full()


def _decode_ptz_zoom(r: BodyCursor) -> BodyResult:
    """0x9306 云台变倍控制（P→T）：表34，固定 2 字节。"""
    r.u8("逻辑通道号", note="BYTE；见 JT/T XXXX-XXXX 表2（原文未声明 0 为所有通道，不做该推断）")
    _u8_enum(r, "变倍控制", _PTZ_ZOOM)
    return r.full()


# =====================================================================
# 注册表：仅 19 条新信令消息；version="any"，不进入 JT808 REGISTRY
# =====================================================================
_MESSAGE_NAMES: dict[int, str] = {
    0x9003: "查询终端音视频属性",
    0x1003: "终端上传音视频属性",
    0x1005: "终端上传乘客流量",
    0x9101: "实时音视频传输请求",
    0x9102: "音视频实时传输控制",
    0x9105: "实时音视频传输状态通知",
    0x9205: "查询资源列表",
    0x1205: "终端上传音视频资源列表",
    0x9201: "平台下发远程录像回放请求",
    0x9202: "平台下发远程录像回放控制",
    0x9206: "文件上传指令",
    0x1206: "文件上传完成通知",
    0x9207: "文件上传控制",
    0x9301: "云台旋转",
    0x9302: "云台调整焦距控制",
    0x9303: "云台调整光圈控制",
    0x9304: "云台雨刷控制",
    0x9305: "红外补光控制",
    0x9306: "云台变倍控制",
}

_DECODERS: dict[int, Callable[[BodyCursor], BodyResult]] = {
    0x9003: _decode_query_av_attributes,
    0x1003: _decode_upload_av_attributes,
    0x1005: _decode_passenger_flow,
    0x9101: _decode_realtime_request,
    0x9102: _decode_realtime_control,
    0x9105: _decode_realtime_status,
    0x9205: _decode_resource_query,
    0x1205: _decode_upload_resource_list,
    0x9201: _decode_playback_request,
    0x9202: _decode_playback_control,
    0x9206: _decode_ftp_upload,
    0x1206: _decode_ftp_done,
    0x9207: _decode_ftp_control,
    0x9301: _decode_ptz_rotate,
    0x9302: _decode_ptz_focus,
    0x9303: _decode_ptz_aperture,
    0x9304: _decode_ptz_wiper,
    0x9305: _decode_ptz_infrared,
    0x9306: _decode_ptz_zoom,
}

if set(_DECODERS) != set(_MESSAGE_NAMES):
    raise RuntimeError("1078 报批稿参考信令注册表名称与解码器不一致")

NEW_MESSAGE_IDS: frozenset[int] = frozenset(_MESSAGE_NAMES)

# version="any"：报批稿信令消息体与 808 信封版本无关，2013/2019 旧/新信封
# 均可承载；本表不写入 jt808.schemas.REGISTRY，只在 jt1078-signal 档下查找。
EXTENSIONS: dict[int, Schema] = {
    mid: Schema(
        version="any",
        message_id=mid,
        name="报批稿参考·" + _MESSAGE_NAMES[mid],
        decoder=_DECODERS[mid],
    )
    for mid in _MESSAGE_NAMES
}


def get_extension_schema(schema_version: str, message_id: int, profile: str):
    """仅 jt1078-signal 档返回 1078 报批稿新消息体 Schema；否则 None。

    ``schema_version`` 仅作接口占位：这些新消息体与 808 信封版本无关，
    同一 Schema 同时适用于 2013 旧信封与 2019 新信封（后者为工程兼容
    试验组合，由 engine 另加说明）。
    """
    if profile != PROFILE:
        return None
    return EXTENSIONS.get(message_id)


# =====================================================================
# Hook 1：0x0200 位置附加信息 TLV 的报批稿扩展（5.4.1 表12～表14）
# =====================================================================
_VIDEO_ALARM_BITS: dict[int, tuple[str, str]] = {
    0: ("视频信号丢失报警", "标志维持至报警条件解除"),
    1: ("视频信号遮挡报警", "标志维持至报警条件解除"),
    2: ("存储单元故障报警", "标志维持至报警条件解除"),
    3: ("其他视频设备故障报警", "标志维持至报警条件解除"),
    4: ("客车超员报警", "标志维持至报警条件解除"),
    5: ("异常驾驶行为报警", "标志维持至报警条件解除"),
    6: ("特殊报警录像达到存储阈值报警", "收到应答后清零"),
}
_TLV_NAMES = {
    0x14: "视频相关报警",
    0x15: "视频信号丢失报警状态",
    0x16: "视频信号遮挡报警状态",
    0x17: "存储器故障报警状态",
    0x18: "异常驾驶行为报警详细描述",
}

_TLV_0X18_AMBIGUITY = (
    "报批稿长度歧义：表12 标称附加信息 0x18 长度为 2 字节（WORD），但表14 定义其内容为"
    "“异常驾驶行为类型 WORD（bit0 疲劳、bit1 打电话、bit2 抽烟，bit3～bit10 保留，bit11～bit15 自定义）"
    " + 疲劳程度 BYTE（0～100）”，即 2+1=3 字节；表12 与表14 冲突未消除。"
    "本工具不静默选 2 字节或 3 字节，不解析子字段、不判定类型/疲劳程度，仅保留原始字节，待标准确认"
)


def _tlv_bad_length(tag: int, name: str, value: bytes, base: int | None, cursor,
                    expected_text: str, type_text: str) -> Field:
    note = (
        f"表12 标称附加信息 0x{tag:02X}（{name}）长度为 {expected_text} 字节（{type_text}），"
        f"实得 {len(value)} 字节；长度不一致，不按位解析，仅保留原始字节"
    )
    _warn(cursor, PENDING_CONFIRMATION, note, base, _rel(base, len(value)))
    return Field(name=name, raw=value, value=None, offset=base, note=note)


def decode_extra_tlv(tag: int, value: bytes, cursor, offset: int | None = None) -> list[Field] | None:
    """0x0200 附加信息 TLV 扩展 hook（报批稿 5.4.1 表12～表14）。

    仅处理 0x14/0x15/0x16/0x17/0x18；其余 tag 返回 None，由核心位置解码器
    按原有 TLV 定义或通用原始字节路径处理。返回的根 Field ``raw=value``、
    ``offset=offset``（调用方给出的 value 首字节帧内偏移，None 时子字段
    offset 也为 None），位级子字段挂在 ``children``，不另行消耗 cursor。
    未知/保留位与原文长度歧义只 warning/note 并保留原值，不抛出异常。
    """
    if tag not in _TLV_NAMES:
        return None
    data = bytes(value)
    base = offset

    if tag == 0x14:
        if len(data) != 4:
            return [_tlv_bad_length(0x14, _TLV_NAMES[0x14], data, base, cursor, "4", "DWORD")]
        v = int.from_bytes(data, "big")
        children: list[Field] = []
        for bit, (label, handling) in _VIDEO_ALARM_BITS.items():
            children.append(Field(
                name=f"bit{bit} {label}", raw=b"",
                value=1 if (v >> bit) & 1 else 0,
                offset=base, note=f"表13 bit{bit}；{handling}",
            ))
        active = [label for bit, (label, _h) in _VIDEO_ALARM_BITS.items() if (v >> bit) & 1]
        reserved = v & ~0x7F
        note = (
            "DWORD 按位；表13 视频报警标志位定义：bit0 视频信号丢失报警、bit1 视频信号遮挡报警、"
            "bit2 存储单元故障报警、bit3 其他视频设备故障报警、bit4 客车超员报警、bit5 异常驾驶行为报警、"
            "bit6 特殊报警录像达到存储阈值报警、bit7～bit31 预留；bit0～bit6 的 0/1 状态见子字段"
        )
        note = _join(note, "置位报警：" + ("、".join(active) if active else "无"))
        if reserved:
            note = _join(note, f"预留位 bit7～bit31 非零：0x{reserved:08X}（保留原值，不解释为报警）")
            _warn(cursor, RESERVED_BIT,
                  f"0x14 视频相关报警 DWORD 预留位 bit7～bit31 非零：0x{reserved:08X}，保留原值并继续解码",
                  base, _rel(base, 4))
        return [Field(name=_TLV_NAMES[0x14], raw=data, value=v, offset=base, note=note, children=children)]

    if tag in (0x15, 0x16):
        lost = tag == 0x15
        word = "丢失" if lost else "遮挡"
        if len(data) != 4:
            return [_tlv_bad_length(tag, _TLV_NAMES[tag], data, base, cursor, "4", "DWORD")]
        v = int.from_bytes(data, "big")
        children = []
        channels: list[int] = []
        for bit in range(32):
            if (v >> bit) & 1:
                channel = bit + 1
                channels.append(channel)
                children.append(Field(
                    name=f"第{channel}逻辑通道视频信号{word}", raw=b"", value=1,
                    offset=base, note=f"DWORD bit{bit} 置 1；bit0～bit31 对应第1～32逻辑通道",
                ))
        note = (
            f"DWORD 按位；bit0～bit31 分别表示第1～32个逻辑通道，相应位为1表示该逻辑通道发生视频信号{word}；"
            "子字段列出置位通道：" + ("、".join(f"第{c}逻辑通道" for c in channels) if channels else "无（全 0）")
        )
        return [Field(name=_TLV_NAMES[tag], raw=data, value=v, offset=base, note=note, children=children)]

    if tag == 0x17:
        if len(data) != 2:
            return [_tlv_bad_length(0x17, _TLV_NAMES[0x17], data, base, cursor, "2", "WORD")]
        v = int.from_bytes(data, "big")
        children = []
        faults: list[str] = []
        for bit in range(16):
            if not (v >> bit) & 1:
                continue
            if bit < 12:
                n = bit + 1
                label = f"第{n}主存储器故障"
                item = f"第{n}主存储器"
            else:
                n = bit - 11
                label = f"第{n}灾备存储装置故障"
                item = f"第{n}灾备存储装置"
            faults.append(item)
            children.append(Field(
                name=label, raw=b"", value=1, offset=base,
                note=f"WORD bit{bit} 置 1；bit0～bit11 对应第1～12个主存储器，bit12～bit15 对应第1～4个灾备存储装置",
            ))
        note = (
            "WORD 按位；bit0～bit11 分别表示第1～12个主存储器，bit12～bit15 分别表示第1～4个灾备存储装置，"
            "相应位为1表示该存储器发生故障；子字段列出置位项：" + ("、".join(faults) if faults else "无（全 0）")
        )
        return [Field(name=_TLV_NAMES[0x17], raw=data, value=v, offset=base, note=note, children=children)]

    # tag == 0x18：表12 标称长度 2 与表14 的 WORD+BYTE=3 字节冲突，不静默择一。
    note = _TLV_0X18_AMBIGUITY
    _warn(cursor, PENDING_CONFIRMATION, f"附加信息 0x18 异常驾驶行为报警详细描述：{note}", base, _rel(base, len(data)))
    return [Field(name=_TLV_NAMES[0x18], raw=data, value=None, offset=base, note=note)]


# =====================================================================
# Hook 2：0x8103 终端参数设置的报批稿扩展（5.3.1 表1～表10）
# =====================================================================
_PARAM_NAMES: dict[int, str] = {
    0x0075: "音视频参数设置",
    0x0076: "音视频通道列表设置",
    0x0077: "单独视频通道参数设置",
    0x0079: "特殊报警录像参数设置",
    0x007A: "视频相关报警屏蔽字",
    0x007B: "图像分析报警参数设置",
    0x007C: "终端休眠唤醒模式设置",
}
# 原文没有 0x0078；不得把相邻编号当作同一参数。

_STREAM_ENC_TEXT = "BYTE；0：CBR（固定码率）；1：VBR（可变码率）；2：ABR（平均码率）；100～127：自定义"
_STREAM_RES_TEXT = "BYTE；0：QCIF；1：CIF；2：WCIF；3：D1；4：WD1；5：720P；6：1080P；100～127：自定义"

_OSD_BITS: dict[int, str] = {
    0: "日期和时间", 1: "车牌号码", 2: "逻辑通道号", 3: "经纬度",
    4: "行驶记录速度", 5: "卫星定位速度", 6: "连续驾驶时间",
}

_CHANNEL_TYPES = {0: "音视频", 1: "音频", 2: "视频"}
_SLEEP_MODE_BITS = {0: "条件唤醒", 1: "定时唤醒", 2: "手动唤醒"}
_WAKE_COND_BITS = {0: "紧急报警", 1: "碰撞侧翻报警", 2: "车辆开门"}
_WAKE_DAY_BITS = {0: "周一", 1: "周二", 2: "周三", 3: "周四", 4: "周五", 5: "周六", 6: "周日"}


def _param_bad_length(param_id: int, data: bytes, base: int | None, expected_text: str) -> Field:
    name = _PARAM_NAMES[param_id]
    note = (
        f"参数 0x{param_id:04X}（{name}）长度不一致：原文要求 {expected_text}，实得 {len(data)} 字节；"
        "不解析子字段、不越界读取，仅保留原始字节（可由核心按通用原始参数处理）"
    )
    return Field(name=name, raw=data, value=None, offset=base, note=note)


def _hook_stream_enc(reader: _ValueReader, cursor, name: str) -> tuple[int, Field]:
    value, field = reader.u8(name)
    field.note = _STREAM_ENC_TEXT
    if not (value in (0, 1, 2) or 100 <= value <= 127):
        _warn(cursor, UNKNOWN_ENUM,
              f"{name} 值 {value} 不在报批稿已知编码模式（0：CBR、1：VBR、2：ABR、100～127：自定义）内，保留原值",
              field.offset, _rel(field.offset, 1))
    return value, field


def _hook_stream_res(reader: _ValueReader, cursor, name: str) -> tuple[int, Field]:
    value, field = reader.u8(name)
    field.note = _STREAM_RES_TEXT
    if not (value in (0, 1, 2, 3, 4, 5, 6) or 100 <= value <= 127):
        _warn(cursor, UNKNOWN_ENUM,
              f"{name} 值 {value} 不在报批稿已知分辨率（0～6 或 100～127：自定义）内，保留原值",
              field.offset, _rel(field.offset, 1))
    return value, field


def _hook_keyframe(reader: _ValueReader, name: str) -> tuple[int, Field]:
    value, field = reader.u16(name)
    field.note = _join("WORD", "原文范围 1～1000 帧", _range_out(value, 1, 1000, " 帧"))
    return value, field


def _hook_frame_rate(reader: _ValueReader, name: str) -> tuple[int, Field]:
    value, field = reader.u8(name)
    field.note = _join("BYTE", "原文范围 1～120 帧/秒", _range_out(value, 1, 120, " 帧/秒"))
    return value, field


def _hook_bitrate(reader: _ValueReader, name: str) -> tuple[int, Field]:
    value, field = reader.u32(name)
    field.note = "DWORD；单位为千位每秒（kbps）"
    return value, field


def _hook_osd(reader: _ValueReader, cursor, name: str = "OSD 字幕叠加设置") -> tuple[int, Field]:
    value, field = reader.u16(name)
    parts = [f"bit{bit} {label}" for bit, label in _OSD_BITS.items() if (value >> bit) & 1]
    parts += [f"自定义 bit{bit}" for bit in range(11, 16) if (value >> bit) & 1]
    state = "、".join(parts) if parts else "无（未叠加任何项）"
    note = (
        "WORD；按位设置：0 不叠加，1 叠加；bit0 日期和时间；bit1 车牌号码；bit2 逻辑通道号；"
        "bit3 经纬度；bit4 行驶记录速度；bit5 卫星定位速度；bit6 连续驾驶时间；bit7～bit10 保留；"
        "bit11～bit15 自定义"
    )
    note = _join(note, f"当前置位：{state}")
    reserved = value & 0x0780
    if reserved:
        _warn(cursor, RESERVED_BIT,
              f"OSD 字幕叠加设置 保留位 bit7～bit10 非零：0x{reserved:04X}（原值 0x{value:04X}），保留原值",
              field.offset, _rel(field.offset, 2))
        note = _join(note, f"保留位 bit7～bit10 非零：0x{reserved:04X}（保留原值，不解释）")
    field.note = note
    return value, field


def _param_0075(data: bytes, cursor, base: int | None) -> Field:
    name = _PARAM_NAMES[0x0075]
    if len(data) != 21:
        return _param_bad_length(
            0x0075, data, base,
            "21 字节（表2：实时流参数 9B + 存储流参数 9B + OSD 2B + 是否启用音频输出 1B）",
        )
    reader = _ValueReader(data, base)
    children: list[Field] = []

    def add(pair: tuple[int, Field]) -> None:
        children.append(pair[1])

    add(_hook_stream_enc(reader, cursor, "实时流编码模式"))
    add(_hook_stream_res(reader, cursor, "实时流分辨率"))
    add(_hook_keyframe(reader, "实时流关键帧间隔"))
    add(_hook_frame_rate(reader, "实时流目标帧率"))
    add(_hook_bitrate(reader, "实时流目标码率"))
    add(_hook_stream_enc(reader, cursor, "存储流编码模式"))
    add(_hook_stream_res(reader, cursor, "存储流分辨率"))
    add(_hook_keyframe(reader, "存储流关键帧间隔"))
    add(_hook_frame_rate(reader, "存储流目标帧率"))
    add(_hook_bitrate(reader, "存储流目标码率"))
    add(_hook_osd(reader, cursor))
    add(_reader_u8_enum(reader, cursor, "是否启用音频输出", _AUDIO_OUTPUT))
    return Field(
        name=name, raw=data, value="音视频参数设置（实时流参数 + 存储流参数，共 21 字节）",
        offset=base, note="报批稿表2 音视频参数定义；子字段按原文顺序，编码/分辨率/码率等仅参考解释",
        children=children,
    )


def _param_0076(data: bytes, cursor, base: int | None) -> Field:
    name = _PARAM_NAMES[0x0076]
    if len(data) < 3:
        return _param_bad_length(
            0x0076, data, base,
            "至少 3 字节头（音视频通道总数 l、音频通道总数 m、视频通道总数 n），随后 4×(l+m+n) 字节通道对照表",
        )
    l, m, n = data[0], data[1], data[2]
    count = l + m + n
    expected = 3 + 4 * count
    if len(data) != expected:
        return _param_bad_length(
            0x0076, data, base,
            f"3 + 4×(l+m+n) 字节（本帧 l={l}, m={m}, n={n}，应为 {expected} 字节）",
        )
    reader = _ValueReader(data, base)
    children: list[Field] = []
    _, f = reader.u8("音视频通道总数", note="BYTE；表3 用 l 表示；l 为音视频通道总数（计数，不是通道号）")
    children.append(f)
    _, f = reader.u8("音频通道总数", note="BYTE；表3 用 m 表示；m 为音频通道总数（计数）")
    children.append(f)
    _, f = reader.u8("视频通道总数", note="BYTE；表3 用 n 表示；n 为视频通道总数（计数）")
    children.append(f)
    for index in range(count):
        chunk, entry_off = reader.take(4)
        er = _ValueReader(chunk, entry_off)
        ec: list[Field] = []
        phys, pf = er.u8("物理通道号", note="BYTE；表4：从 1 开始；0 不是原文规定的取值，仅附注、不解释为“所有通道”")
        if phys == 0:
            pf.note = _join(pf.note, "实得 0，不在原文“从 1 开始”的规定内（仅附注，不硬拒）")
        ec.append(pf)
        logical, lf = er.u8(
            "逻辑通道号",
            note="BYTE；表4：见 JT/T XXXX-XXXX 表2（该终端标准不在本工具范围）；此处为通道对照项的逻辑通道号，原文未规定 0＝所有通道，不做该推断",
        )
        if logical == 0:
            lf.note = _join(lf.note, "实得 0：仅按通道对照原值保留，不套用其他消息（如 0x9205）中 0 代表所有通道的规则")
        ec.append(lf)
        ctype, tf = _reader_u8_enum(er, cursor, "通道类型", _CHANNEL_TYPES)
        ec.append(tf)
        ptz, ptzf = er.u8("是否连接云台")
        if ctype in (0, 2):
            ptzf.note = "BYTE；通道类型为 0（音视频）或 2（视频）时有效：0：未连接；1：连接"
            if ptz not in (0, 1):
                _warn(cursor, UNKNOWN_ENUM,
                      f"通道对照[{index + 1}] 是否连接云台 值 {ptz} 不在已知枚举（0：未连接；1：连接）内，保留原值",
                      ptzf.offset, _rel(ptzf.offset, 1))
        elif ctype == 1:
            ptzf.note = "BYTE；通道类型为 1（音频），按表4 此字段无效；仅展示原值，不硬拒、不校验其取值"
        else:
            ptzf.note = "BYTE；通道类型未知，无法判定此字段是否有效；仅展示原值"
            if ptz not in (0, 1):
                _warn(cursor, UNKNOWN_ENUM,
                      f"通道对照[{index + 1}] 是否连接云台 值 {ptz} 不在 0/1 内（通道类型未知），保留原值",
                      ptzf.offset, _rel(ptzf.offset, 1))
        ec.append(ptzf)
        children.append(Field(
            name=f"通道对照[{index + 1}]", raw=chunk, value=None, offset=entry_off,
            note="表4；物理通道号 1B + 逻辑通道号 1B + 通道类型 1B + 是否连接云台 1B，共 4 字节",
            children=ec,
        ))
    return Field(
        name=name, raw=data,
        value=f"音视频通道对照表（音视频通道总数 l={l}，音频通道总数 m={m}，视频通道总数 n={n}，共 {count} 项）",
        offset=base, note="报批稿表3/表4 音视频通道列表设置；3 字节计数头 + 4×(l+m+n) 字节对照表",
        children=children,
    )


def _param_0077(data: bytes, cursor, base: int | None) -> Field:
    name = _PARAM_NAMES[0x0077]
    if len(data) < 1:
        return _param_bad_length(0x0077, data, base, "1 + 21×n 字节（首字节为需单独设置视频参数的通道数量 n）")
    n = data[0]
    expected = 1 + 21 * n
    if len(data) != expected:
        return _param_bad_length(
            0x0077, data, base,
            f"1 + 21×n 字节（本帧 n={n}，应为 {expected} 字节）",
        )
    reader = _ValueReader(data, base)
    children: list[Field] = []
    _, f = reader.u8("需单独设置视频参数的通道数量", note="BYTE；n，后随 n 条各 21 字节的单独通道视频参数（表6）")
    children.append(f)
    for index in range(n):
        chunk, entry_off = reader.take(21)
        er = _ValueReader(chunk, entry_off)
        ec: list[Field] = []

        def add(pair: tuple[int, Field]) -> None:
            ec.append(pair[1])

        _ch, chf = er.u8("逻辑通道号", note="BYTE；表6：见 JT/T XXXX-XXXX 表2（原文未规定 0＝所有通道，不做该推断）")
        ec.append(chf)
        add(_hook_stream_enc(er, cursor, "实时流编码模式"))
        add(_hook_stream_res(er, cursor, "实时流分辨率"))
        add(_hook_keyframe(er, "实时流关键帧间隔"))
        add(_hook_frame_rate(er, "实时流目标帧率"))
        add(_hook_bitrate(er, "实时流目标码率"))
        add(_hook_stream_enc(er, cursor, "存储流编码模式"))
        add(_hook_stream_res(er, cursor, "存储流分辨率"))
        add(_hook_keyframe(er, "存储流关键帧间隔"))
        add(_hook_frame_rate(er, "存储流目标帧率"))
        add(_hook_bitrate(er, "存储流目标码率"))
        add(_hook_osd(er, cursor))
        children.append(Field(
            name=f"单独通道视频参数[{index + 1}]", raw=chunk, value=None, offset=entry_off,
            note="表6；共 21 字节（逻辑通道号、实时流 5 项、存储流 5 项、OSD 2B）",
            children=ec,
        ))
    return Field(
        name=name, raw=data,
        value=f"单独通道视频参数设置（n={n}，共 {n} 项 × 21 字节）",
        offset=base, note="报批稿表5/表6 单独通道视频参数定义；首字节数量 n + n×21 字节列表",
        children=children,
    )


def _param_0079(data: bytes, cursor, base: int | None) -> Field:
    name = _PARAM_NAMES[0x0079]
    if len(data) != 3:
        return _param_bad_length(0x0079, data, base, "3 字节（表7：存储阈值 1B + 持续时间 1B + 起始标记时间 1B）")
    reader = _ValueReader(data, base)
    children: list[Field] = []
    threshold, f = reader.u8(
        "特殊报警录像存储阈值",
        note="BYTE；特殊报警录像占用主存储器存储阈值百分比，单位 %；原文取值 1～99，默认值 20",
    )
    out = _range_out(threshold, 1, 99)
    if out:
        f.note = _join(f.note, out)
    children.append(f)
    duration, f = reader.u8(
        "特殊报警录像持续时间",
        note="BYTE；特殊报警录像的最长持续时间，单位分钟（min），默认值 5",
    )
    children.append(f)
    start, f = reader.u8(
        "特殊报警标识起始时间",
        note="BYTE；特殊报警发生前进行标记的录像时间，单位分钟（min），默认值 1",
    )
    children.append(f)
    return Field(
        name=name, raw=data,
        value=f"特殊报警录像参数（存储阈值 {threshold}%、持续时间 {duration} 分钟、报警前标记起始 {start} 分钟）",
        offset=base, note="报批稿表7 特殊报警录像参数定义；仅参考解释",
        children=children,
    )


def _param_007A(data: bytes, cursor, base: int | None) -> Field:
    name = _PARAM_NAMES[0x007A]
    if len(data) != 4:
        return _param_bad_length(0x007A, data, base, "4 字节（DWORD 位图，与表13 视频报警标志位对应）")
    v = int.from_bytes(data, "big")
    children: list[Field] = []
    active: list[str] = []
    for bit, (label, _handling) in _VIDEO_ALARM_BITS.items():
        setbit = 1 if (v >> bit) & 1 else 0
        if setbit:
            active.append(label)
        children.append(Field(
            name=f"bit{bit} {label}", raw=b"", value=setbit, offset=base,
            note="屏蔽位：1 表示该类视频报警被屏蔽，0 表示不屏蔽（表13 位定义）",
        ))
    reserved = v & ~0x7F
    note = (
        "DWORD 位图；与表13 视频报警标志位定义相对应，相应位为 1 则相应类型的报警被屏蔽；"
        "bit0～bit6 的屏蔽状态见子字段；bit7～bit31 为表13 预留位"
    )
    note = _join(note, "已屏蔽：" + ("、".join(active) if active else "无"))
    if reserved:
        note = _join(note, f"保留位 bit7～bit31 非零：0x{reserved:08X}（保留原值，不解释）")
        _warn(cursor, RESERVED_BIT,
              f"视频相关报警屏蔽字 DWORD 保留位 bit7～bit31 非零：0x{reserved:08X}，保留原值并继续解码",
              base, _rel(base, 4))
    return Field(
        name=name, raw=data, value=f"0x{v:08X}", offset=base,
        note=note, children=children,
    )


def _param_007B(data: bytes, cursor, base: int | None) -> Field:
    name = _PARAM_NAMES[0x007B]
    if len(data) != 2:
        return _param_bad_length(0x007B, data, base, "2 字节（表8：车辆核载人数 1B + 疲劳程度阈值 1B）")
    reader = _ValueReader(data, base)
    children: list[Field] = []
    _, f = reader.u8("车辆核载人数", note="BYTE；客运车辆核定载客人数，视频分析结果超过时产生报警")
    children.append(f)
    _, f = reader.u8("疲劳程度阈值", note="BYTE；视频分析疲劳驾驶报警阈值，超过时产生报警")
    children.append(f)
    return Field(
        name=name, raw=data, value="图像分析报警参数（车辆核载人数、疲劳程度阈值）",
        offset=base, note="报批稿表8 视频分析报警参数定义；仅参考解释",
        children=children,
    )


def _param_007C(data: bytes, cursor, base: int | None) -> Field:
    name = _PARAM_NAMES[0x007C]
    if len(data) != 20:
        return _param_bad_length(
            0x007C, data, base,
            "20 字节（表9：休眠唤醒模式 1B + 唤醒条件类型 1B + 定时唤醒日设置 1B + 日定时唤醒参数列表 17B）",
        )
    reader = _ValueReader(data, base)
    children: list[Field] = []

    # --- 休眠唤醒模式（bit0～bit2；bit3～bit7 未定义） ---
    mode, f = reader.u8("休眠唤醒模式")
    active = [label for bit, label in _SLEEP_MODE_BITS.items() if (mode >> bit) & 1]
    f.note = _join(
        "BYTE；按位设置：0 不设置，1 设置；bit0 条件唤醒；bit1 定时唤醒；bit2 手动唤醒；bit3～bit7 报批稿未定义",
        "当前置位：" + ("、".join(active) if active else "无（未设置任何唤醒模式）"),
    )
    undefined = mode & 0xF8
    if undefined:
        _warn(cursor, RESERVED_BIT,
              f"{name} 休眠唤醒模式 未定义位 bit3～bit7 非零：0x{undefined:02X}（原值 0x{mode:02X}），保留原值并继续解码",
              f.offset, _rel(f.offset, 1))
        f.note = _join(f.note, f"未定义位 bit3～bit7 非零：0x{undefined:02X}（保留原值）")
    children.append(f)

    # --- 唤醒条件类型（bit0～bit2；bit3～bit7 未定义；仅模式 bit0=1 时有效，否则原文要求置 0） ---
    cond, f = reader.u8("唤醒条件类型")
    active = [label for bit, label in _WAKE_COND_BITS.items() if (cond >> bit) & 1]
    note = (
        "BYTE；按位设置：0 不设置，1 设置；bit0 紧急报警；bit1 碰撞侧翻报警；bit2 车辆开门；"
        "bit3～bit7 报批稿未定义；休眠唤醒模式 bit0 为 1（条件唤醒）时此字段有效，否则原文要求置 0"
    )
    note = _join(note, "当前置位：" + ("、".join(active) if active else "无"))
    if not (mode & 0x01):
        if cond == 0:
            note = _join(note, "休眠唤醒模式 bit0=0（未设置条件唤醒），原文要求此字段置 0；实得 0，一致")
        else:
            note = _join(
                note,
                f"休眠唤醒模式 bit0=0（未设置条件唤醒），原文要求此字段置 0；实得 0x{cond:02X}，与“否则置0”的要求不一致，仅提示、不硬拒",
            )
    undefined = cond & 0xF8
    if undefined:
        _warn(cursor, RESERVED_BIT,
              f"{name} 唤醒条件类型 未定义位 bit3～bit7 非零：0x{undefined:02X}（原值 0x{cond:02X}），保留原值并继续解码",
              f.offset, _rel(f.offset, 1))
        note = _join(note, f"未定义位 bit3～bit7 非零：0x{undefined:02X}（保留原值）")
    f.note = note
    children.append(f)

    # --- 定时唤醒日设置（bit0～bit6 周一～周日；bit7 未定义） ---
    days, f = reader.u8("定时唤醒日设置")
    active = [label for bit, label in _WAKE_DAY_BITS.items() if (days >> bit) & 1]
    note = (
        "BYTE；按位设置：0 不设置，1 设置；bit0 周一；bit1 周二；bit2 周三；bit3 周四；"
        "bit4 周五；bit5 周六；bit6 周日；bit7 报批稿未定义"
    )
    note = _join(note, "当前置位：" + ("、".join(active) if active else "无"))
    if days & 0x80:
        _warn(cursor, RESERVED_BIT,
              f"{name} 定时唤醒日设置 未定义位 bit7 非零：0x80（原值 0x{days:02X}），保留原值并继续解码",
              f.offset, _rel(f.offset, 1))
        note = _join(note, "未定义位 bit7 非零：0x80（保留原值）")
    f.note = note
    children.append(f)

    # --- 日定时唤醒参数列表 BYTE[17]（表10） ---
    chunk, group_off = reader.take(17)
    sr = _ValueReader(chunk, group_off)
    sub: list[Field] = []
    enable, ef = sr.u8("定时唤醒启用标志")
    active_slots = [f"时间段{bit + 1}" for bit in range(4) if (enable >> bit) & 1]
    enote = (
        "BYTE；按位设置：0 不设置，1 设置；bit0 时间段1唤醒时间启用；bit1 时间段2唤醒时间启用；"
        "bit2 时间段3唤醒时间启用；bit3 时间段4唤醒时间启用；bit4～bit7 报批稿未定义"
    )
    enote = _join(enote, "当前启用：" + ("、".join(active_slots) if active_slots else "无"))
    undefined = enable & 0xF0
    if undefined:
        _warn(cursor, RESERVED_BIT,
              f"{name} 定时唤醒启用标志 未定义位 bit4～bit7 非零：0x{undefined:02X}（原值 0x{enable:02X}），保留原值并继续解码",
              ef.offset, _rel(ef.offset, 1))
        enote = _join(enote, f"未定义位 bit4～bit7 非零：0x{undefined:02X}（保留原值）")
    ef.note = enote
    sub.append(ef)
    for slot in range(1, 5):
        for phase in ("唤醒时间", "关闭时间"):
            digits, tf = _bcd_reader(
                sr, cursor, 2, f"时间段{slot}{phase}",
                "BCD[2]；HHMM；原文范围 00:00～23:59", fatal=False,
            )
            if all(ch in "0123456789" for ch in digits) and len(digits) == 4:
                hour, minute = int(digits[:2]), int(digits[2:])
                if hour > 23 or minute > 59:
                    tf.note = _join(tf.note, f"实得 {digits} 超出原文范围 00:00～23:59（仅附注，不硬拒）")
            sub.append(tf)
    children.append(Field(
        name="日定时唤醒参数列表", raw=chunk, value=None, offset=group_off,
        note="表10；BYTE[17]：定时唤醒启用标志 1B + 时间段1～4 各（唤醒时间 BCD[2] HHMM + 关闭时间 BCD[2] HHMM）共 16B；原文要求各时间段应不重叠（本工具不做重叠判定，仅展示原值）",
        children=sub,
    ))
    return Field(
        name=name, raw=data,
        value="终端休眠唤醒模式设置（3 字节头 + 17 字节日定时唤醒参数列表）",
        offset=base, note="报批稿表9/表10 终端休眠唤醒模式设置数据格式；仅参考解释",
        children=children,
    )


def decode_extra_parameter(param_id: int, value: bytes, cursor,
                           offset: int | None = None) -> Field | None:
    """0x8103 终端参数扩展 hook（报批稿 5.3.1 表1～表10）。

    仅处理 0x0075/0x0076/0x0077/0x0079/0x007A/0x007B/0x007C（无 0x0078）；
    其余参数 ID 返回 None，由核心参数解码器按通用参数类型/原始字节处理。
    返回单个根 Field：``raw=value``、``offset=offset``（调用方给出 value
    首字节的帧内偏移；None 时子字段 offset 亦为 None），子字段在 children。
    对已识别但长度不自洽的 value 返回仅含 raw/note 的根 Field，不越界、
    不抛异常；未知枚举/未定义位只 warning 并保留原值。不修改 cursor 的
    字段与游标位置，仅向 cursor 追加 warning 诊断。
    """
    if param_id not in _PARAM_NAMES:
        return None
    data = bytes(value)
    base = offset
    if param_id == 0x0075:
        return _param_0075(data, cursor, base)
    if param_id == 0x0076:
        return _param_0076(data, cursor, base)
    if param_id == 0x0077:
        return _param_0077(data, cursor, base)
    if param_id == 0x0079:
        return _param_0079(data, cursor, base)
    if param_id == 0x007A:
        return _param_007A(data, cursor, base)
    if param_id == 0x007B:
        return _param_007B(data, cursor, base)
    if param_id == 0x007C:
        return _param_007C(data, cursor, base)
    return None
