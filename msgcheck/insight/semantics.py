"""Typed semantic presenters for the flagship V0.9.0 message families.

These functions consume unescaped frame bytes and protocol version only.
They never parse the human-readable ``Field.note`` strings.
"""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal, InvalidOperation

from ..diagnostics import SOURCE_ERRATUM
from ..report import FrameResult, spaced_hex
from .model import CandidateBlock, Event, EvidenceRef, Observation

ALARM_NAMES_2019 = [
    "紧急报警", "超速报警", "疲劳驾驶报警", "危险驾驶行为报警",
    "GNSS模块故障", "GNSS天线未接或被剪断", "GNSS天线短路", "终端主电源欠压",
    "终端主电源掉电", "LCD或显示器故障", "TTS模块故障", "摄像头故障",
    "道路运输证IC卡模块故障", "超速预警", "疲劳驾驶预警", "违规行驶报警",
    "胎压预警", "右转盲区异常报警", "当天累计驾驶超时", "超时停车",
    "进出区域", "进出路线", "路段行驶时间不足或过长", "路线偏离报警",
    "VSS故障", "油量异常", "车辆被盗", "车辆非法点火", "车辆非法位移",
    "碰撞侧翻报警", "侧翻预警", None,  # bit31 reserved in 2019
]
ALARM_NAMES_2013 = list(ALARM_NAMES_2019)
for _idx, _name in {3: "危险预警", 29: "碰撞预警", 31: "非法开门报警"}.items():
    ALARM_NAMES_2013[_idx] = _name
for _idx in (15, 16, 17):
    ALARM_NAMES_2013[_idx] = None

PLATFORM_ACK_RESULT = {
    0: "成功/确认", 1: "失败", 2: "消息有误", 3: "不支持", 4: "报警处理确认",
}
TERMINAL_ACK_RESULT = {
    0: "成功/确认", 1: "失败", 2: "消息有误", 3: "不支持",
}


def _dec(raw: int) -> Decimal:
    return Decimal(raw)


def _fmt_decimal(value: Decimal, places: int) -> str:
    return f"{value:.{places}f}"


def _obs(event: Event, path: str, label: str, display: str, *, raw_value=None,
         raw_hex="", value=None, unit="", value_type="text",
         qualifier="按定义解码", authority="core", certainty="confirmed",
         prominent=False, group="readings", refs=None, extra=None) -> Observation:
    oid = f"{event.id}:obs:{len(event.observations)}"
    o = Observation(
        id=oid, event_id=event.id, path=path, label=label, display=display,
        raw_value=raw_value, raw_hex=raw_hex, value=value, unit=unit,
        value_type=value_type, qualifier=qualifier, authority=authority,
        certainty=certainty, prominent=prominent, group=group,
        refs=list(refs or []), extra=dict(extra or {}),
    )
    event.observations.append(o)
    return o


def _field_ref(frame: FrameResult, offset: int, length: int) -> EvidenceRef:
    return EvidenceRef("field", f"frame:{frame.metadata.get('report_index', 0)}:decoded:{offset}:{offset + length}",
                       f"解码后帧内 @0x{offset:04X}，{length}字节")


def _raw_ref(frame: FrameResult, start: int, end: int) -> EvidenceRef:
    # Translate decoded byte offsets back to on-wire frame offsets.  For an
    # escaped frame these differ; never pretend they are the same index.
    from ..framing.jt808 import unescape
    wire_start, wire_end = start, end
    if frame.protocol == "jt808" and frame.raw[:1] == b"\x7e":
        _decoded, wire_map, err = unescape(frame.raw[1:-1])
        if err is None and end > start and end - 1 < len(wire_map):
            wire_start = wire_map[start]
            wire_end = wire_map[end - 1] + 1
    return EvidenceRef("raw_span", f"frame:{frame.metadata.get('report_index', 0)}:wire:{wire_start}:{wire_end}",
                       f"原始线上帧内字节 [{wire_start},{wire_end})")


def _bcd_time(raw: bytes):
    """Return (YYYY-MM-DD HH:MM:SS, None) or (None, reason)."""
    digits = raw.hex()
    if len(raw) != 6 or any(c not in "0123456789" for c in digits):
        return None, "非十进制BCD半字节"
    yy, mm, dd, hh, mi, ss = (int(digits[i:i + 2]) for i in range(0, 12, 2))
    try:
        value = datetime(2000 + yy, mm, dd, hh, mi, ss)
    except ValueError as exc:
        return None, f"日历字段不合法（{exc}）"
    return value.strftime("%Y-%m-%d %H:%M:%S"), "YY按20YY约定；GMT+8；未校验设备时钟准确性"


def _tlv_refs(frame, body_offset, length):
    return [_field_ref(frame, body_offset, length), _raw_ref(frame, length, length)]


def _decode_tlv_bytes(tag: int, value: bytes):
    if tag == 0x14 and len(value) == 4:
        v = int.from_bytes(value, "big")
        names = ["视频信号丢失报警", "视频信号遮挡报警", "存储单元故障报警",
                 "其他视频设备故障报警", "客车超员报警", "异常驾驶行为报警",
                 "特殊报警录像达到存储阈值"]
        set_names = [n for i, n in enumerate(names) if (v >> i) & 1]
        if v == 0:
            display = "参考：0x14 视频相关报警定义位（bit0–6）均未置位"
        else:
            display = "参考：视频相关报警已置位 " + "、".join(set_names)
        return {
            "display": display, "raw_value": v, "value_type": "bitset",
            "group": "reference", "set_members": set_names,
            "label": "视频相关报警（参考）", "path": "reference.1078.tlv14",
            "extra": {"reference_profile": "jt1078-signal", "tag": "0x14"},
        }
    if tag == 0x15 and len(value) == 4:
        v = int.from_bytes(value, "big")
        channels = [i + 1 for i in range(32) if (v >> i) & 1]
        display = ("参考：0x15 未标记任何逻辑通道视频信号丢失" if not channels
                   else "参考：0x15 标记视频信号丢失通道 " + "、".join(map(str, channels)))
        return {"display": display, "raw_value": v, "value_type": "bitset",
                "group": "reference", "set_members": channels,
                "label": "视频信号丢失通道（参考）", "path": "reference.1078.tlv15",
                "extra": {"reference_profile": "jt1078-signal", "tag": "0x15"}}
    if tag == 0x17 and len(value) == 2:
        v = int.from_bytes(value, "big")
        members = []
        for i in range(12):
            if (v >> i) & 1:
                members.append(f"主存储器{i + 1}")
        for i in range(4):
            if (v >> (12 + i)) & 1:
                members.append(f"灾备存储器{i + 1}")
        display = ("参考：0x17 未标记任何主/灾备存储器故障" if not members
                   else "参考：0x17 标记存储器故障 " + "、".join(members))
        return {"display": display, "raw_value": v, "value_type": "bitset",
                "group": "reference", "set_members": members,
                "label": "存储器故障状态（参考）", "path": "reference.1078.tlv17",
                "extra": {"reference_profile": "jt1078-signal", "tag": "0x17"}}
    return None


def decode_position(event: Event, frame: FrameResult, *, profile: str = "core"):
    """Populate position observations and candidate overlays in place."""
    hlen = frame.metadata.get("header_len", 0)
    blen = frame.metadata.get("declared_body_length", 0)
    if len(frame.decoded) < hlen + blen:
        event.gaps.append("位置汇报基本体不完整，仅保留原始字节")
        event.data["incomplete_basic"] = True
        return []
    body = frame.decoded[hlen:hlen + blen]
    version = "2019" if frame.metadata.get("schema_version") == "2019" else "2013"
    if len(body) < 28:
        event.gaps.append(f"位置基本信息需28字节，实际{len(body)}字节")
        event.data["incomplete_basic"] = True
        return []
    alarm = int.from_bytes(body[0:4], "big")
    status = int.from_bytes(body[4:8], "big")
    lat_raw = int.from_bytes(body[8:12], "big")
    lon_raw = int.from_bytes(body[12:16], "big")
    alt_raw = int.from_bytes(body[16:18], "big")
    speed_raw = int.from_bytes(body[18:20], "big")
    direction_raw = int.from_bytes(body[20:22], "big")
    time_raw = body[22:28]

    def rawref(off, ln):
        return [_field_ref(frame, hlen + off, ln), _raw_ref(frame, hlen + off, hlen + off + ln)]

    # Alarm bits are a true set: only members actually set are listed.
    names = ALARM_NAMES_2019 if version == "2019" else ALARM_NAMES_2013
    defined = [i for i, n in enumerate(names) if n is not None]
    active = [names[i] for i in defined if (alarm >> i) & 1]
    reserved_active = [i for i in range(32) if names[i] is None and (alarm >> i) & 1]
    _obs(event, "alarm.active", "已置位报警位", "无" if not active else "、".join(active),
         raw_value=alarm, raw_hex=spaced_hex(body[0:4]), value=active,
         value_type="bitset", qualifier="按定义解码（仅已置位的定义位）",
         prominent=True, group="alarm", refs=rawref(0, 4),
         extra={"defined_members": active, "basis": f"表25/{version}报警标志"})
    if reserved_active:
        _obs(event, "alarm.reserved_set", "报警字保留位非零",
             "保留位 " + "、".join(f"bit{i}" for i in reserved_active) + "（不赋义）",
             raw_value=alarm, raw_hex=spaced_hex(body[0:4]), value=reserved_active,
             value_type="bitset", qualifier="原值保留", prominent=False, group="alarm",
             refs=rawref(0, 4))
    elif version == "2019":
        # Reserved bit31 is documented; show as an observation rather than alarm.
        pass
    event.data["alarm_active"] = active
    event.data["alarm_reserved"] = reserved_active

    # Status is a mixed record: booleans and enums including meaningful zeroes.
    def bit(i):
        return bool((status >> i) & 1)

    def add_state(path, label, display, bitno=None, value=None, rawmask=None,
                  prominent=False):
        _obs(event, path, label, display, raw_value=rawmask if rawmask is not None
             else (int(bit(bitno)) if bitno is not None else None),
             raw_hex=spaced_hex(body[4:8]), value=value, value_type="state",
             qualifier="按定义解码（状态读数，0也为有效值）",
             prominent=prominent, group="state", refs=rawref(4, 4),
             extra={"bit": bitno, "basis": f"表24/{version}状态"})

    add_state("state.acc", "ACC", "ACC 开" if bit(0) else "ACC 关", 0, bit(0), prominent=True)
    add_state("state.positioned", "定位", "已定位" if bit(1) else "未定位", 1, bit(1), prominent=True)
    add_state("state.south", "南北纬", "南纬" if bit(2) else "北纬", 2, bit(2))
    add_state("state.west", "东西经", "西经" if bit(3) else "东经", 3, bit(3))
    add_state("state.operation", "运营状态", "停运状态" if bit(4) else "运营状态", 4, bit(4),
              prominent=bit(4))
    encrypted = bit(5)
    add_state("state.encrypted", "经纬度加密", "已加密（仅原始值）" if encrypted else "未加密",
              5, encrypted, prominent=encrypted)
    if version == "2019":
        add_state("state.front_warning", "前撞预警", "前撞预警 已置位" if bit(6) else "前撞预警 未置位",
                  6, bit(6), prominent=bit(6))
        add_state("state.lane_warning", "车道偏移预警", "车道偏移预警 已置位" if bit(7) else "车道偏移预警 未置位",
                  7, bit(7), prominent=bit(7))
    load_code = (status >> 8) & 0x3
    load_label = {0: "空车", 1: "半载", 2: "保留编码（10，不推断）", 3: "满载"}[load_code]
    _obs(event, "state.load", "载重状态", load_label,
         raw_value=load_code, raw_hex=f"{load_code:02b}", value=load_code,
         value_type="enum", qualifier="按定义解码（状态读数）",
         prominent=True, group="state", refs=rawref(4, 4),
         extra={"bits": "bit8–9", "reported_state": True})
    add_state("state.oil", "油路", "油路断开" if bit(10) else "油路正常", 10, bit(10),
              prominent=bit(10))
    add_state("state.circuit", "电路", "电路断开" if bit(11) else "电路正常", 11, bit(11),
              prominent=bit(11))
    add_state("state.locked", "车门锁", "车门加锁" if bit(12) else "车门解锁", 12, bit(12),
              prominent=bit(12))
    gate_open = False
    for i, name in zip(range(13, 18), ["门1（前门）", "门2（中门）", "门3（后门）",
                                       "门4（驾驶席门）", "门5（自定义）"]):
        gate_open = gate_open or bit(i)
        add_state(f"state.door{i - 12}", name, f"{name} 开" if bit(i) else f"{name} 关",
                  i, bit(i), prominent=bit(i))
    sys_used = [name for i, name in ((18, "GPS"), (19, "北斗"), (20, "GLONASS"), (21, "Galileo"))
                if bit(i)]
    for i, key, name in ((18, "gps", "GPS"), (19, "beidou", "北斗"),
                         (20, "glonass", "GLONASS"), (21, "galileo", "Galileo")):
        add_state(f"state.use_{key}", f"使用{name}", f"使用{name}卫星定位" if bit(i)
                  else f"未使用{name}卫星定位", i, bit(i), prominent=(i == 19 and bit(i)))
    if version == "2019":
        add_state("state.motion", "车辆行驶状态",
                  "车辆行驶状态：行驶" if bit(22) else "车辆行驶状态：停止",
                  22, bit(22), prominent=True)
        reserved_status = [i for i in range(23, 32) if bit(i)]
        defined_status_max = 22
    else:
        reserved_status = [i for i in range(6, 8)] + [i for i in range(22, 32) if bit(i)]
        reserved_status = [i for i in reserved_status if bit(i)]
        defined_status_max = 21
    event.data["status_reserved_set"] = reserved_status
    event.data["encrypted"] = encrypted
    event.data["sys_used"] = sys_used
    event.data["motion_stopped"] = version == "2019" and not bit(22)
    event.data["motion_state_comparable"] = version == "2019"

    # Position / motion engineering quantities.
    lat = _dec(lat_raw) / Decimal(1_000_000)
    lon = _dec(lon_raw) / Decimal(1_000_000)
    if encrypted:
        _obs(event, "position.latitude", "纬度", "已加密，仅保留原始值",
             raw_value=lat_raw, raw_hex=spaced_hex(body[8:12]), value=lat_raw,
             value_type="bytes", qualifier="原值保留", prominent=True, refs=rawref(8, 4))
        _obs(event, "position.longitude", "经度", "已加密，仅保留原始值",
             raw_value=lon_raw, raw_hex=spaced_hex(body[12:16]), value=lon_raw,
             value_type="bytes", qualifier="原值保留", prominent=True, refs=rawref(12, 4))
    else:
        lat_text = _fmt_decimal(lat, 6)
        lon_text = _fmt_decimal(lon, 6)
        lat_hemi = "南纬" if bit(2) else "北纬"
        lon_hemi = "西经" if bit(3) else "东经"
        _obs(event, "position.latitude", "纬度", f"{lat_hemi} {lat_text}°",
             raw_value=lat_raw, raw_hex=spaced_hex(body[8:12]), value=lat_text,
             unit="度", value_type="quantity", qualifier="按定义换算（×10⁻⁶ 度；半球取状态位）",
             prominent=True, refs=rawref(8, 4), extra={"decimal_degrees": lat_text,
                                                       "hemisphere": lat_hemi, "raw_u32": lat_raw})
        _obs(event, "position.longitude", "经度", f"{lon_hemi} {lon_text}°",
             raw_value=lon_raw, raw_hex=spaced_hex(body[12:16]), value=lon_text,
             unit="度", value_type="quantity", qualifier="按定义换算（×10⁻⁶ 度；半球取状态位）",
             prominent=True, refs=rawref(12, 4), extra={"decimal_degrees": lon_text,
                                                       "hemisphere": lon_hemi, "raw_u32": lon_raw})
        event.data["lat_u32"] = lat_raw
        event.data["lon_u32"] = lon_raw
    _obs(event, "position.altitude", "高程", f"{alt_raw} m", raw_value=alt_raw,
         raw_hex=spaced_hex(body[16:18]), value=alt_raw, unit="m", value_type="quantity",
         qualifier="按定义解码", prominent=True, refs=rawref(16, 2))
    speed = _dec(speed_raw) / Decimal(10)
    speed_text = _fmt_decimal(speed, 1)
    _obs(event, "motion.speed", "速度", f"{speed_text} km/h", raw_value=speed_raw,
         raw_hex=spaced_hex(body[18:20]), value=speed_text, unit="km/h",
         value_type="quantity", qualifier="按定义换算（原始值÷10）", prominent=True,
         refs=rawref(18, 2), extra={"scale": "0.1", "raw_u16": speed_raw})
    _obs(event, "motion.direction", "方向", f"{direction_raw}°", raw_value=direction_raw,
         raw_hex=spaced_hex(body[20:22]), value=direction_raw, unit="度",
         value_type="quantity", qualifier="按定义解码（正北0°，顺时针；原值未取模）",
         prominent=True, refs=rawref(20, 2),
         extra={"out_of_range": direction_raw > 359})
    formatted, t_note = _bcd_time(time_raw)
    if formatted:
        _obs(event, "position.time", "上报时间", formatted, raw_value=time_raw.hex().upper(),
             raw_hex=spaced_hex(time_raw), value=formatted, value_type="datetime",
             qualifier=t_note, prominent=True, refs=rawref(22, 6),
             extra={"raw_bcd": time_raw.hex().upper(), "timezone_basis": "GMT+8（标准领域字段）"})
        event.data["report_time"] = formatted
    else:
        _obs(event, "position.time", "上报时间", f"不可解析：{t_note}",
             raw_value=time_raw.hex().upper(), raw_hex=spaced_hex(time_raw), value=None,
             value_type="datetime", qualifier="待确认；原始字节日", prominent=True,
             refs=rawref(22, 6))
        event.data["report_time"] = None
        event.gaps.append(f"上报时间{t_note}")

    # Additional information TLVs.
    pos = 28
    exts = []
    candidates: list[CandidateBlock] = []
    reference_obs: list[Observation] = []
    while pos < len(body):
        if pos + 2 > len(body):
            event.gaps.append(f"附加项在体偏移 {pos} 处缺少完整TLV头")
            exts.append({"tag": None, "length": None, "value_hex": spaced_hex(body[pos:]),
                         "kind": "malformed", "offset": hlen + pos, "span": len(body) - pos})
            break
        tag, ln = body[pos], body[pos + 1]
        value = body[pos + 2:pos + 2 + ln]
        actual_avail = len(value)
        off = hlen + pos
        span = 2 + ln
        if actual_avail != ln:
            event.gaps.append(f"附加项 0x{tag:02X} 声明长度{ln}，实际只有{actual_avail}字节")
            exts.append({"tag": tag, "length": ln, "actual": actual_avail,
                         "value_hex": spaced_hex(value), "raw_hex": spaced_hex(body[pos:]),
                         "kind": "truncated", "offset": off, "span": len(body) - pos})
            break
        raw_full = body[pos:pos + span]
        refs = [_field_ref(frame, off, span), _raw_ref(frame, off + 1, off + span + 1)]
        if tag == 0x01 and ln == 4:
            rv = int.from_bytes(value, "big")
            km = _fmt_decimal(_dec(rv) / Decimal(10), 1)
            _obs(event, "extra.mileage", "里程", f"{km} km", raw_value=rv,
                 raw_hex=spaced_hex(value), value=km, unit="km", value_type="quantity",
                 qualifier="按定义换算（原始值÷10）", refs=refs, group="extensions",
                 extra={"tag": "0x01", "tlv_hex": spaced_hex(raw_full)})
            exts.append({"tag": tag, "length": ln, "kind": "known", "offset": off, "span": span})
        elif tag == 0x03 and ln == 2:
            rv = int.from_bytes(value, "big")
            kmh = _fmt_decimal(_dec(rv) / Decimal(10), 1)
            _obs(event, "extra.recorded_speed", "行驶记录速度", f"{kmh} km/h",
                 raw_value=rv, raw_hex=spaced_hex(value), value=kmh, unit="km/h",
                 value_type="quantity", qualifier="按定义换算（原始值÷10；独立来源字段）",
                 refs=refs, group="extensions", extra={"tag": "0x03"})
            exts.append({"tag": tag, "length": ln, "kind": "known", "offset": off, "span": span})
        elif tag in (0x25, 0x2A) and ln == 4 or tag == 0x2A and ln == 2:
            rv = int.from_bytes(value, "big")
            label = "扩展车辆信号状态位" if tag == 0x25 else "IO状态位"
            display = f"{label}：定义状态位均未置位" if rv == 0 else f"{label}：原始位图 0x{rv:X}"
            _obs(event, f"extra.{tag:02x}", label, display, raw_value=rv,
                 raw_hex=spaced_hex(value), value=rv, value_type="bitset",
                 qualifier="按定义置位集合" if rv == 0 else "原值保留（未逐位解释）",
                 refs=refs, group="extensions", extra={"tag": f"0x{tag:02X}"})
            exts.append({"tag": tag, "length": ln, "kind": "known", "offset": off, "span": span})
        elif tag == 0x30 and ln == 1:
            rv = value[0]
            _obs(event, "network.signal_raw", "无线信号强度", f"原始值 {rv}（无换算单位）",
                 raw_value=rv, raw_hex=spaced_hex(value), value=rv, value_type="quantity",
                 qualifier="按定义原值（标准未给单位/换算）", prominent=True,
                 refs=refs, group="extensions", extra={"tag": "0x30"})
            exts.append({"tag": tag, "length": ln, "kind": "known", "offset": off, "span": span})
        elif tag == 0x31 and ln == 1:
            rv = value[0]
            _obs(event, "gnss.satellites", "GNSS定位卫星数", f"{rv} 颗", raw_value=rv,
                 raw_hex=spaced_hex(value), value=rv, unit="颗", value_type="quantity",
                 qualifier="GNSS总数原值；不区分星座、不推断精度", prominent=True,
                 refs=refs, group="extensions", extra={"tag": "0x31"})
            exts.append({"tag": tag, "length": ln, "kind": "known", "offset": off, "span": span})
        elif tag in (0x02, 0x04) and ln in (2,):
            rv = int.from_bytes(value, "big")
            label = "油量" if tag == 0x02 else "人工确认报警ID"
            _obs(event, f"extra.{tag:02x}", label, f"原始值 {rv}",
                 raw_value=rv, raw_hex=spaced_hex(value), value=rv,
                 value_type="quantity", qualifier="原值保留", refs=refs, group="extensions",
                 extra={"tag": f"0x{tag:02X}"})
            exts.append({"tag": tag, "length": ln, "kind": "known", "offset": off, "span": span})
        elif tag in (0x11, 0x12, 0x13, 0x2B, 0x05, 0x06) and tag not in (0x2B,) or tag == 0x2B and ln == 4:
            # Decoded by the structural layer; semantic V0.9 keeps it raw unless
            # it has a dedicated presenter above.
            exts.append({"tag": tag, "length": ln, "kind": "known_unmodeled",
                         "value_hex": spaced_hex(value), "offset": off, "span": span})
        elif 0xE1 <= tag <= 0xFF:
            exts.append({"tag": tag, "length": ln, "kind": "vendor",
                         "value_hex": spaced_hex(value), "raw_hex": spaced_hex(raw_full),
                         "offset": off, "span": span})
        elif tag in (0x14, 0x15, 0x16, 0x17, 0x18) and 0x14 in (tag,) or tag in (0x14, 0x15, 0x16, 0x17, 0x18) and 14 <= tag <= 24:
            exts.append({"tag": tag, "length": ln, "kind": "core_reserved",
                         "value_hex": spaced_hex(value), "raw_hex": spaced_hex(raw_full),
                         "offset": off, "span": span})
        elif tag == 0xE0:
            exts.append({"tag": tag, "length": ln, "kind": "vendor_extension_length",
                         "value_hex": spaced_hex(value), "offset": off, "span": span})
        else:
            # Other defined TLVs not covered by the flagship presentation.
            defined = {0x01, 0x02, 0x03, 0x04, 0x11, 0x12, 0x13, 0x25, 0x2A,
                       0x2B, 0x30, 0x31, 0xE0} | ({0x05, 0x06} if version == "2019" else set())
            kind = "known_unmodeled" if tag in defined else (
                "core_reserved" if tag in range(0x05, 0x11) or tag in range(0x14, 0x25) else "unknown")
            exts.append({"tag": tag, "length": ln, "kind": kind,
                         "value_hex": spaced_hex(value), "offset": off, "span": span})
        pos += span
    event.data["extensions"] = exts

    # Candidate overlay: only known draft tags with matching wire lengths.
    blocks = []
    for ext in exts:
        if ext["kind"] != "core_reserved":
            continue
        target = _decode_tlv_bytes(ext["tag"], bytes.fromhex(ext["value_hex"]))
        if target is not None:
            blocks.append((ext, target))
    if blocks:
        cid = f"cand:{event.id}:jt1078-signal"
        block = CandidateBlock(
            id=cid, event_id=event.id, profile="jt1078-signal",
            label="1078 报批稿参考解释（候选）",
            status="selected_reference" if profile == "jt1078-signal" else "candidate",
            boundary="报批稿参考语义，不是2019标准定义；仅为本帧位图快照，不证明历史无报警、设备健康或正式1078符合性。",
        )
        for ext, target in blocks:
            tag = ext["tag"]
            value = bytes.fromhex(ext["value_hex"])
            refs = [_field_ref(frame, ext["offset"], ext["span"]),
                    _raw_ref(frame, ext["offset"] + 1, ext["offset"] + ext["span"] + 1)]
            co = Observation(
                id=f"{cid}:obs:{len(block.observations)}", event_id=event.id,
                path=target["path"], label=target["label"], display=target["display"],
                raw_value=target["raw_value"], raw_hex=spaced_hex(value),
                value=target.get("set_members", target["raw_value"]),
                value_type=target["value_type"], qualifier="参考语义（报批稿，候选）",
                authority="reference", certainty="candidate",
                prominent=True, group="reference", refs=refs,
                extra={**target["extra"], "source_tlv_offset": ext["offset"],
                       "source_tlv_length": ext["length"]},
            )
            block.observations.append(co)
        candidates.append(block)
        event.candidate_ids.append(cid)
    return candidates


def decode_general_ack(event: Event, frame: FrameResult):
    """Decode 0x8001 platform / 0x0001 terminal common acknowledgment."""
    hlen = frame.metadata.get("header_len", 0)
    blen = frame.metadata.get("declared_body_length", 0)
    body = frame.decoded[hlen:hlen + blen]
    if len(body) != 5:
        event.gaps.append(f"通用应答体应为5字节，实际{len(body)}字节")
        return

    def refs(off, ln):
        return [_field_ref(frame, hlen + off, ln), _raw_ref(frame, hlen + off, hlen + off + ln)]

    ack_serial = int.from_bytes(body[0:2], "big")
    ack_id = int.from_bytes(body[2:4], "big")
    result = body[4]
    is_platform = event.message_id == 0x8001
    table = PLATFORM_ACK_RESULT if is_platform else TERMINAL_ACK_RESULT
    known = result in table
    label = table.get(result, "未定义结果")
    _obs(event, "ack.serial", "应答流水号", str(ack_serial), raw_value=ack_serial,
         raw_hex=spaced_hex(body[0:2]), value=ack_serial, value_type="identifier",
         qualifier="按定义解码（指向被应答消息的消息流水号）", prominent=True,
         refs=refs(0, 2))
    _obs(event, "ack.message_id", "应答ID", f"0x{ack_id:04X}", raw_value=ack_id,
         raw_hex=spaced_hex(body[2:4]), value=f"0x{ack_id:04X}", value_type="identifier",
         qualifier="按定义解码（指向被应答消息的ID）", prominent=True, refs=refs(2, 2))
    _obs(event, "ack.result", "结果", f"{result}（{label}）", raw_value=result,
         raw_hex=spaced_hex(body[4:5]), value=result, value_type="enum",
         qualifier="按定义解码" if known else "原值保留（未定义结果，不推断成功/失败）",
         certainty="confirmed" if known else "indeterminate",
         prominent=True, refs=refs(4, 1),
         extra={"result_code": result, "result_label": label if known else None,
                "known": known, "is_platform_ack": is_platform})
    event.data["ack"] = {"serial": ack_serial, "response_id": ack_id,
                         "response_id_hex": f"0x{ack_id:04X}", "result": result,
                         "result_label": label if known else None, "known": known,
                         "platform": is_platform}
