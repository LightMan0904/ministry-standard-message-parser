"""JT/T 808 终端管理、注册鉴权、查询/升级与时间类消息体解码。

仅覆盖本模块负责的消息 ID；2013 参考版与 2019 版分别登记。原文存在
未消除冲突的字段不猜测边界，争议起点及之后仅保留原始字节并标
PENDING_STANDARD_CONFIRMATION，消息体判为 partial。
"""
from __future__ import annotations

from ...diagnostics import (
    BODY_TRUNCATED, PENDING_CONFIRMATION, SOURCE_ERRATUM, UNKNOWN_ENUM,
)
from ...readers import BodyCursor, BodyError
from ...report import BodyResult, spaced_hex
from ._base import Schema, schema


# ---------------------------------------------------------------- helpers
def _display_fixed(raw: bytes) -> str:
    """固定字节字段的可读展示；原始字节始终保留在 Field.raw。"""
    trimmed = raw.strip(b"\x00")
    if not trimmed:
        return ""
    if all(0x20 <= b <= 0x7E for b in trimmed):
        return trimmed.decode("ascii")
    return spaced_hex(raw)


def _fixed_bytes(r: BodyCursor, n: int, name: str, note: str) -> bytes:
    chunk = r.raw(
        n, name,
        note=note + "；固定字节字段，原始字节保留，value 为可读 ASCII（不可打印时为十六进制）",
    )
    last = r.last()
    if last is not None:
        last.value = _display_fixed(chunk)
    return chunk


def _rest_string(r: BodyCursor, name: str, note: str, *, required: bool) -> str:
    if required and r.remaining == 0:
        raise BodyError(
            BODY_TRUNCATED,
            f"{name} 为必需 STRING，至少需要 1 字节，仅剩 0 字节",
            r.offset, 0,
        )
    return r.remaining_string(name, note=note)


def _labels_text(labels: dict) -> str:
    return "；".join(f"{key}：{value}" for key, value in labels.items())


def _warn_unknown(r: BodyCursor, name: str, value: int, labels: dict) -> None:
    last = r.last()
    start = last.offset if last is not None else r.offset
    end = start + last.length if last is not None and last.length else None
    r.warn(
        UNKNOWN_ENUM,
        f"{name} 值 {value} 不在已知枚举 {sorted(labels)} 中，保留原值并继续解码",
        start, end,
    )


def _empty(r: BodyCursor) -> BodyResult:
    """空消息体；若有多余字节由 r.full() 作为未归属尾部 raw 并判 partial。"""
    return r.full()


# ------------------------------------------------- 通用应答 / 心跳 / 注销
_ACK_TERMINAL_RESULTS = {
    0: "成功/确认", 1: "失败", 2: "消息有误", 3: "不支持",
}
_ACK_PLATFORM_RESULTS = {
    0: "成功/确认", 1: "失败", 2: "消息有误", 3: "不支持", 4: "报警处理确认",
}


def _decode_general_ack(r: BodyCursor, *, platform: bool) -> BodyResult:
    if platform:
        r.u16("应答流水号", note="WORD；对应的终端消息的流水号")
        r.u16("应答ID", note="WORD；对应的终端消息的ID")
        labels = _ACK_PLATFORM_RESULTS
    else:
        r.u16("应答流水号", note="WORD；对应的平台消息的流水号")
        r.u16("应答ID", note="WORD；对应的平台消息的ID")
        labels = _ACK_TERMINAL_RESULTS
    value = r.u8("结果", note="BYTE；" + _labels_text(labels))
    if value not in labels:
        _warn_unknown(r, "结果", value, labels)
    return r.full()


@schema("2013", 0x0001, "终端通用应答")
def terminal_general_ack_2013(r: BodyCursor) -> BodyResult:
    return _decode_general_ack(r, platform=False)


@schema("2019", 0x0001, "终端通用应答")
def terminal_general_ack_2019(r: BodyCursor) -> BodyResult:
    return _decode_general_ack(r, platform=False)


@schema("2013", 0x8001, "平台通用应答")
def platform_general_ack_2013(r: BodyCursor) -> BodyResult:
    return _decode_general_ack(r, platform=True)


@schema("2019", 0x8001, "平台通用应答")
def platform_general_ack_2019(r: BodyCursor) -> BodyResult:
    return _decode_general_ack(r, platform=True)


@schema("2013", 0x0002, "终端心跳")
def terminal_heartbeat_2013(r: BodyCursor) -> BodyResult:
    return _empty(r)


@schema("2019", 0x0002, "终端心跳")
def terminal_heartbeat_2019(r: BodyCursor) -> BodyResult:
    return _empty(r)


@schema("2013", 0x0003, "终端注销")
def terminal_logout_2013(r: BodyCursor) -> BodyResult:
    return _empty(r)


@schema("2019", 0x0003, "终端注销")
def terminal_logout_2019(r: BodyCursor) -> BodyResult:
    return _empty(r)


# --------------------------------------------------------- 终端注册应答
_REGISTER_ACK_RESULTS = {
    0: "成功", 1: "车辆已被注册", 2: "数据库中无该车辆",
    3: "终端已被注册", 4: "数据库中无该终端",
}


def _decode_register_ack(r: BodyCursor) -> BodyResult:
    r.u16("应答流水号", note="WORD；对应的终端注册消息的流水号")
    result = r.u8("结果", note="BYTE；" + _labels_text(_REGISTER_ACK_RESULTS))
    if result not in _REGISTER_ACK_RESULTS:
        _warn_unknown(r, "结果", result, _REGISTER_ACK_RESULTS)
    elif result == 0:
        _rest_string(
            r, "鉴权码",
            "仅结果为成功（0）时存在；GBK STRING 占余下全部字节，至少 1 字节",
            required=True,
        )
    # 非成功结果（含未知结果）不把余下字节解释为鉴权码；
    # 若仍有字节，由 r.full() 作为未归属尾部 raw 并判 partial。
    return r.full()


@schema("2013", 0x8100, "终端注册应答")
def terminal_register_ack_2013(r: BodyCursor) -> BodyResult:
    return _decode_register_ack(r)


@schema("2019", 0x8100, "终端注册应答")
def terminal_register_ack_2019(r: BodyCursor) -> BodyResult:
    return _decode_register_ack(r)


# ---------------------------------------------- 查询终端参数 / 查询指定参数
@schema("2013", 0x8104, "查询终端参数")
def query_terminal_params_2013(r: BodyCursor) -> BodyResult:
    return _empty(r)


@schema("2019", 0x8104, "查询终端参数")
def query_terminal_params_2019(r: BodyCursor) -> BodyResult:
    return _empty(r)


def _decode_query_specified_params(r: BodyCursor) -> BodyResult:
    n = r.u8("参数总数", note="BYTE；n，后随 n 个 DWORD 参数 ID")
    chunk = r.raw(
        4 * n, "参数ID列表",
        note=f"BYTE[{4 * n}]；按参数顺序排列的 {n} 个 DWORD 参数 ID（大端）",
    )
    last = r.last()
    if last is not None:
        last.value = [
            f"0x{int.from_bytes(chunk[i:i + 4], 'big'):08X}"
            for i in range(0, len(chunk), 4)
        ]
    return r.full()


@schema("2013", 0x8106, "查询指定终端参数")
def query_specified_params_2013(r: BodyCursor) -> BodyResult:
    return _decode_query_specified_params(r)


@schema("2019", 0x8106, "查询指定终端参数")
def query_specified_params_2019(r: BodyCursor) -> BodyResult:
    return _decode_query_specified_params(r)


# --------------------------------------------------------------- 查询终端属性
@schema("2013", 0x8107, "查询终端属性")
def query_terminal_attrs_2013(r: BodyCursor) -> BodyResult:
    return _empty(r)


@schema("2019", 0x8107, "查询终端属性")
def query_terminal_attrs_2019(r: BodyCursor) -> BodyResult:
    return _empty(r)


# --------------------------------------------------------------- 升级类
_UPGRADE_TYPES = {
    0: "终端", 12: "道路运输证IC卡读卡器", 52: "北斗卫星定位模块",
}
_UPGRADE_RESULTS = {0: "成功", 1: "失败", 2: "取消"}


def _decode_upgrade_package(r: BodyCursor) -> BodyResult:
    upgrade_type = r.u8(
        "升级类型",
        note="BYTE；0：终端；12：道路运输证IC卡读卡器；52：北斗卫星定位模块（2019 表述为卫星定位模块）",
    )
    if upgrade_type not in _UPGRADE_TYPES:
        _warn_unknown(r, "升级类型", upgrade_type, _UPGRADE_TYPES)
    _fixed_bytes(r, 5, "制造商ID", "BYTE[5] 制造商编号")
    n = r.u8("版本号长度", note="BYTE；n，版本号字节数")
    r.string(n, "版本号", note=f"STRING，长度 n={n} 字节，按 GBK 解码")
    pkg_len = r.u32("升级数据包长度", note="DWORD；单位 BYTE，声明升级数据包字节数")
    r.raw(
        pkg_len, "升级数据包",
        note=f"原始升级数据；声明 {pkg_len} 字节，剩余不足由截断错误报告，不推测内容",
    )
    return r.full()


@schema("2013", 0x8108, "下发终端升级包")
def terminal_upgrade_package_2013(r: BodyCursor) -> BodyResult:
    return _decode_upgrade_package(r)


@schema("2019", 0x8108, "下发终端升级包")
def terminal_upgrade_package_2019(r: BodyCursor) -> BodyResult:
    return _decode_upgrade_package(r)


def _decode_upgrade_result(r: BodyCursor) -> BodyResult:
    upgrade_type = r.u8(
        "升级类型",
        note="BYTE；0：终端；12：道路运输证IC卡读卡器；52：北斗卫星定位模块（2019 表述为卫星定位模块）",
    )
    if upgrade_type not in _UPGRADE_TYPES:
        _warn_unknown(r, "升级类型", upgrade_type, _UPGRADE_TYPES)
    result = r.u8("升级结果", note="BYTE；" + _labels_text(_UPGRADE_RESULTS))
    if result not in _UPGRADE_RESULTS:
        _warn_unknown(r, "升级结果", result, _UPGRADE_RESULTS)
    return r.full()


@schema("2013", 0x0108, "终端升级结果通知")
def terminal_upgrade_result_2013(r: BodyCursor) -> BodyResult:
    return _decode_upgrade_result(r)


@schema("2019", 0x0108, "终端升级结果通知")
def terminal_upgrade_result_2019(r: BodyCursor) -> BodyResult:
    return _decode_upgrade_result(r)


# --------------------------------------------------------------- 终端控制
_CONTROL_COMMANDS_2013 = {
    1: "无线升级",
    2: "控制终端连接指定服务器",
    3: "终端关机",
    4: "终端复位",
    5: "终端恢复出厂设置",
    6: "关闭数据通信",
    7: "关闭所有无线通信",
}
_CONTROL_COMMANDS_2019 = {
    1: "无线升级",
    2: "控制终端连接指定服务器",
    4: "终端复位",
    5: "终端恢复出厂设置",
}


def _decode_terminal_control(r: BodyCursor, labels: dict, version: str) -> BodyResult:
    command = r.u8("命令字", note="BYTE；" + _labels_text(labels))
    if command not in labels:
        removed = (
            "；该命令字在 2019 版已删除，但保留外层消息结构，不做合法性硬拒"
            if version == "2019" and command in (3, 6, 7) else ""
        )
        _warn_unknown(r, "命令字", command, labels)
        r.diagnostics[-1].message += removed
        r.note_last(f"当前版本未收录命令字 {command}，按原值保留并继续", append=True)
    _rest_string(
        r, "命令参数",
        "GBK STRING，占余下全部字节；各参数以半角分号“;”分隔，"
        "无参数的命令字允许为空串；不做命令字合法性硬拒",
        required=False,
    )
    return r.full()


@schema("2013", 0x8105, "终端控制")
def terminal_control_2013(r: BodyCursor) -> BodyResult:
    return _decode_terminal_control(r, _CONTROL_COMMANDS_2013, "2013")


@schema("2019", 0x8105, "终端控制")
def terminal_control_2019(r: BodyCursor) -> BodyResult:
    return _decode_terminal_control(r, _CONTROL_COMMANDS_2019, "2019")


# --------------------------------------------------------------- 终端注册
def _decode_terminal_register_2013(r: BodyCursor) -> BodyResult:
    r.u16("省域ID", note="WORD；GB/T 2260 行政区划代码六位中前两位，0 保留由平台取默认值")
    r.u16("市县域ID", note="WORD；GB/T 2260 行政区划代码六位中后四位，0 保留由平台取默认值")
    _fixed_bytes(r, 5, "制造商ID", "BYTE[5] 5 个字节，终端制造商编码")
    _fixed_bytes(r, 20, "终端型号", "BYTE[20] 制造商自定义型号，位数不足时后补 0x00")
    _fixed_bytes(r, 7, "终端ID", "BYTE[7] 大写字母和数字组成，位数不足时后补 0x00")
    r.u8("车牌颜色", note="BYTE；按 JT/T 415-2006 的 5.4.12，未上牌时取 0")
    _rest_string(
        r, "车辆标识",
        "GBK STRING 占余下全部字节，至少 1 字节；车牌颜色为 0 时表示车辆 VIN，"
        "否则表示公安交通管理部门颁发的机动车号牌",
        required=True,
    )
    return r.full()


def _decode_terminal_register_2019(r: BodyCursor) -> BodyResult:
    r.u16("省域ID", note="WORD；GB/T 2260 行政区划代码六位中前两位，0 保留由平台取默认值")
    r.u16("市县域ID", note="WORD；GB/T 2260 行政区划代码六位中后四位，0 保留由平台取默认值")
    _fixed_bytes(r, 11, "制造商ID", "BYTE[11] 由车载终端厂商所在地行政区划代码和制造商 ID 组成")
    _fixed_bytes(r, 30, "终端型号", "BYTE[30] 制造商自定义型号（2019 表8 数据类型列），位数不足时按原文补 0x00")
    _fixed_bytes(r, 30, "终端ID", "BYTE[30] 大写字母和数字组成（2019 表8 数据类型列）")
    r.u8("车牌颜色", note="BYTE；按 JT/T 697.7-2014 的规定，未上牌车辆填 0")
    _rest_string(
        r, "车牌",
        "GBK STRING 占余下全部字节，至少 1 字节；公安交通管理部门颁发的机动车号牌，"
        "未上牌时按标准填写",
        required=True,
    )
    return r.full()


@schema("2013", 0x0100, "终端注册")
def terminal_register_2013(r: BodyCursor) -> BodyResult:
    return _decode_terminal_register_2013(r)


@schema("2019", 0x0100, "终端注册")
def terminal_register_2019(r: BodyCursor) -> BodyResult:
    return _decode_terminal_register_2019(r)


# --------------------------------------------------------------- 终端鉴权
@schema("2013", 0x0102, "终端鉴权")
def terminal_auth_2013(r: BodyCursor) -> BodyResult:
    _rest_string(
        r, "鉴权码",
        "GBK STRING 占消息体余下全部字节，至少 1 字节；终端重连后上报鉴权码",
        required=True,
    )
    return r.full()


_AUTH_2019_PENDING = (
    "2019 表10 与 4.4.3.5 未消除冲突：表10 列鉴权码长度 BYTE(n)、鉴权码内容 STRING、"
    "终端IMEI BYTE[15]、软件版本号 BYTE[20]，并把后续字段起始字节印为 n+9；"
    "4.4.3.5 又描述鉴权码后跟随协议版本号字节，而表10 未列出该字段。"
    "字段长度与起始偏移不能互证，不猜测长度或字段边界；整个 2019 鉴权消息体"
    "按原始字节保留并标待标准确认，不判为 full。"
)


@schema("2019", 0x0102, "终端鉴权")
def terminal_auth_2019(r: BodyCursor) -> BodyResult:
    return r.partial_rest(
        "待确认部分（原始字节）", PENDING_CONFIRMATION, _AUTH_2019_PENDING,
        note="2019 鉴权消息体整体保持原始字节；不按长度字节、IMEI 或版本号猜测切分",
    )


# --------------------------------------------------------- 查询终端属性应答
_ATTR_2013_PENDING = (
    "2013 表20 前四字段按类型止于 offset 34（WORD 2 + BYTE[5] + BYTE[20] + BYTE[7]），"
    "但下一字段终端SIM卡ICCID 的起始字节印为 42，offset 34 与 42 之间 8 字节没有字段说明；"
    "其后的硬件/固件版本及模块属性偏移均以 42 为锚点。ICCID 起始锚点冲突未消除，"
    "仅解码前四字段，offset 34 起保持原始字节，待标准确认，不判为 full。"
)


@schema("2013", 0x0107, "查询终端属性应答")
def terminal_attrs_response_2013(r: BodyCursor) -> BodyResult:
    r.u16(
        "终端类型",
        note="WORD；bit0 客运、bit1 危险品、bit2 普通货运、bit3 出租、"
             "bit6 硬盘录像、bit7 分体机（1 表示适用/支持）",
    )
    _fixed_bytes(r, 5, "制造商ID", "BYTE[5] 终端制造商编码")
    _fixed_bytes(r, 20, "终端型号", "BYTE[20] 制造商自定义型号，位数不足时后补 0x00")
    _fixed_bytes(r, 7, "终端ID", "BYTE[7] 大写字母和数字组成，位数不足时后补 0x00")
    return r.partial_rest(
        "待确认部分（原始字节）", PENDING_CONFIRMATION, _ATTR_2013_PENDING,
        note="offset 34 起为 ICCID 锚点冲突后的未决字节，不再猜测字段边界",
    )


_ATTR_2019_ERRATUM = (
    "2019 表20 描述文字仍写终端型号 20 字节、终端ID 7 字节；但数据类型列为 "
    "BYTE[30]/BYTE[30]，且起始字节 7→37（型号 30 字节）、37+30=67（ICCID）、"
    "67+10=77（硬件版本号长度）、77+1=78 与表列 78+n/79+n/79+n+m/80+n+m 等偏移互证。"
    "按可互证的 BYTE[30]/BYTE[30] 解码，文字中的 20/7 视为勘误。"
)


@schema("2019", 0x0107, "查询终端属性应答")
def terminal_attrs_response_2019(r: BodyCursor) -> BodyResult:
    r.info(SOURCE_ERRATUM, _ATTR_2019_ERRATUM, r.offset, None)
    r.u16(
        "终端类型",
        note="WORD；bit0 客运、bit1 危险品、bit2 普通货运、bit3 出租、"
             "bit6 硬盘录像、bit7 分体机、bit8 挂车（1 表示适用/支持）",
    )
    _fixed_bytes(r, 5, "制造商ID", "BYTE[5] 终端制造商编码")
    _fixed_bytes(
        r, 30, "终端型号",
        "BYTE[30]（表20 数据类型列；描述文字仍写 20 字节），位数不足时按原文补 0x00",
    )
    _fixed_bytes(
        r, 30, "终端ID",
        "BYTE[30]（表20 数据类型列；描述文字仍写 7 字节），由大写字母和数字组成",
    )
    r.bcd(10, "终端SIM卡ICCID", note="BCD[10] 终端 SIM 卡 ICCID 号，共 20 位十进制数字")
    n = r.u8("终端硬件版本号长度", note="BYTE；n，终端硬件版本号字节数")
    r.string(n, "终端硬件版本号", note=f"STRING，长度 n={n} 字节，按 GBK 解码")
    m = r.u8("终端固件版本号长度", note="BYTE；m，终端固件版本号字节数")
    r.string(m, "终端固件版本号", note=f"STRING，长度 m={m} 字节，按 GBK 解码")
    r.u8(
        "GNSS模块属性",
        note="BYTE；bit0 GPS、bit1 北斗、bit2 GLONASS、bit3 Galileo（1 表示支持）",
    )
    r.u8(
        "通信模块属性",
        note="BYTE；bit0 GPRS、bit1 CDMA、bit2 TD-SCDMA、bit3 WCDMA、"
             "bit4 CDMA2000、bit5 TD-LTE、bit7 其他通信方式（1 表示支持）",
    )
    return r.full()


# ------------------------------------------------- 补传分包请求（0x8003）
_RETRANSMIT_2013_PENDING = (
    "2013 表6 补传分包请求：原始消息流水号 WORD@0 可读；但重传包总数印为 BYTE@4、"
    "重传包 ID 列表印为 BYTE[2*n]@5，与 WORD@2 计数 + 列表@4 的常规布局"
    "（2019 表7 及同表所述 n 为总数）冲突。仅解码无争议的前 2 字节，"
    "从 offset 2 起保持原始字节并标待标准确认，不猜测计数宽度与列表起点。"
)


@schema("2013", 0x8003, "补传分包请求")
def retransmit_request_2013(r: BodyCursor) -> BodyResult:
    r.u16(
        "原始消息流水号",
        note="WORD@0；对应要求补传的原始消息第一包的消息流水号（无争议字段）",
    )
    return r.partial_rest(
        "待确认部分（原始字节）", PENDING_CONFIRMATION, _RETRANSMIT_2013_PENDING,
        note="offset 2 起重传包总数与 ID 列表的宽度/起点存在冲突，保持原始字节",
    )


def _decode_retransmit_2019(r: BodyCursor) -> BodyResult:
    r.u16(
        "原始消息流水号",
        note="WORD；对应要求补传的原始消息第一包的消息流水号",
    )
    count = r.u16(
        "重传包总数",
        note="WORD；n，要求重传的包总数，重传包 ID 列表长度为 2*n 字节",
    )
    if count == 0:
        r.note_last("n=0，后随 0 字节列表", append=True)
    chunk = r.raw(
        2 * count, "重传包ID列表",
        note=f"BYTE[{2 * count}]；{count} 个重传包序号（每项 WORD，大端），按包 ID 顺序排列",
    )
    last = r.last()
    if last is not None:
        last.value = [
            f"0x{int.from_bytes(chunk[i:i + 2], 'big'):04X}"
            for i in range(0, len(chunk), 2)
        ]
    return r.full()


@schema("2019", 0x8003, "服务器补传分包请求")
def server_retransmit_request_2019(r: BodyCursor) -> BodyResult:
    return _decode_retransmit_2019(r)


@schema("2019", 0x0005, "终端补传分包请求")
def terminal_retransmit_request_2019(r: BodyCursor) -> BodyResult:
    return _decode_retransmit_2019(r)


# ------------------------------------------------- 仅 2019：时间 / 链路检测
@schema("2019", 0x0004, "查询服务器时间请求")
def query_server_time_2019(r: BodyCursor) -> BodyResult:
    return _empty(r)


@schema("2019", 0x8004, "查询服务器时间应答")
def server_time_response_2019(r: BodyCursor) -> BodyResult:
    r.bcd(
        6, "服务器时间",
        note="BCD[6]；UTC 时间（协调世界时），按 YYMMDDHHMMSS 排列，"
             "如 170317092300 表示 2017-03-17 09:23:00 UTC；不转换为本地时间",
    )
    return r.full()


@schema("2019", 0x8204, "链路检测")
def link_detection_2019(r: BodyCursor) -> BodyResult:
    return _empty(r)


# --------------------------------------------------------------- 导出清单
SCHEMAS: list[Schema] = [
    terminal_general_ack_2013,
    terminal_general_ack_2019,
    platform_general_ack_2013,
    platform_general_ack_2019,
    terminal_heartbeat_2013,
    terminal_heartbeat_2019,
    terminal_logout_2013,
    terminal_logout_2019,
    terminal_register_ack_2013,
    terminal_register_ack_2019,
    query_terminal_params_2013,
    query_terminal_params_2019,
    query_specified_params_2013,
    query_specified_params_2019,
    query_terminal_attrs_2013,
    query_terminal_attrs_2019,
    terminal_upgrade_package_2013,
    terminal_upgrade_package_2019,
    terminal_upgrade_result_2013,
    terminal_upgrade_result_2019,
    terminal_control_2013,
    terminal_control_2019,
    terminal_register_2013,
    terminal_register_2019,
    terminal_auth_2013,
    terminal_auth_2019,
    terminal_attrs_response_2013,
    terminal_attrs_response_2019,
    retransmit_request_2013,
    server_retransmit_request_2019,
    terminal_retransmit_request_2019,
    query_server_time_2019,
    server_time_response_2019,
    link_detection_2019,
]

__all__ = ["SCHEMAS"]
