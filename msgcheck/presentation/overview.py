"""Overview model, metric chips, headline and banner copy (pure logic)."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

UNKNOWN_MORE_LIMIT = 5

_EMPTY_MESSAGE = (
    "没有可汇总的帧\n"
    "本次输入没有形成候选帧。可能原因：\n"
    "· 文件不是协议日志（纯文本 / 配置）；\n"
    "· 记录被截断或长度字段不符；\n"
    "· 需要对非内置协议指定 --protocol。"
)

_FILTER_DESCRIPTIONS = {
    "status:fail": "校验失败",
    "status:attention": "需注意帧",
    "status:structural": "仅结构解码",
    "status:reference": "参考语义(1078)",
    "status:ok": "完整通过",
    "integrity:pass": "完整",
    "finding:error": "确定错误",
    "finding:attention": "注意发现项",
    "matched": "已匹配应答",
    "unmatched": "未匹配应答",
    "location": "位置汇报",
    "unlocated": "未定位",
    "alarm": "活动报警位",
    "unknown": "待解释",
}


@dataclass(frozen=True)
class OverviewRow:
    label: str
    count: int
    filter_key: str | None
    kind: str = "filter"     # all | filter | more | title
    tone: str = ""           # "" | danger | warn | muted
    tag: str = ""            # 错误 | 注意
    bar: float = 0.0         # 0.0..1.0, only message-type rows
    active: bool = False


@dataclass(frozen=True)
class OverviewGroup:
    title: str
    key: str                 # type | status | relation | position | unknown
    rows: tuple[OverviewRow, ...]


@dataclass(frozen=True)
class Overview:
    groups: tuple[OverviewGroup, ...]
    footer: str
    empty_message: str | None
    active_filter: str | None


@dataclass(frozen=True)
class MetricChip:
    key: str
    label: str
    value: str
    text: str
    tone: str
    active: bool = False


def unknown_group_display(g: dict) -> str:
    code = g.get("code") or ""
    label = g.get("label") or ""
    if code == "extension.reserved":
        return f"保留 {label}" if label else "保留附加项"
    if code == "extension.vendor":
        return f"厂商 {label}" if label else "厂商自定义"
    if code == "semantic.not_modeled":
        return f"仅结构：{label}" if label else "仅结构解码消息"
    if code == "semantic.structure_partial":
        return "消息体未能完整解释"
    if code.startswith("extension."):
        return label or "未解释附加项"
    return label or "待解释"


def build_overview(rows, report, *, show_all_unknowns: bool = False) -> Overview:
    rows = tuple(rows)
    cov = getattr(report, "coverage", None) or {}
    footer = (
        f"非协议数据记录 {cov.get('non_protocol_records', 0)} 条 · "
        f"内部日志 {cov.get('context_records', 0)} 条\n"
        f"未识别/未提取 {cov.get('unparsed_records', 0)} 条；均未参与帧判定。"
    )
    if not rows:
        return Overview(groups=(), footer=footer,
                        empty_message=_EMPTY_MESSAGE, active_filter=None)

    groups: list[OverviewGroup] = []

    # 1. Message types
    counts = Counter(r.label for r in rows)
    max_count = max(counts.values(), default=1) or 1
    type_rows = [OverviewRow("全部消息", len(rows), None, kind="all")]
    for label, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        type_rows.append(OverviewRow(
            label=label, count=n, filter_key=f"type:{label}", kind="filter",
            bar=n / max_count))
    groups.append(OverviewGroup("消息类型", "type", tuple(type_rows)))

    # 2. Frame status
    status_specs = [
        ("校验失败", "fail", "status:fail", "danger", "错误"),
        ("需注意帧", "attention", "status:attention", "warn", "注意"),
        ("仅结构解码", "structural", "status:structural", "", ""),
        ("完整通过", "ok", "status:ok", "", ""),
    ]
    if any(r.status == "reference" for r in rows):
        status_specs.insert(3, ("参考语义(1078)", "reference", "status:reference", "", ""))
    status_rows = []
    for label, skey, fkey, tone, tag in status_specs:
        n = sum(1 for r in rows if r.status == skey)
        status_rows.append(OverviewRow(label, n, fkey, kind="filter",
                                       tone=tone, tag=tag))
    groups.append(OverviewGroup("帧状态", "status", tuple(status_rows)))

    # 3. Field matches
    relation_rows = [
        OverviewRow("已匹配应答", sum(1 for r in rows if r.matched), "matched"),
        OverviewRow("未匹配应答", sum(1 for r in rows if r.unmatched), "unmatched"),
    ]
    groups.append(OverviewGroup("字段匹配", "relation", tuple(relation_rows)))

    # 4. Position / alarm
    position_rows = [
        OverviewRow("位置汇报", sum(1 for r in rows if r.is_location), "location"),
        OverviewRow("未定位", sum(1 for r in rows if r.unlocated), "unlocated"),
        OverviewRow("活动报警位", sum(1 for r in rows if r.has_alarm), "alarm"),
    ]
    groups.append(OverviewGroup("位置 / 报警", "position", tuple(position_rows)))

    # 5. Pending-explanation labels
    unknown_groups = [g for g in getattr(report, "unknown_groups", []) or []
                      if not (g.get("code") or "").startswith("relation.")]
    if unknown_groups:
        urows: list[OverviewRow] = []
        for g in unknown_groups:
            label = unknown_group_display(g)
            fkey = f"unknown:{g.get('code', '')}:{g.get('label', '')}"
            urows.append(OverviewRow(label, g.get("count", 0), fkey,
                                     kind="filter", tone="muted"))
        if len(urows) > UNKNOWN_MORE_LIMIT and not show_all_unknowns:
            shown = urows[:UNKNOWN_MORE_LIMIT]
            rest = len(urows) - UNKNOWN_MORE_LIMIT
            shown.append(OverviewRow(f"… 其余 {rest} 类", 0, None,
                                     kind="more", tone="muted"))
            urows = shown
        groups.append(OverviewGroup("待解释标签（按标签聚合）", "unknown",
                                    tuple(urows)))

    return Overview(groups=tuple(groups), footer=footer,
                    empty_message=None, active_filter=None)


def matches_filter(row, key: str | None) -> bool:
    if key is None:
        return True
    if key.startswith("type:"):
        return row.label == key[5:]
    if key.startswith("status:"):
        return row.status == key[len("status:"):]
    if key == "integrity:pass":
        return row.integrity_pass
    if key == "finding:error":
        return row.has_error_finding
    if key == "finding:attention":
        return row.has_attention_finding
    if key == "matched":
        return row.matched
    if key == "unmatched":
        return row.unmatched
    if key == "location":
        return row.is_location
    if key == "unlocated":
        return row.unlocated
    if key == "alarm":
        return row.has_alarm
    if key == "unknown":
        return bool(row.unknown_keys)
    if key.startswith("unknown:"):
        return key[len("unknown:"):] in row.unknown_keys
    return False


def filter_description(key: str) -> str:
    if key is None:
        return "筛选"
    if key in _FILTER_DESCRIPTIONS:
        return _FILTER_DESCRIPTIONS[key]
    if key.startswith("unknown:"):
        parts = key.split(":", 2)
        if len(parts) == 3:
            return "待解释：" + unknown_group_display(
                {"code": parts[1], "label": parts[2]})
        return "筛选"
    if key.startswith("type:"):
        return f"类型：{key[5:]}"
    return "筛选"


def compact_headline(report) -> str:
    cov = getattr(report, "coverage", None) or {}
    frames_total = cov.get("frames_total", len(getattr(report, "events", []) or []))
    if frames_total == 0:
        text_records = (cov.get("text_payload_records", 0)
                        + cov.get("incomplete_text_records", 0))
        ctx = cov.get("context_records", 0)
        if text_records or ctx:
            return (f"未识别到协议帧；{text_records} 条 Text 记录与 "
                    f"{ctx} 条内部日志按上下文保留。")
        return "未识别到协议帧。"
    parts = [f"{cov.get('integrity_pass', 0)}/{frames_total} 帧完整通过"]
    if cov.get("findings_error"):
        parts.append(f"{cov['findings_error']} 项确定错误")
    if cov.get("relations_confirmed"):
        parts.append(f"{cov['relations_confirmed']} 组应答匹配")
    if cov.get("positions_unlocated"):
        parts.append(f"未定位 {cov['positions_unlocated']}/{cov.get('positions', 0)}")
    if cov.get("unknown_types"):
        parts.append(f"待解释 {cov['unknown_types']} 类")
    if cov.get("findings_attention"):
        parts.append(f"{cov['findings_attention']} 项注意")
    return "；".join(parts) + "。"


def summary_tone(report) -> str:
    cov = getattr(report, "coverage", None) or {}
    frames_total = cov.get("frames_total", len(getattr(report, "events", []) or []))
    if frames_total == 0:
        return "warn"
    if cov.get("findings_error") or cov.get("integrity_fail"):
        return "danger"
    if (cov.get("findings_attention") or cov.get("integrity_incomplete")
            or getattr(report, "exit_code", 0) == 3):
        return "warn"
    return "info"


def build_metric_chips(report, *, active_filter: str | None = None
                       ) -> tuple[MetricChip, ...]:
    cov = getattr(report, "coverage", None) or {}
    chips: list[MetricChip] = []

    def add(key, label, value, tone):
        chips.append(MetricChip(
            key=key, label=label, value=value, text=f"{label} {value}",
            tone=tone, active=(active_filter is not None and key == active_filter),
        ))

    add("integrity:pass", "完整",
        f"{cov.get('integrity_pass', 0)}/{cov.get('frames_total', 0)}", "ok")
    if cov.get("findings_error", 0) > 0:
        add("finding:error", "错误", str(cov["findings_error"]), "danger")
    if cov.get("findings_attention", 0) > 0:
        add("finding:attention", "注意", str(cov["findings_attention"]), "warn")
    if cov.get("relations_confirmed", 0) > 0:
        add("matched", "匹配", str(cov["relations_confirmed"]), "")
    if cov.get("positions", 0) > 0:
        add("unlocated", "未定位",
            f"{cov.get('positions_unlocated', 0)}/{cov['positions']}",
            "warn" if cov.get("positions_unlocated", 0) else "")
    if cov.get("unknown_types", 0) > 0:
        add("unknown", "待解释", f"{cov['unknown_types']} 类", "muted")
    return tuple(chips)


def build_empty_chips(report) -> tuple[MetricChip, ...]:
    cov = getattr(report, "coverage", None) or {}
    non_protocol = cov.get("non_protocol_records", 0)
    context = cov.get("context_records", 0)
    return (
        MetricChip("", "帧", "0", "帧 0", "muted"),
        MetricChip("", "非协议", str(non_protocol),
                   f"非协议 {non_protocol}", "muted"),
        MetricChip("", "内部日志", str(context),
                   f"内部日志 {context}", "muted"),
    )


def no_frames_banner(report) -> tuple[str, str]:
    title = "未识别到协议帧"
    cov = getattr(report, "coverage", None) or {}
    text_records = (cov.get("text_payload_records", 0)
                    + cov.get("incomplete_text_records", 0))
    ctx = cov.get("context_records", 0)
    if text_records or ctx:
        detail = (f"共读取 {text_records} 条 Text 记录与 {ctx} 条 Hand 内部日志；"
                  "记录内载荷均不以 7E / 01 10 起始，未按协议帧解码，也未拼接跨记录字节。")
    else:
        msgs = getattr(report, "input_messages", None) or []
        first = msgs[0] if msgs else "本次输入未形成候选帧。"
        detail = f"{first} 未按协议帧解码，未伪造通过。"
    return title, detail
