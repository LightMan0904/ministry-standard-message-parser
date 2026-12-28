"""Human-first summary and evidence renderers for InsightReport."""
from __future__ import annotations

import json
from collections import Counter
import re

from .. import APP_NAME, PRODUCT_STAGE, VERSION
from ..render.text import render_text
from .model import InsightReport

DIRECTION_TEXT = {"terminal_to_platform": "终端→平台",
                  "platform_to_terminal": "平台→终端", "unknown": "方向未知"}


def _display_width(text):
    return sum(2 if ord(ch) > 127 else 1 for ch in text)


def _wrap(text, width=100):
    """Wrap by display columns; CJK width 2. Hard splits only as a last resort."""
    if _display_width(text) <= width:
        return [text]
    indent = len(text) - len(text.lstrip(" "))
    prefix = " " * indent
    continuation = " " * (indent + 2)
    # Keep ASCII technical tokens/units together; CJK characters remain breakable.
    tokens = re.findall(
        r"[A-Za-z0-9_@./:+×⁻°%\-–—=#]+|[ \t]+|.", text[indent:])
    out, buf, used = [], prefix, _display_width(prefix)
    for tok in tokens:
        w = _display_width(tok)
        if used + w > width and buf.strip():
            out.append(buf.rstrip())
            buf, used = continuation, _display_width(continuation)
            if tok.isspace():
                continue
        buf += tok
        used += w
    if buf:
        out.append(buf.rstrip())
    return out


def _origin_text(event):
    out = []
    for o in event.origin:
        func = o.get("function_raw") or o.get("category") or "记录"
        header = o.get("header_line")
        lines = o.get("payload_lines") or []
        if header and lines:
            lr = f"L{min(lines)}–L{max(lines)}" if len(lines) > 1 else f"L{lines[0]}"
            out.append(f"{func}（头L{header}，载荷{lr}，Len {o.get('declared_len')} {'一致' if o.get('complete') else '不符'}）")
        else:
            out.append(str(func))
    return "；".join(out)


def _short_scope(ins):
    if ins.profile == "jt1078-signal":
        return "1078报批稿参考档（非正式标准符合性；2019信封承载为试验组合）"
    if ins.profile == "auto":
        return "auto（核心808优先；核心未收录ID按1078报批稿参考信令回退）"
    if ins.version == "2013":
        return "JT808旧版头按2013参考语义"
    return "核心标准语义（core）"


def render_brief(ins: InsightReport, *, max_events=20, max_findings=5,
                 max_unknowns=12) -> str:
    """Bounded work-order summary.  Not a field dump and not anonymisation."""
    lines = [f"核对摘要｜{APP_NAME} V{VERSION} {PRODUCT_STAGE}"]
    src = "；".join(
        f"{c.source_name}（{len(c.payload)}B；载荷{len(c.text_records)}/上下文{len(c.context_records)}/未识别{len(c.unparsed_records)}）"
        for c in ins.captures)
    lines.append(f"范围：{_short_scope(ins)}｜输入：{src}｜快照 {ins.snapshot[:16]}")
    lines.append(f"结论：{ins.headline}")
    input_messages = []
    for d in ins.raw_report.diagnostics:
        if d.severity in ("error", "warning", "info") and d.message not in input_messages:
            input_messages.append(d.message)
    for msg in input_messages[:3]:
        lines.append(f"输入提示：{msg}")

    errors = ins.errors()
    attentions = ins.attentions()
    if errors or attentions:
        lines += ["", "需要关注"]
        shown = 0
        for f in errors + attentions:
            if shown >= max_findings:
                left = len(errors) + len(attentions) - shown
                lines.append(f"  …摘要未纳入其余 {left} 项，见完整证据。")
                break
            where = "、".join(f"#{i}" for i in f.frame_ids) or "日志范围"
            lines.append(f"  [{f.severity}] {f.title}（{where}）：{f.detail}")
            shown += 1

    if ins.relations:
        lines += ["", "交互线索（只做字段匹配，不代表业务处理成功）"]
        for r in ins.relations:
            req = ins.event(r.request_event)
            ack = ins.event(r.response_event)
            f = r.fields
            status = "字段匹配" if r.status == "confirmed" else "候选匹配，未唯一确定"
            if r.status == "confirmed":
                lines.append(
                    f"  {status}：请求 #{req.frame_index} {req.message_name}（头流水 {f.get('request_header_serial')}）"
                    f" → 应答 #{ack.frame_index} {ack.message_name}：应答流水 {f.get('ack_serial')}、"
                    f"应答ID {f.get('request_message_id')}、结果 {f.get('ack_result_code')}（{f.get('ack_result_label')}）。")
                lines.append("  依据：同来源、反向、同版本、同终端标识；应答体流水号/应答ID对上请求，当前输入内唯一。")
                lines.append("  边界：只证明协议字段指向该请求；不证明平台处理/入库、终端已收到或定位准确，不计算时延。")
            else:
                lines.append(f"  {status}：应答 #{ack.frame_index} 对 {req.message_name} #{req.frame_index}。")

    rich = [e for e in ins.events if e.modeled]
    other = [e for e in ins.events if not e.modeled]
    lines += ["", "发生了什么"]
    if not ins.events:
        lines.append("  未识别到协议帧。")
    shown_events = ins.events[:max_events]
    for e in shown_events:
        head = f"  #{e.frame_index} {e.label}（{DIRECTION_TEXT[e.direction]}，头流水 {e.header_serial if e.header_serial is not None else '—'}）"
        if e.origin:
            head += f"｜来源 {_origin_text(e)}"
        lines.append(head)
        if e.integrity != "pass":
            lines.append("    未通过完整性/结构检查；不生成业务读数，原因见上。")
            continue
        if not e.modeled:
            lines.append("    仅结构解码，当前未配置该消息类型的业务摘要；可在字段明细和原始字节查看，不编造读数。")
            if e.gaps:
                lines.append("    说明：" + "；".join(e.gaps[:2]))
            continue
        if e.kind == "location.report":
            by_path = {o.path: o for o in e.observations}
            t = by_path.get("position.time")
            if t:
                lines.append(f"    上报时间：{t.display}（{t.qualifier}）。")
            pos_keys = ("position.latitude", "position.longitude", "position.altitude",
                        "motion.speed", "motion.direction")
            pos = [by_path[k] for k in pos_keys if k in by_path]
            if pos:
                lines.append("    定位读数：" + "；".join(f"{o.label} {o.display}" for o in pos) + "。")
            pref = {"state.acc": 0, "state.positioned": 1, "state.use_beidou": 2,
                    "state.load": 3, "state.motion": 4}
            state_obs = sorted(
                [o for o in e.observations if o.group == "state" and o.prominent],
                key=lambda o: pref.get(o.path, 10))
            states = [o.display for o in state_obs]
            if states:
                lines.append("    状态读数（设备上报）：" + "、".join(states) + "。")
            alarm = by_path.get("alarm.active")
            if alarm:
                if alarm.display == "无":
                    lines.append("    已置位报警位：无（仅指本帧报警字中已定义的位；不代表历史无报警或设备健康）。")
                else:
                    lines.append(f"    已置位报警位（设备上报）：{alarm.display}。")
            extras = [o.display for o in e.observations if o.group == "extensions" and o.prominent]
            if extras:
                ex_obs = [o for o in e.observations if o.group == "extensions" and o.prominent]
                lines.append("    其他读数：" + "；".join(f"{o.label} {o.display}" for o in ex_obs) + "。")
            for g in e.gaps:
                lines.append("    注意：" + g)
        elif e.kind == "ack.general":
            by_path = {o.path: o for o in e.observations}
            ack = e.data.get("ack") or {}
            if ack:
                target = by_path["ack.message_id"].display
                lines.append(
                    f"    应答流水号 {by_path['ack.serial'].display} → 被应答消息ID {target}；"
                    f"结果 {by_path['ack.result'].display}。")
        elif e.kind.startswith("reference."):
            refs = [o for o in e.observations if o.authority == "reference"]
            if refs:
                lines.append("    1078 报批稿参考读数（非正式标准符合性）：" +
                             "；".join(f"{o.label} {o.display}" for o in refs[:6]) + "。")

    if len(ins.events) > len(shown_events):
        lines.append(f"  …摘要仅列出前 {len(shown_events)} 帧，共 {len(ins.events)} 帧；完整证据包含全部。")

    if ins.candidates:
        lines += ["", "候选解释（不覆盖核心标准事实，不自动采用）"]
        for b in ins.candidates:
            ev = ins.event(b.event_id)
            active = ("当前参考档已选用，仍属参考语义" if b.status == "selected_reference"
                      else "仅作候选，当前 core 未采用")
            lines.append(f"  {b.label}｜{active}")
            for o in b.observations:
                lines.append(f"    {o.display}。")
            lines.append("    仅参考，不是2019定义；只反映本帧位图，不代表历史无报警/健康或正式符合性。")

    if ins.unknowns:
        lines += ["", "待进一步解释（不是帧损坏）"]
        # Group the most common extension categories for a short first screen.
        reserved = [u for u in ins.unknowns if u.code == "extension.reserved"]
        vendor = [u for u in ins.unknowns if u.code == "extension.vendor"]
        used = set()
        if reserved:
            tags = []
            for u in reserved:
                # Title: 附加项 0x14 在核心标准中为保留 ID
                parts = u.title.split()
                tags.append(parts[1] if len(parts) > 1 else u.title)
            lines.append("  核心标准保留但携带数据：" + "、".join(tags) +
                         "（核心档不赋义、原样保留；参考解释仅在候选中）。")
            used.update(id(u) for u in reserved)
        if vendor:
            tags = []
            for u in vendor:
                parts = u.title.split()
                tags.append(parts[1] if len(parts) > 1 else u.title)
            lines.append("  厂商自定义原始项：" + "、".join(tags) +
                         "（语义/端序/单位未定义；全0也不代表健康）。")
            used.update(id(u) for u in vendor)
        rest = [u for u in ins.unknowns if id(u) not in used]
        for u in rest[:max_unknowns]:
            lines.append(f"  {u.title}：{u.detail}")
        left = len(rest) - min(len(rest), max_unknowns)
        if left > 0:
            lines.append(f"  …摘要未纳入其余 {left} 项；完整证据/JSON包含全部。")

    lines += ["", "边界：仅核对帧与字段；不判定定位准确、平台业务处理或时延，也不把日志时间与报文时间相减。"]
    lines.append("分享提示：摘要不含字段明细、长定义和原始字节转储，但仍可能含终端标识、位置与时间，请按规定处理。")
    wrapped = []
    for line in lines:
        wrapped.extend(_wrap(line, 100))
    return "\n".join(wrapped) + "\n"


def render_evidence(ins: InsightReport, *, full=True) -> str:
    """Complete evidence: all decoded fields, diagnostics and raw bytes."""
    head = [f"完整证据｜{APP_NAME} V{VERSION} {PRODUCT_STAGE}",
            f"快照 {ins.snapshot}｜口径 {_short_scope(ins)}｜协议={ins.protocol} 版本={ins.version} profile={ins.profile}",
            "范围：包含原始输入行、全部帧原始字节、字段明细与诊断；可能含设备号、位置、凭证等敏感信息。", ""]
    for cap in ins.captures:
        head.append(f"原始日志记录｜{cap.source_name}")
        for rec in cap.records:
            if rec.raw_text:
                for raw_line in rec.raw_text.splitlines():
                    head.append("  " + raw_line)
        head.append("")
    for f in ins.raw_report.frames:
        idx = f.metadata.get("report_index", 0)
        head += [f"原始线上字节｜帧 #{idx}（{len(f.raw)}字节）", "  " + " ".join(f"{b:02X}" for b in f.raw), ""]
    body = render_text(ins.raw_report, full=full, summary=False, color=False)
    return "\n".join(head) + body


def render_json_v2(ins: InsightReport, *, indent=2) -> str:
    return json.dumps(ins.to_dict(include_evidence=True), ensure_ascii=False,
                      indent=indent)
