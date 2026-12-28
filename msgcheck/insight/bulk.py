"""V0.9.3 record-isolated analysis and bulk overview for real RTF/log files.

Each logical payload record is decoded independently.  Bytes from unrelated
records are never concatenated into a frame candidate.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import time

from .. import VERSION
from ..capture import CaptureDocument, capture_from_raw
from ..diagnostics import OLD_HEADER_NOT_PROVEN_2013
from ..engine import decode_sources
from ..report import BODY_FULL, INTEGRITY_FAIL, INTEGRITY_PASS, bytes_hex
from .build import build_insight
from .model import CandidateBlock, Event, Finding, Relation, Unknown


@dataclass
class BulkReport:
    source_name: str
    version: str = VERSION
    profile: str = "core"
    protocol: str = "auto"
    original_size: int = 0
    input_format: str = "text"
    format_meta: dict = field(default_factory=dict)
    snapshot: str = ""
    events: list[Event] = field(default_factory=list)
    frames: dict[int, object] = field(default_factory=dict)
    candidates: list[CandidateBlock] = field(default_factory=list)
    relations: list[Relation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    unknown_groups: list[dict] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    headline: str = ""
    timings_ms: dict = field(default_factory=dict)
    non_protocol_records: list[dict] = field(default_factory=list)
    exit_code: int = 0
    input_messages: list[str] = field(default_factory=list)

    def event(self, idx):
        for e in self.events:
            if e.frame_index == idx:
                return e
        return None

    def candidates_for(self, event):
        wanted = set(event.candidate_ids)
        return [c for c in self.candidates if c.id in wanted]

    def unknowns_for(self, event):
        out = []
        for u in self.unknown_groups:
            if event.frame_index in u["frames"]:
                out.append(u)
        return out

    def category_counts(self):
        return Counter(e.label or (f"0x{e.message_id:04X}" if e.message_id is not None else "未识别")
                       for e in self.events)


def _renumber_event(ev: Event, new_idx: int, old_prefix: str, cap: CaptureDocument,
                    record):
    new_id = f"evt:{new_idx}"
    old_event_id = ev.id
    ev.id = new_id
    ev.frame_index = new_idx
    ev.source_id = cap.source_id
    ev.source_name = cap.source_name
    ev.origin = [{
        "record_id": record.record_id, "function_raw": record.function_raw,
        "category": record.category, "channel": record.channel,
        "log_time": record.log_time, "header_line": record.header_line,
        "payload_lines": list(record.payload_lines), "declared_len": record.declared_len,
        "record_len": record.observed_len, "complete": record.complete,
        "byte_range": [record.global_start, record.global_end],
    }]
    for o in ev.observations:
        o.id = o.id.replace(old_event_id, new_id)
        o.event_id = new_id
    for ob in ev.candidate_ids:
        pass
    return new_id


def analyze_capture(cap: CaptureDocument, *, protocol="auto", version="auto",
                    profile="core") -> BulkReport:
    t0 = time.perf_counter()
    rep = BulkReport(
        source_name=cap.source_name, original_size=cap.original_size or len(cap.payload),
        input_format=cap.input_format, format_meta=dict(cap.format_meta),
        profile=profile, protocol=protocol,
        snapshot=(cap.sha256[:16] if cap.sha256 else ""),
        input_messages=[d.message for d in cap.diagnostics if d.message],
    )
    gidx = 0
    exit_codes = []
    candidates: list[CandidateBlock] = []
    findings: list[Finding] = []
    unknowns: list[Unknown] = []
    total_records = len(cap.records)
    context_records = len(cap.context_records)
    unparsed_records = len(cap.unparsed_records)
    complete_text = 0
    incomplete_text = 0
    for rec in cap.records:
        if rec.kind not in ("text_payload", "implicit_hex", "raw"):
            continue
        if rec.kind in ("text_payload", "implicit_hex") and not rec.complete:
            incomplete_text += 1
            findings.append(Finding(
                f"bail:{len(findings)+1}", "log.record_incomplete", "attention",
                f"{rec.function_raw or rec.record_id} 记录不完整或长度不符",
                "；".join(rec.diagnostics) or "日志声明长度与还原字节不一致，未作为协议帧解码。",
                "log_record.isolation@1", [],
                refs=[], certainty="confirmed", basis="log_rule"))
            continue
        complete_text += 1
        data = rec.payload
        framed_hint = (data[:1] == b"\x7e") or data[:2] in (b"\x01\x10", b"\x01\x05", b"\x01\x05")
        if not data or not framed_hint:
            rep.non_protocol_records.append({
                "record_id": rec.record_id, "function": rec.function_raw,
                "bytes": len(data), "line": rec.header_line,
                "reason": "payload 不是协议定界起始；按非报文数据记录保留",
            })
            continue
        # Record-local decode; never receives bytes from another record.
        raw = decode_sources([capture_from_raw(data, rec.record_id, 1).to_input_source()],
                             protocol=protocol, version=version, profile=profile)
        exit_codes.append(raw.exit_code)
        for f in raw.frames:
            f.metadata["source_id"] = cap.source_id
        c = capture_from_raw(data, rec.record_id, 1)
        ins = build_insight(raw, [c], protocol=protocol, version=version, profile=profile)
        if not ins.events:
            rep.non_protocol_records.append({
                "record_id": rec.record_id, "function": rec.function_raw,
                "bytes": len(data), "line": rec.header_line,
                "reason": "记录内没有形成候选帧；按上下文保留",
            })
            continue
        for ev in ins.events:
            gidx += 1
            old_id = ev.id
            _renumber_event(ev, gidx, "", cap, rec)
            # Re-key observation ids from original evt id robustly.
            for k, o in enumerate(ev.observations):
                o.id = f"{ev.id}:obs:{k}"
                o.event_id = ev.id
            old_cid = f"cand:{old_id}:jt1078-signal"
            new_cid = f"cand:{ev.id}:jt1078-signal"
            for b in ins.candidates:
                if b.event_id == old_id:
                    b.id = new_cid
                    b.event_id = ev.id
                    for k, o in enumerate(b.observations):
                        o.id = f"{new_cid}:obs:{k}"
                        o.event_id = ev.id
                    candidates.append(b)
            ev.candidate_ids = [new_cid if x == old_cid else x for x in ev.candidate_ids]
            rep.events.append(ev)
        # Attach raw frames in same order as events from this record.
        start_global = gidx - len(ins.events) + 1
        for off, f in enumerate(raw.frames):
            if start_global + off <= gidx:
                f.metadata["report_index"] = start_global + off
                f.metadata["record_id"] = rec.record_id
                rep.frames[start_global + off] = f
        for fd in ins.findings:
            fd.frame_ids = [start_global + i - 1 for i in fd.frame_ids]
            fd.id = f"find:{len(findings)+1}"
            # Consistency hints for unlocated positions are handled in overview;
            # keep other findings with current ids.
            findings.append(fd)
        for u in ins.unknowns:
            if u.code.startswith("relation."):
                continue  # local single-record analysis must not conclude file-level absence
            u.frame_ids = [start_global + i - 1 for i in u.frame_ids]
            unknowns.append(u)
    rep.candidates = candidates
    t1 = time.perf_counter()

    # Indexed protocol-field acknowledgment matching across records of this file.
    req_index = defaultdict(list)
    for ev in rep.events:
        if ev.integrity == INTEGRITY_PASS and ev.message_id is not None:
            key = (ev.direction, ev.message_id, ev.header_serial, ev.terminal_raw_hex, ev.version)
            req_index[key].append(ev)
    for ack in [e for e in rep.events if e.kind == "ack.general" and e.data.get("ack")]:
        a = ack.data["ack"]
        if not a["known"]:
            continue
        want = "terminal_to_platform" if a["platform"] else "platform_to_terminal"
        key = (want, a["response_id"], a["serial"], ack.terminal_raw_hex, ack.version)
        cand = [q for q in req_index.get(key, []) if q.id != ack.id]
        if len(cand) == 1:
            req = cand[0]
            rid = f"rel:{len(rep.relations)+1}"
            rep.relations.append(Relation(
                rid, "ack_of", req.id, ack.id, "confirmed",
                f"字段匹配：{ack.label} #{ack.frame_index} → {req.label} #{req.frame_index}",
                fields={"terminal_raw_hex_equal": True,
                        "request_header_serial": req.header_serial,
                        "ack_serial": a["serial"],
                        "request_message_id": f"0x{req.message_id:04X}",
                        "ack_response_id": a["response_id_hex"],
                        "ack_result_code": a["result"],
                        "ack_result_label": a["result_label"],
                        "candidate_count": 1},
                boundary="应答体字段、方向、终端原始标识、版本在当前文件内唯一匹配；只证明协议字段指向，不代表业务处理成功、终端已收到或定位准确。",
                refs=[]))
        else:
            unknowns.append(Unknown(
                f"bunk:{len(unknowns)+1}",
                "relation.unmatched_ack" if not cand else "relation.ambiguous_ack",
                f"{ack.label} #{ack.frame_index} " + ("未找到字段匹配请求" if not cand else f"有 {len(cand)} 个候选请求"),
                "仅限当前文件范围；不推断未收到、超时或设备故障。",
                [ack.frame_index], authority="context"))
    for ev in rep.events:
        if ev.kind == "ack.general" and ev.data.get("ack"):
            a = ev.data["ack"]
            if a["known"] and a["result"] in (1, 2, 3):
                findings.append(Finding(
                    f"find:{len(findings)+1}", "ack.non_success_result", "attention",
                    f"通用应答结果：{a['result_label']}",
                    f"#{ev.frame_index} 结果码 {a['result']}；帧完整不等于业务成功。",
                    "ack.result_semantics@1", [ev.frame_index]))
            elif not a["known"]:
                findings.append(Finding(
                    f"find:{len(findings)+1}", "ack.result_unknown", "attention",
                    f"#{ev.frame_index} 通用应答结果码未定义",
                    f"结果码 {a['result']} 原值保留，不推断成功/失败。",
                    "ack.result_known@1", [ev.frame_index]))
    rep.findings = findings
    rep.relations = rep.relations
    # Aggregate unknowns by code + stable label/tag (not per occurrence).
    groups = {}
    for u in unknowns:
        key = u.code
        title = u.title
        if u.code.startswith("extension."):
            parts = title.split()
            key = (u.code, parts[1] if len(parts) > 1 else title)
        else:
            key = (u.code, title.split("仅有结构")[0].split("未配置")[0].strip())
        g = groups.setdefault(key, {"code": u.code, "label": key[1] if isinstance(key, tuple) else "",
                                    "count": 0, "frames": set(), "example": u,
                                    "candidate_ids": set(), "detail": u.detail})
        g["count"] += 1
        g["frames"].update(u.frame_ids)
        g["candidate_ids"].update(u.candidate_ids)
    rep.unknown_groups = []
    for g in sorted(groups.values(), key=lambda x: (-x["count"], x["code"], x["label"])):
        rep.unknown_groups.append({
            "code": g["code"], "label": g["label"], "count": g["count"],
            "frames": sorted(g["frames"]), "detail": g["detail"],
            "candidate_ids": sorted(g["candidate_ids"]),
        })
    # Overview distributions.
    positions = [e for e in rep.events if e.kind == "location.report"]
    unlocated = 0
    encrypted = 0
    alarm_frames = 0
    active_states = Counter()
    for ev in positions:
        by = {o.path: o for o in ev.observations}
        enc = bool(ev.data.get("encrypted"))
        encrypted += int(enc)
        if by.get("state.positioned") and not by["state.positioned"].value:
            unlocated += 1
        if by.get("alarm.active") and by["alarm.active"].value:
            alarm_frames += 1
        for o in ev.observations:
            if o.group == "state" and o.prominent:
                active_states[o.display] += 1
    cov = {
        "records_total": total_records, "text_payload_records": complete_text,
        "incomplete_text_records": incomplete_text,
        "non_protocol_records": len(rep.non_protocol_records),
        "context_records": context_records, "unparsed_records": unparsed_records,
        "frames_total": len(rep.events),
        "integrity_pass": sum(e.integrity == INTEGRITY_PASS for e in rep.events),
        "integrity_fail": sum(e.integrity == INTEGRITY_FAIL for e in rep.events),
        "integrity_incomplete": sum(e.integrity not in (INTEGRITY_PASS, INTEGRITY_FAIL) for e in rep.events),
        "semantic_rich": sum(e.modeled for e in rep.events),
        "semantic_reference": sum(e.semantic_level == "reference" for e in rep.events),
        "structural_only": sum(e.integrity == INTEGRITY_PASS and not e.modeled
                               and e.semantic_level != "reference" for e in rep.events),
        "relations_confirmed": len(rep.relations),
        "unknown_occurrences": sum(g["count"] for g in rep.unknown_groups),
        "unknown_types": len(rep.unknown_groups),
        "positions": len(positions), "positions_unlocated": unlocated,
        "positions_encrypted": encrypted, "positions_with_active_alarm": alarm_frames,
        "findings_error": sum(f.severity == "error" for f in findings),
        "findings_attention": sum(f.severity == "attention" for f in findings),
    }
    rep.coverage = cov
    if not rep.events:
        rep.exit_code = 2
    elif 1 in exit_codes or cov["findings_error"] or cov["integrity_fail"]:
        rep.exit_code = 1
    elif 3 in exit_codes or cov["integrity_incomplete"]:
        rep.exit_code = 3
    else:
        rep.exit_code = 0
    t2 = time.perf_counter()
    parts = []
    if cov["frames_total"] == 0:
        parts.append("未识别到协议帧")
    else:
        parts.append(f"{cov['integrity_pass']}/{cov['frames_total']} 帧完整通过")
        if cov["findings_error"]:
            parts.append(f"{cov['findings_error']} 项确定错误")
        if cov["integrity_incomplete"]:
            parts.append(f"{cov['integrity_incomplete']} 帧不完整/歧义")
        if cov["relations_confirmed"]:
            parts.append(f"{cov['relations_confirmed']} 组应答字段匹配")
        if cov["positions"] and unlocated:
            parts.append(f"位置{cov['positions']}条：" + (f"全部{unlocated}条未定位" if unlocated == cov["positions"] else f"{unlocated}条未定位"))
        if cov["unknown_types"]:
            parts.append(f"待解释 {cov['unknown_types']} 类（涉及 {cov['unknown_occurrences']} 次）")
        if cov["findings_attention"]:
            parts.append(f"{cov['findings_attention']} 项需注意")
    rep.headline = "；".join(parts) + "。"
    rep.timings_ms = {"decode+semantic_ms": round((t1 - t0) * 1000, 1),
                      "relations+aggregate_ms": round((t2 - t1) * 1000, 1)}
    return rep


def render_bulk_brief(rep: BulkReport) -> str:
    """Bounded overview for RTF/large files; never emits hundreds of rows."""
    meta = rep.format_meta or {}
    lines = [f"核对摘要｜报文校验解析工具 V{VERSION} 重构预览"]
    fmt = "RTF" if rep.input_format == "rtf" else "文本"
    size = rep.original_size or 0
    desc = f"{rep.source_name}（{fmt} {size}B"
    if meta.get("decoded_lines") is not None:
        desc += f" → {meta['decoded_lines']}行，{meta.get('encoding')}"
    desc += f"）｜快照 {rep.snapshot}"
    lines.append("范围：" + desc)
    lines.append("结论：" + rep.headline)
    for msg in rep.input_messages[:3]:
        lines.append("输入提示：" + msg)
    if rep.coverage.get("findings_error"):
        lines.append("")
        lines.append("确定错误")
        for f in rep.findings:
            if f.severity == "error":
                lines.append(f"  {f.title}（#{f.frame_ids[0] if f.frame_ids else '?'}）：{f.detail[:180]}")
    lines += ["", "核对概览"]
    counts = rep.category_counts()
    for name, n in counts.most_common():
        lines.append(f"  {name}  {n}")
    lines.append(f"  字段匹配  {len(rep.relations)} 组")
    cov = rep.coverage
    if cov.get("non_protocol_records") or cov.get("context_records"):
        lines.append(f"  上下文  {cov['non_protocol_records']} 条非协议数据记录、{cov['context_records']} 条内部日志；未参与帧判定")
    if cov.get("positions"):
        lines.append("")
        lines.append("位置汇报汇总")
        if cov["positions_unlocated"] == cov["positions"]:
            lines.append(f"  全部 {cov['positions'] } 条上报“未定位”；坐标仅为报文原值，不能当作有效定位。")
        else:
            lines.append(f"  未定位 {cov['positions_unlocated']}/{cov['positions']} 条；加密 {cov['positions_encrypted']} 条；定义报警位有置位 {cov['positions_with_active_alarm']} 条。")
    if rep.relations:
        kinds = Counter(r.label.split("→")[0].split("：")[0] + "→" + ("请求" if "→" in r.label else "?") for r in rep.relations)
        lines.append("")
        lines.append("字段匹配")
        pairings = Counter()
        for r in rep.relations:
            req = rep.event(int(r.request_event.split(":")[1]))
            ack = rep.event(int(r.response_event.split(":")[1]))
            pairings[(ack.label, req.label if req else "请求")] += 1
        for (a, qn), n in pairings.most_common():
            lines.append(f"  {a} → {qn}  {n} 组")
        lines.append("  仅证明应答字段指向请求；不证明业务处理成功、终端已收到或定位准确。")
    if rep.unknown_groups:
        lines += ["", "待解释（按标签聚合，不是帧损坏）"]
        for g in rep.unknown_groups[:16]:
            label = g["label"] or g["code"]
            if g["code"] == "extension.reserved":
                lines.append(f"  保留附加项 {label}：{g['count']} 帧（原始值保留；可看1078参考候选）")
            elif g["code"] == "extension.vendor":
                lines.append(f"  厂商自定义 {label}：{g['count']} 帧（语义未定义）")
            elif g["code"] == "semantic.not_modeled":
                lines.append(f"  仅结构解码：{label}（{g['count']} 帧）")
            else:
                lines.append(f"  {label}：{g['count']} 次")
        if len(rep.unknown_groups) > 16:
            lines.append(f"  …另有 {len(rep.unknown_groups)-16} 类，界面/JSON可查全量。")
    lines += ["", f"提示：完整逐帧读数、字段明细、原始字节请在 V{VERSION} 工作台或导出证据查看。"]
    return "\n".join(lines) + "\n"
