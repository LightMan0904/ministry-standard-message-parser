"""Build the evidence-linked, human-first InsightReport from raw decodes."""
from __future__ import annotations

import hashlib
import json

from .. import INSIGHT_SCHEMA_VERSION, PRODUCT_STAGE, VERSION
from ..diagnostics import (
    EXPERIMENTAL_COMBINATION, REFERENCE_ONLY, SOURCE_ERRATUM, UNKNOWN_ENUM,
    OLD_HEADER_NOT_PROVEN_2013,
)
from ..jt808.schemas import get_schema
from ..report import (
    BODY_FULL, BODY_PARTIAL, INTEGRITY_AMBIGUOUS, INTEGRITY_FAIL,
    INTEGRITY_INCOMPLETE, INTEGRITY_PASS, Report, bytes_hex, spaced_hex,
)
from .model import (
    Event, EvidenceRef, Finding, InsightReport, Relation, Unknown,
)
from .semantics import decode_general_ack, decode_position


def _direction(code):
    if code == "终端→平台":
        return "terminal_to_platform"
    if code == "平台→终端":
        return "platform_to_terminal"
    return "unknown"


def _snapshot(captures, protocol, version, profile):
    h = hashlib.sha256()
    h.update(f"{VERSION}|{protocol}|{version}|{profile}|".encode("utf-8"))
    for c in captures:
        h.update(bytes.fromhex(c.sha256))
        h.update(c.source_name.encode("utf-8", "surrogatepass"))
    return h.hexdigest()


class _Builder:
    def __init__(self, raw_report: Report, captures, protocol, version, profile):
        self.raw = raw_report
        self.captures = captures
        self.capture_map = {c.source_id: c for c in captures}
        self.protocol = protocol
        self.version = version
        self.profile = profile
        self.report = InsightReport(
            raw_report=raw_report, captures=captures, protocol=protocol,
            version=version, profile=profile,
            snapshot=_snapshot(captures, protocol, version, profile),
        )

    def add_finding(self, code, severity, title, detail, rule, frame_ids=None,
                    refs=None, certainty="confirmed", basis="protocol_rule"):
        fid = f"find:{len(self.report.findings) + 1}"
        obj = Finding(fid, code, severity, title, detail, rule,
                      list(frame_ids or []), list(refs or []), certainty, basis)
        self.report.findings.append(obj)
        return obj

    def add_unknown(self, code, title, detail, frame_ids=None, refs=None,
                    authority="unmodeled", impact="", candidate_ids=None):
        uid = f"unknown:{len(self.report.unknowns) + 1}"
        obj = Unknown(uid, code, title, detail, list(frame_ids or []),
                      list(refs or []), authority, impact, list(candidate_ids or []))
        self.report.unknowns.append(obj)
        return obj

    def build_events(self):
        for global_idx, f in enumerate(self.raw.frames, 1):
            idx = int(f.metadata.get("report_index", global_idx))
            source_id = int(f.metadata.get("source_id", 0))
            capture = self.capture_map.get(source_id)
            origin = capture.origin_for(f.wire_start, f.wire_end) if capture else []
            ev = Event(
                id=f"evt:{idx}", frame_index=idx,
                kind="frame.unparsed", label=f.message_name or "未识别帧",
                message_id=f.message_id, message_name=f.message_name,
                direction=_direction(f.direction), protocol=f.protocol,
                envelope=f.envelope, version=f.version,
                schema_profile=f.schema_profile, integrity=f.integrity,
                body_status=f.body_status, source_id=source_id,
                source_name=f.source, modeled=False,
                semantic_level="unparsed" if f.integrity != INTEGRITY_PASS else "structural_only",
                terminal_raw_hex=f.metadata.get("phone_raw_hex", ""),
                header_serial=f.metadata.get("serial"), origin=origin,
                raw_hex=bytes_hex(f.raw),
            )
            if ev.terminal_raw_hex:
                raw = bytes.fromhex(ev.terminal_raw_hex)
                nibbles = "".join(f"{b >> 4:X}{b & 0x0F:X}" for b in raw)
                ev.terminal_display = nibbles if all(c in "0123456789" for c in nibbles) else spaced_hex(raw)
            self.report.events.append(ev)
            # Raw diagnostics -> findings.
            for d in f.diagnostics:
                if d.severity == "error":
                    self.add_finding(
                        d.code, "error", "帧/消息体存在确定错误", d.message,
                        "raw.diagnostic@1", [idx],
                        [EvidenceRef("frame", f"frame:{idx}")], "confirmed", "direct")
                elif d.severity == "warning":
                    if d.code in (SOURCE_ERRATUM, OLD_HEADER_NOT_PROVEN_2013,
                                  REFERENCE_ONLY,
                                  EXPERIMENTAL_COMBINATION):
                        # Qualification text is carried by context/qualifiers,
                        # not counted as an anomaly.
                        continue
                    title = "提示：字段值需按原值理解" if d.code == UNKNOWN_ENUM else "存在需注意的结构/口径提示"
                    self.add_finding(d.code, "attention", title, d.message,
                                     "raw.diagnostic@1", [idx],
                                     [EvidenceRef("frame", f"frame:{idx}")])
                elif d.code in (REFERENCE_ONLY,
                                EXPERIMENTAL_COMBINATION):
                    ev.gaps.append(d.message)
            if ev.integrity != INTEGRITY_PASS or f.body_status != BODY_FULL:
                ev.gaps.extend([d.message for d in f.diagnostics if d.severity == "error"])
                if f.integrity == INTEGRITY_PASS and f.body_status != BODY_FULL:
                    self.add_unknown(
                        "semantic.structure_partial", "消息体未能完整解释",
                        "帧完整性通过，但消息体存在截断、歧义或未归属字节；不生成业务读数，请查看结构证据。",
                        [idx], [EvidenceRef("frame", f"frame:{idx}")], "pending",
                        "该帧不能用于完整语义判断。")
                continue
            if ev.protocol != "jt808" or ev.message_id is None:
                continue
            schema_version = f.metadata.get("schema_version")
            if ev.message_id == 0x0200 and schema_version in ("2013", "2019"):
                ev.kind = "location.report"
                ev.modeled = True
                ev.semantic_level = "rich"
                blocks = decode_position(ev, f, profile=f.schema_profile)
                self.report.candidates.extend(blocks)
            elif ev.message_id in (0x0001, 0x8001) and schema_version in ("2013", "2019"):
                ev.kind = "ack.general"
                ev.modeled = True
                ev.semantic_level = "rich"
                decode_general_ack(ev, f)
            elif ev.message_id in self._reference_ids():
                # 1078 report-for-approval signalling: draft reference semantics
                # only.  Never core facts; readings are reference observations.
                ev.kind = f"reference.{ev.message_id:04x}"
                ev.modeled = False
                ev.semantic_level = "reference"
                from .reference import decode_reference_signal
                decode_reference_signal(ev, f)
                if not any("1078" in g for g in ev.gaps):
                    ev.gaps.append("1078 报批稿参考语义（非正式标准符合性）")
            elif ev.message_id in self._registered_ids(schema_version):
                ev.kind = f"message.{ev.message_id:04x}"
                ev.modeled = False
                ev.semantic_level = "structural_only"
            else:
                ev.kind = f"message.{ev.message_id:04x}"
                ev.gaps.append("未收录消息ID或当前口径不支持其语义解释")

    def _reference_ids(self) -> frozenset[int]:
        from ..jt1078.signaling import NEW_MESSAGE_IDS
        return NEW_MESSAGE_IDS

    def _registered_ids(self, schema_version):
        from ..jt808.schemas import REGISTRY
        return {mid for ver, mid in REGISTRY if ver == schema_version}

    def build_unknowns(self):
        for ev in self.report.events:
            if ev.integrity != INTEGRITY_PASS:
                continue
            exts = ev.data.get("extensions") or []
            for ext in exts:
                tag = ext.get("tag")
                if tag is None:
                    continue
                off, span = ext.get("offset", 0), ext.get("span", 0)
                refs = [EvidenceRef("field", f"frame:{ev.frame_index}:decoded:{off}:{off + span}"),
                        EvidenceRef("frame", f"frame:{ev.frame_index}", f"原帧包含附加项0x{tag:02X}")]
                candidate_ids = [b.id for b in self.report.candidates
                                 if b.event_id == ev.id and any(
                                     o.extra.get("tag") == f"0x{tag:02X}" for o in b.observations)]
                if ext["kind"] == "core_reserved":
                    title = f"附加项 0x{tag:02X} 在核心标准中为保留 ID"
                    detail = (f"TLV 声明长度 {ext['length']}，值 {ext['value_hex'] or '（空）'}。"
                              "2019 核心标准未定义其业务含义，原样保留，不代表帧损坏。")
                    if candidate_ids:
                        detail += " 存在 1078 报批稿参考候选解释，见候选视图；核心事实不变。"
                    self.add_unknown("extension.reserved", title, detail,
                                     [ev.frame_index], refs, "core_reserved",
                                     "该附加项不进入核心报警/健康/位置结论。", candidate_ids)
                elif ext["kind"] == "vendor":
                    self.add_unknown(
                        "extension.vendor", f"附加项 0x{tag:02X} 为厂商自定义",
                        f"TLV 声明长度 {ext['length']}，原始值 {ext['value_hex'] or '（空）'}；语义、端序、单位未定义，不解读。全0也不等于无报警/无故障。",
                        [ev.frame_index], refs, "vendor", "厂商自定义内容未解释，不用于健康结论。")
                elif ext["kind"] in ("unknown", "vendor_extension_length", "truncated", "malformed"):
                    self.add_unknown(
                        "extension.unknown", f"附加项 0x{tag:02X} 未解释",
                        f"长度/原始值 {ext.get('raw_hex', ext.get('value_hex', ''))}；按原始字节保留。",
                        [ev.frame_index], refs, "unknown", "该扩展未解释。")
                elif ext["kind"] == "known_unmodeled":
                    self.add_unknown(
                        "extension.not_modeled", f"附加项 0x{tag:02X} 尚未配置业务摘要",
                        f"值 {ext.get('value_hex', '') or '（空）'}；结构层已保留，当前首屏不猜其业务含义。",
                        [ev.frame_index], refs, "unmodeled", "可在字段明细查看原始值。")
            if (ev.integrity == INTEGRITY_PASS and ev.semantic_level == "reference"):
                # 1078 draft reference readings are generated already; this is
                # not an unexplained structural-only gap.
                continue
            if ev.integrity == INTEGRITY_PASS and not ev.modeled:
                if ev.body_status == BODY_FULL:
                    code, title = "semantic.not_modeled", f"{ev.label}仅有结构解码"
                    detail = ("该消息类型已完成帧/字段结构解码，但当前版本尚未配置业务读数规格；"
                              "不会编造关键读数。")
                else:
                    code, title = "semantic.not_modeled", f"{ev.label}未配置业务语义且原始保留"
                    detail = ("帧完整性通过，但消息ID/版本/档位未形成已支持的消息体解释；"
                              "原始体保留，不生成业务读数，也不判帧损坏。")
                self.add_unknown(
                    code, title, detail,
                    [ev.frame_index], [EvidenceRef("frame", f"frame:{ev.frame_index}")],
                    "unmodeled", "可查看结构字段（如有）与原始字节；不生成业务结论。")
        # Log residuals and incomplete payload records.
        for cap in self.captures:
            for rec in cap.records:
                if rec.kind in ("unparsed", "text_context"):
                    self.add_unknown(
                        "log.unparsed_line", f"{rec.record_id} 未识别为协议 payload",
                        f"原文保留：{rec.raw_text[:160]}", [], [EvidenceRef("log_line", f"{cap.source_name}:{rec.record_id}")],
                        "log_context", "该行未进入协议字节，不参与结论。")
                if rec.kind == "text_payload" and not rec.complete:
                    self.add_finding(
                        "log.record_incomplete", "attention", "日志记录与声明长度不一致或未完成",
                        f"{rec.record_id} {rec.function_raw or '载荷记录'}：" + "；".join(rec.diagnostics),
                        "log_record.consistency@1", [], [EvidenceRef("log_line", f"{cap.source_name}:{rec.record_id}")],
                        "confirmed", "log_rule")

    def build_relations(self):
        ack_events = [e for e in self.report.events
                      if e.kind == "ack.general" and e.modeled and e.data.get("ack")]
        for ack_ev in ack_events:
            ack = ack_ev.data["ack"]
            target_name = ""
            sch = get_schema("2019" if ack_ev.version == "2019" else "2013", ack["response_id"])
            if sch:
                target_name = sch.name
            # Enrich the display only when a name is confirmed by the schema registry.
            for o in ack_ev.observations:
                if o.path == "ack.message_id":
                    if target_name:
                        o.display = f"{ack['response_id_hex']}（{target_name}）"
                        o.extra["target_name"] = target_name
            want_dir = "terminal_to_platform" if ack["platform"] else "platform_to_terminal"
            candidates = [
                req for req in self.report.events
                if req.id != ack_ev.id and req.integrity == INTEGRITY_PASS
                and req.source_id == ack_ev.source_id
                and req.direction == want_dir
                and req.message_id == ack["response_id"]
                and req.header_serial == ack["serial"]
                and req.terminal_raw_hex and req.terminal_raw_hex == ack_ev.terminal_raw_hex
                and req.version == ack_ev.version
            ] if ack["known"] else []
            boundary = ("字段匹配仅说明应答体中的应答流水号/应答ID指向该请求，且当前输入、同来源、同终端标识、同版本下仅出现一个候选；"
                        "不代表平台业务处理成功、终端已收到或定位准确，也不用于计算时延。")
            for req in candidates:
                status = "confirmed" if len(candidates) == 1 else "candidate"
                label = (f"字段匹配：{ack_ev.label} #{ack_ev.frame_index} → {req.label} #{req.frame_index}"
                         if status == "confirmed" else
                         f"候选字段匹配：{ack_ev.label} #{ack_ev.frame_index} → {req.label} #{req.frame_index}（未唯一确定）")
                rid = f"rel:{len(self.report.relations) + 1}"
                self.report.relations.append(Relation(
                    id=rid, type="ack_of", request_event=req.id, response_event=ack_ev.id,
                    status=status, label=label, fields={
                        "terminal_raw_hex_equal": True,
                        "request_header_serial": req.header_serial,
                        "ack_serial": ack["serial"],
                        "request_message_id": f"0x{req.message_id:04X}",
                        "ack_response_id": ack["response_id_hex"],
                        "ack_result_code": ack["result"],
                        "ack_result_label": ack["result_label"],
                        "request_before_response_in_input": req.frame_index < ack_ev.frame_index,
                        "candidate_count": len(candidates),
                    }, boundary=boundary,
                    refs=[EvidenceRef("relation", f"{req.id}->{ack_ev.id}",
                                      "应答流水号、应答ID、方向、终端标识和版本字段一致")]))
            if not candidates:
                self.add_unknown(
                    "relation.unmatched_ack", f"{ack_ev.label} 未找到字段匹配的请求",
                    "本输入范围内没有完整性通过、方向/终端标识/版本一致且流水号与消息ID对上的请求；"
                    "可能请求不在输入中、被截断或不支持。不能据此说平台/终端没有收到或超时。",
                    [ack_ev.frame_index], [EvidenceRef("frame", f"frame:{ack_ev.frame_index}")],
                    "context", "该应答的指向对象未在本输入内确定。")
            # Result-code findings: structure pass never means business success.
            if not ack["known"]:
                self.add_finding(
                    "ack.result_unknown", "attention", "通用应答结果码未定义",
                    f"结果码 {ack['result']} 不在当前版本已定义集合，原值保留，不推断成功/失败。",
                    "ack.result_known@1", [ack_ev.frame_index],
                    [EvidenceRef("frame", f"frame:{ack_ev.frame_index}")], "indeterminate", "protocol_rule")
            elif ack["result"] in (1, 2, 3) or (ack["result"] == 4 and ack["platform"]):
                if ack["result"] == 4:
                    sev, title = "info", "平台返回报警处理确认"
                    detail = "结果码4表示报警处理确认，不等同于其他通用成功/失败；只记录协议枚举。"
                else:
                    sev, title = "attention", f"通用应答结果：{ack['result_label']}"
                    detail = (f"结果码 {ack['result']}（{ack['result_label']}）。帧完整性通过不等于业务成功；"
                              "需按设备/平台协议继续定位。")
                self.add_finding("ack.non_success_result", sev, title, detail,
                                 "ack.result_semantics@1", [ack_ev.frame_index],
                                 [EvidenceRef("frame", f"frame:{ack_ev.frame_index}")])

    def build_consistency(self):
        for ev in self.report.events:
            if ev.kind != "location.report" or not ev.data.get("motion_state_comparable"):
                continue
            speed_obs = next((o for o in ev.observations if o.path == "motion.speed"), None)
            if speed_obs is None or ev.data.get("encrypted"):
                continue
            try:
                speed_zero = float(speed_obs.value) == 0.0
            except Exception:
                continue
            stopped = bool(ev.data.get("motion_stopped"))
            if speed_zero and stopped:
                self.add_finding(
                    "consistency.zero_speed_stopped", "info",
                    "读数相互吻合：速度为0.0 km/h，状态为停止",
                    "这里只比较本帧设备上报的速度字段与2019状态bit22，不证明实际静止、发动机熄火或位置精度。",
                    "speed_motion_consistency@1", [ev.frame_index],
                    [EvidenceRef("field", f"frame:{ev.frame_index}:decoded:35:2")],
                    "confirmed", "heuristic_check")
            elif speed_zero != stopped:
                self.add_finding(
                    "consistency.speed_motion_diff", "attention",
                    "速度与行驶状态读数不一致，建议复核",
                    "速度字段与2019状态bit22不一致；可能来自采样时序或状态更新，仅作提示，不判协议错误。",
                    "speed_motion_consistency@1", [ev.frame_index],
                    [EvidenceRef("field", f"frame:{ev.frame_index}:decoded:35:2")],
                    "candidate", "heuristic_check")

    def finish(self):
        self.build_events()
        self.build_unknowns()
        self.build_relations()
        self.build_consistency()
        r = self.report
        cov = {
            "frames_total": len(r.raw_report.frames),
            "integrity_pass": sum(e.integrity == INTEGRITY_PASS for e in r.events),
            "integrity_fail": sum(e.integrity == INTEGRITY_FAIL for e in r.events),
            "integrity_incomplete": sum(e.integrity == INTEGRITY_INCOMPLETE for e in r.events),
            "integrity_ambiguous": sum(e.integrity == INTEGRITY_AMBIGUOUS for e in r.events),
            "semantic_rich": sum(e.semantic_level == "rich" for e in r.events),
            "semantic_reference": sum(e.semantic_level == "reference" for e in r.events),
            "semantic_structural_only": sum(e.semantic_level == "structural_only" for e in r.events),
            "semantic_unparsed": sum(e.semantic_level == "unparsed" for e in r.events),
            "relations_confirmed": sum(x.status == "confirmed" for x in r.relations),
            "relations_candidates": sum(x.status == "candidate" for x in r.relations),
            "findings_error": len(r.errors()),
            "findings_attention": len(r.attentions()),
            "unknowns": len(r.unknowns),
            "reference_candidate_events": len({b.event_id for b in r.candidates}),
            "log_text_records": sum(c.summary()["text_records"] for c in r.captures),
            "log_context_records": sum(c.summary()["context_records"] for c in r.captures),
            "log_unparsed_records": sum(c.summary()["unparsed_records"] for c in r.captures),
            "noise_regions": len(r.raw_report.noise),
        }
        r.coverage = cov
        total = cov["frames_total"]
        if total == 0:
            r.headline = "未识别到可核对的帧；未形成协议结论。"
            return r
        parts = []
        if cov["integrity_fail"] or cov["findings_error"]:
            parts.append(f"发现 {cov['findings_error']} 项确定错误")
            parts.append(f"完整性通过 {cov['integrity_pass']}/{total} 帧")
        elif cov["integrity_incomplete"] or cov["integrity_ambiguous"]:
            parts.append(f"{total} 帧中 {cov['integrity_pass']} 帧完整；{total - cov['integrity_pass']} 帧未闭合或存在歧义")
        else:
            parts.append(f"{total} 帧结构与校验通过")
            if cov["semantic_structural_only"] or cov["semantic_unparsed"]:
                parts.append(f"{cov['semantic_structural_only'] + cov['semantic_unparsed']} 帧仅有结构/未解释")
        if cov["relations_confirmed"]:
            parts.append(f"{cov['relations_confirmed']} 组请求—应答字段匹配")
        elif any(e.kind == "ack.general" for e in r.events):
            parts.append("未找到字段匹配的应答（仅限本输入）")
        if cov["unknowns"]:
            parts.append(f"{cov['unknowns']} 项内容需进一步解释")
        if cov["findings_attention"]:
            parts.append(f"{cov['findings_attention']} 项需注意")
        if cov["semantic_reference"]:
            parts.append(f"{cov['semantic_reference']} 帧按 1078 报批稿参考语义")
        r.headline = "；".join(parts) + "。"
        return r


def build_insight(raw_report: Report, captures, *, protocol="auto", version="auto",
                  profile="core") -> InsightReport:
    return _Builder(raw_report, captures, protocol, version, profile).finish()
