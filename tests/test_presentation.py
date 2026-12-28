# -*- coding: utf-8 -*-
"""Pure-logic unit tests for msgcheck.presentation (no Qt imports)."""
from __future__ import annotations

import dataclasses
import sys
import unittest

from msgcheck.capture import capture_from_raw, capture_from_text
from msgcheck.insight.bulk import BulkReport, analyze_capture
from msgcheck.insight.export import build_export_insight, export_json_text
from msgcheck.insight.model import EvidenceRef, InsightReport
from msgcheck.insight.render import render_json_v2
from msgcheck.presentation import (
    BYTE_DELIMITER_NOTE,
    DIRECTION_TEXT,
    EMPTY_QUERY,
    FIELD_ALIASES,
    HEX_WIDTH,
    READING_GROUPS,
    STATUS_QUERY_ALIASES,
    STATUS_RANK,
    STATUS_TEXT,
    UNKNOWN_MORE_LIMIT,
    ByteMaps,
    EventDetail,
    FieldRow,
    HexRow,
    MetricChip,
    Overview,
    OverviewRow,
    Query,
    ReadingRow,
    Term,
    build_byte_maps,
    build_empty_chips,
    build_event_detail,
    build_field_rows,
    build_hex_rows,
    build_metric_chips,
    build_overview,
    build_reading_rows,
    build_row_views,
    compact_headline,
    event_status,
    field_for_byte,
    field_offset_text,
    filter_description,
    find_field_for_span,
    find_reading_for_span,
    header_text,
    hex_dump_text,
    hex_note_for_byte,
    hex_note_for_field,
    key_line_text,
    map_span,
    matches_filter,
    matches_query,
    no_frames_banner,
    origin_text,
    parse_query,
    primary_span_to_raw_span,
    raw_span_to_primary_span,
    span_from_refs,
    spaced_hex_bytes,
    summary_tone,
    terminal_short,
    unknown_group_display,
    wire_span_from_refs,
)
from msgcheck.samples import sample_legacy_log
from tests.builders import frame808
from tests.test_insight import (
    synthetic_log,
    synthetic_position_body,
    wrap_hex,
)

PHONE = "01234567890123456789"


def rich_demo_log() -> str:
    """12-record synthetic demo log used by the presentation tests.

    Same shape as tests/gui_fixtures.rich_demo_log(); duplicated here so
    test_presentation stays independent of the GUI fixture module.
    """
    lines = []

    def rec(name, data, declare_delta=0):
        out = [f"DEMO 10:00:01 Text  {name}.Len={len(data) + declare_delta},"
               "Addr=0x1234,0,Data="]
        out += [f"DEMO 10:00:01 Text  {c}" for c in wrap_hex(data)]
        return out

    def frame(msg_id, body=b"", serial=1, **kw):
        return frame808(msg_id, body, version="2019", phone=PHONE,
                        serial=serial, **kw)

    lines += rec("DEMO_SEND", frame(
        0x0200, synthetic_position_body(status=0x00080003, extras=True),
        serial=24))
    lines += rec("DEMO_RECV", frame(
        0x8001, (24).to_bytes(2, "big") + (0x0200).to_bytes(2, "big") + b"\x00",
        serial=99))
    lines += rec("DEMO_SEND", frame(
        0x0200, synthetic_position_body(status=0x00080001, lat=0, lon=0,
                                       extras=False), serial=25))
    lines += rec("DEMO_RECV", frame(
        0x8001, (25).to_bytes(2, "big") + (0x0200).to_bytes(2, "big") + b"\x01",
        serial=100))
    lines += rec("DEMO_SEND", frame(
        0x0200, synthetic_position_body(alarm=1, status=0x00080002, speed=600,
                                       direction=90, extras=True), serial=26))
    lines += rec("DEMO_RECV", frame(
        0x8001, (26).to_bytes(2, "big") + (0x0200).to_bytes(2, "big") + b"\x00",
        serial=101))
    lines += rec("DEMO_RECV", frame(0x8300, b"\x01" + b"DEMO TEXT", serial=7))
    lines += rec("DEMO_SEND", frame(
        0x0001, (7).to_bytes(2, "big") + (0x8300).to_bytes(2, "big") + b"\x00",
        serial=20))
    lines += rec("DEMO_SEND", frame(0x9208, b"\x00\x01", serial=1))
    lines += rec("DEMO_SEND", frame(0x0002, b"", serial=3))
    lines += rec("DEMO_SEND", frame(
        0x0200, synthetic_position_body(status=0x00080003, extras=False),
        serial=28, bad_checksum=True))
    lines += rec("DEMO_SEND", frame(
        0x0200, synthetic_position_body(status=0x00080003, extras=False),
        serial=29), declare_delta=-9)
    lines.append("DEMO 10:00:01 Hand  命令7A 长度5B 跟踪@RE,RPC out gprs "
                 "packet len=102 Result=1 校验84")
    lines.append("DEMO 10:00:01 Handset 内部状态快照（合成）")
    lines.append("DEMO 10:00:02 Text  DEMO_CFG.Len=8,Addr=0x1234,0,Data="
                 "4142434445464748")
    return "\n".join(lines) + "\n"


def _analyze(text: str, *, protocol: str = "auto", source_name: str = "demo"):
    cap = capture_from_text(text, source_name, 1)
    return cap, analyze_capture(cap, protocol=protocol)


def _no_frames_bulk() -> BulkReport:
    rep = BulkReport(source_name="none")
    rep.coverage = {
        "frames_total": 0, "text_payload_records": 0,
        "incomplete_text_records": 0, "non_protocol_records": 0,
        "context_records": 0, "unparsed_records": 0,
    }
    return rep


class PresentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rich_cap, cls.rich_rep = _analyze(rich_demo_log(), source_name="rich.log")
        cls.rich_rows = build_row_views(cls.rich_rep)
        cls.syn_cap, cls.syn_rep = _analyze(synthetic_log()[0])

    # -- helpers -----------------------------------------------------------
    def _row(self, frame_index):
        return next(r for r in self.rich_rows if r.frame_index == frame_index)

    def _detail(self, frame_index):
        return build_event_detail(self.rich_rep, self.rich_rep.event(frame_index))

    # -- 1. rows -----------------------------------------------------------
    def test_rows_status_key_lines_and_flags(self):
        rows = self.rich_rows
        self.assertEqual(len(rows), 11)
        self.assertEqual(
            {r.frame_index: r.status for r in rows},
            {1: "ok", 2: "ok", 3: "ok", 4: "attention", 5: "attention",
             6: "ok", 7: "attention", 8: "ok", 9: "attention",
             10: "structural", 11: "fail"})
        self.assertEqual(STATUS_TEXT, {"ok": "完整", "attention": "注意",
                                       "fail": "校验失败", "structural": "仅结构",
                                       "reference": "参考"})
        self.assertEqual(STATUS_RANK,
                         {"fail": 0, "attention": 1, "structural": 2,
                          "reference": 3, "ok": 4})
        self.assertEqual(DIRECTION_TEXT,
                         {"terminal_to_platform": "终端→平台",
                          "platform_to_terminal": "平台→终端", "unknown": "—"})

        r1 = self._row(1)
        self.assertEqual(
            r1.key_line,
            "北纬 12.345678° · 东经 98.765432° · 0.0 km/h · ACC 开 · 空车 · "
            "使用北斗卫星定位 · 停止")
        self.assertEqual(r1.direction_text, "终端→平台")
        self.assertEqual(r1.message_id_text, "0x0200")
        self.assertEqual(r1.serial_text, "24")
        self.assertEqual(r1.origin_text, "DEMO_SEND L1")
        self.assertEqual(r1.origin_line, 1)
        self.assertEqual(r1.status_text, "完整")
        self.assertTrue(r1.integrity_pass)
        self.assertTrue(r1.is_location)
        self.assertFalse(r1.unlocated)
        self.assertFalse(r1.has_alarm)

        r2 = self._row(2)
        self.assertEqual(r2.key_line, "应答流水 24 → 0x0200 · 0（成功/确认）")
        self.assertEqual(r2.direction_text, "平台→终端")
        self.assertEqual(r2.serial_text, "99")
        self.assertEqual(r2.origin_text, "DEMO_RECV L7")
        self.assertTrue(r2.matched)
        self.assertFalse(r2.unmatched)

        r3 = self._row(3)
        self.assertEqual(
            r3.key_line,
            "未定位 · 0.0 km/h · ACC 开 · 空车 · 使用北斗卫星定位 · 停止 · 坐标仅原值")
        self.assertNotIn("北纬 0.0", r3.key_line)
        self.assertTrue(r3.unlocated)

        r4 = self._row(4)
        self.assertEqual(r4.status, "attention")
        self.assertEqual(r4.key_line, "应答流水 25 → 0x0200 · 1（失败）")
        self.assertTrue(r4.has_attention_finding)

        r5 = self._row(5)
        self.assertEqual(
            r5.key_line,
            "北纬 12.345678° · 东经 98.765432° · 60.0 km/h · ACC 关 · 空车 · "
            "使用北斗卫星定位 · 停止 · 报警：紧急报警")
        self.assertTrue(r5.has_alarm)
        self.assertFalse(r5.unlocated)

        for fi in (7, 9, 10):
            self.assertEqual(self._row(fi).key_line, "仅结构解码，无业务摘要")

        r11 = self._row(11)
        self.assertEqual(r11.status, "fail")
        self.assertTrue(r11.key_line.startswith("未通过完整性：异或校验计算"))
        self.assertTrue(r11.has_error_finding)

        self.assertEqual([r.frame_index for r in rows if r.matched],
                         [2, 4, 6, 8])
        self.assertFalse(any(r.unmatched for r in rows))
        self.assertEqual([r.frame_index for r in rows if r.unlocated], [3])
        self.assertEqual([r.frame_index for r in rows if r.has_alarm], [5])
        self.assertIn("extension.reserved:0x14", r1.unknown_keys)
        self.assertNotIn("relation.unmatched_ack:",
                         tuple(k for k in r1.unknown_keys))
        self.assertEqual(r2.relation_ids, ("rel:1",))
        self.assertEqual(r1.relation_ids, ("rel:1",))

        # search blob is lower-cased and includes key readings and findings
        self.assertIn("0x0200", r1.search_blob)
        self.assertIn("位置信息汇报", r1.search_blob)
        self.assertEqual(r1.search_blob, r1.search_blob.lower())
        self.assertIn("0x14", r1.search_blob)
        self.assertIn("extension.reserved", r1.search_blob)
        self.assertIn("读数相互吻合", r1.search_blob)
        self.assertIn("失败", r4.search_blob)

        # terminal_short
        self.assertEqual(terminal_short("01234567890123456789"), "0123…6789")
        self.assertEqual(terminal_short(""), "—")
        self.assertEqual(terminal_short("123456789012"), "123456789012")
        self.assertEqual(terminal_short("1234567890123"), "1234…0123")
        self.assertEqual(r1.terminal_short, "0123…6789")
        self.assertEqual(r1.terminal_display, PHONE)

        # origin_text edge cases
        ev = self.rich_rep.event(1)
        self.assertEqual(origin_text(dataclasses.replace(ev, origin=[])),
                         "来源未知")
        self.assertEqual(
            origin_text(dataclasses.replace(ev, origin=[{"function_raw": "X"}])),
            "X")
        self.assertEqual(
            origin_text(dataclasses.replace(
                ev, origin=[{"category": "Text", "header_line": 4}])),
            "Text L4")

        # ack with undefined result
        _, rep200 = _analyze(synthetic_log(ack_result=200)[0])
        rows200 = build_row_views(rep200)
        self.assertEqual(rows200[1].key_line,
                         "应答流水 24 → 0x0200 · 200（未定义结果）")
        self.assertEqual(rows200[1].status, "attention")

        # ack without matching request (audit B6): unmatched does not alter status
        _, rep_mis = _analyze(synthetic_log(ack_id=0x0002)[0])
        rows_mis = build_row_views(rep_mis)
        self.assertTrue(rows_mis[1].unmatched)
        self.assertFalse(rows_mis[1].matched)
        self.assertEqual(rows_mis[1].status, "ok")
        self.assertEqual(rows_mis[0].status, "ok")
        self.assertFalse(rows_mis[0].matched)
        self.assertFalse(rows_mis[0].unmatched)
        self.assertEqual({r.frame_index for r in rows_mis if r.matched}, set())

        # single bad-checksum frame
        bad = frame808(0x0200, synthetic_position_body(extras=False),
                       version="2019", phone=PHONE, serial=24,
                       bad_checksum=True)
        _, rep_bad = _analyze(bad.hex())
        row_bad = build_row_views(rep_bad)[0]
        self.assertEqual(row_bad.status, "fail")
        self.assertTrue(row_bad.key_line.startswith("未通过完整性："))

        # structural-only heartbeat
        hb = frame808(0x0002, b"", version="2019")
        _, rep_hb = _analyze(hb.hex())
        row_hb = build_row_views(rep_hb)[0]
        self.assertEqual(row_hb.status, "structural")
        self.assertEqual(row_hb.key_line, "仅结构解码，无业务摘要")
        self.assertFalse(row_hb.modeled)

        # event_status priority: integrity/error > attention > structural
        ev1 = self.rich_rep.event(1)
        self.assertEqual(event_status(ev1, error_frames=set(),
                                      attention_frames=set()), "ok")
        self.assertEqual(event_status(ev1, error_frames={1},
                                      attention_frames={1}), "fail")
        self.assertEqual(event_status(ev1, error_frames=set(),
                                      attention_frames={1}), "attention")

        # empty observations for modelled fallback
        ev_fallback = dataclasses.replace(
            self.rich_rep.event(1), kind="message.9999",
            observations=[])
        self.assertEqual(key_line_text(ev_fallback), "无摘要")

        # ack missing fields
        ev_ack_empty = dataclasses.replace(self.rich_rep.event(2), data={})
        self.assertEqual(key_line_text(ev_ack_empty), "应答字段缺失")

    # -- 2. query ----------------------------------------------------------
    def test_query_parse_and_match(self):
        self.assertTrue(EMPTY_QUERY.is_empty)
        self.assertTrue(parse_query("").is_empty)
        self.assertTrue(parse_query("   ").is_empty)
        q = parse_query("类型:位置 ID:0x0200 状态:注意")
        self.assertEqual([(t.field, t.value) for t in q.terms],
                         [("type", "位置"), ("id", "0x0200"), ("status", "注意")])
        self.assertEqual([t.raw for t in q.terms],
                         ["类型:位置", "ID:0x0200", "状态:注意"])
        q2 = parse_query("状态：错误")
        self.assertEqual(q2.terms, (Term("status", "错误", "状态：错误"),))
        q3 = parse_query("foo:bar")
        self.assertEqual(q3.terms, (Term(None, "foo:bar", "foo:bar"),))
        self.assertEqual(parse_query("ID:").terms,
                         (Term(None, "id:", "ID:"),))
        self.assertEqual(parse_query("ID:0x").terms,
                         (Term("id", "0x", "ID:0x"),))
        self.assertEqual(parse_query("a\u3000b").terms[1].value, "b")
        self.assertEqual(FIELD_ALIASES["类型"], "type")
        self.assertEqual(STATUS_QUERY_ALIASES["校验失败"], "fail")
        self.assertIsInstance(q, Query)

        def hits(qtext):
            query = parse_query(qtext)
            return [r.frame_index for r in self.rich_rows
                    if matches_query(r, query)]

        self.assertEqual(hits("0x0200"), [1, 2, 3, 4, 5, 6, 11])
        self.assertEqual(hits("状态:错误"), [11])
        self.assertEqual(hits("状态:注意"), [4, 5, 7, 9])
        self.assertEqual(hits("状态:完整"), [1, 2, 3, 6, 8])
        self.assertEqual(hits("状态:仅结构"), [10])
        self.assertEqual(hits("状态:未定位"), [3])
        self.assertEqual(hits("状态:报警"), [5])
        self.assertEqual(hits("类型:位置"), [1, 3, 5])
        self.assertEqual(hits("类型:位置信息汇报"), [1, 3, 5])
        self.assertEqual(hits("ID:200"), [1, 3, 5, 11])
        self.assertEqual(hits("ID:0x0200"), [1, 3, 5, 11])
        self.assertEqual(hits("id:0X0200"), [1, 3, 5, 11])
        self.assertEqual(hits("ID:0x"), [])
        self.assertEqual(hits("ID:"), [])
        self.assertEqual(hits("ID:0"), [])
        self.assertEqual(hits("ID:0000"), [])
        self.assertEqual(hits("流水:24"), [1])
        self.assertEqual(hits("流水:99"), [2])
        self.assertEqual(hits("终端:0123"),
                         [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
        self.assertEqual(hits("终端:deadbeef"), [])
        self.assertEqual(hits("类型:位置 状态:完整"), [1, 3])
        self.assertEqual(hits("状态:不存在"), [])
        self.assertEqual(hits("FOO"), [])
        self.assertEqual(hits(""), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
        self.assertTrue(all(matches_query(r, EMPTY_QUERY)
                            for r in self.rich_rows))

        # ID:0x / ID:0 must not match a row without message id
        no_id = dataclasses.replace(self.rich_rows[0], message_id=None,
                                    message_id_text="")
        for qtext in ("ID:0x", "ID:0", "ID:", "ID:0x0200"):
            self.assertFalse(matches_query(no_id, parse_query(qtext)), qtext)

        # matches_filter
        def filtered(key):
            return [r.frame_index for r in self.rich_rows
                    if matches_filter(r, key)]

        self.assertEqual(filtered(None),
                         [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
        self.assertEqual(filtered("status:attention"), [4, 5, 7, 9])
        self.assertEqual(filtered("status:fail"), [11])
        self.assertEqual(filtered("status:structural"), [10])
        self.assertEqual(filtered("status:ok"), [1, 2, 3, 6, 8])
        self.assertEqual(filtered("finding:attention"), [4, 5, 7, 9])
        self.assertEqual(filtered("finding:error"), [11])
        self.assertEqual(filtered("integrity:pass"),
                         [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertEqual(filtered("matched"), [2, 4, 6, 8])
        self.assertEqual(filtered("unmatched"), [])
        self.assertEqual(filtered("unlocated"), [3])
        self.assertEqual(filtered("alarm"), [5])
        self.assertEqual(filtered("location"), [1, 3, 5])
        self.assertEqual(filtered("unknown"), [1, 5, 7, 9, 10])
        self.assertEqual(filtered("unknown:extension.reserved:0x14"), [1, 5])
        self.assertEqual(
            filtered("unknown:semantic.not_modeled:终端心跳"), [10])
        self.assertEqual(filtered("type:位置信息汇报"), [1, 3, 5])
        self.assertEqual(filtered("type:平台通用应答"), [2, 4, 6])
        self.assertEqual(filtered("type:终端通用应答"), [8])
        self.assertEqual(filtered("nonsense"), [])
        self.assertEqual(filtered("status:whatever"), [])

        # unmatched ack (synthetic_log ack_id=0x0002)
        _, rep_mis = _analyze(synthetic_log(ack_id=0x0002)[0])
        rows_mis = build_row_views(rep_mis)
        self.assertEqual([r.status for r in rows_mis], ["ok", "ok"])
        self.assertTrue(matches_filter(rows_mis[1], "unmatched"))
        self.assertEqual(
            [r.frame_index for r in rows_mis if matches_filter(r, "unmatched")],
            [2])
        self.assertEqual(
            [r.frame_index for r in rows_mis if matches_filter(r, "status:ok")],
            [1, 2])
        self.assertEqual(
            [r.frame_index for r in rows_mis if matches_filter(r, "matched")],
            [])

    # -- 3. overview -------------------------------------------------------
    def test_overview_groups_counts_and_cards(self):
        ov = build_overview(self.rich_rows, self.rich_rep)
        self.assertIsInstance(ov, Overview)
        self.assertEqual([g.title for g in ov.groups],
                         ["消息类型", "帧状态", "字段匹配", "位置 / 报警",
                          "待解释标签（按标签聚合）"])
        self.assertEqual([g.key for g in ov.groups],
                         ["type", "status", "relation", "position", "unknown"])
        self.assertEqual(filter_description("status:fail"), "校验失败")
        self.assertEqual(filter_description("status:attention"), "需注意帧")
        self.assertEqual(filter_description("status:structural"), "仅结构解码")
        self.assertEqual(filter_description("status:ok"), "完整通过")
        self.assertEqual(filter_description("integrity:pass"), "完整")
        self.assertEqual(filter_description("finding:error"), "确定错误")
        self.assertEqual(filter_description("finding:attention"), "注意发现项")
        self.assertEqual(filter_description("matched"), "已匹配应答")
        self.assertEqual(filter_description("unmatched"), "未匹配应答")
        self.assertEqual(filter_description("location"), "位置汇报")
        self.assertEqual(filter_description("unlocated"), "未定位")
        self.assertEqual(filter_description("alarm"), "活动报警位")
        self.assertEqual(filter_description("unknown"), "待解释")
        self.assertEqual(filter_description("unknown:extension.reserved:0x14"),
                         "待解释：保留 0x14")
        self.assertEqual(filter_description("unknown:a:b:c"), "待解释：b:c")
        self.assertEqual(filter_description("unknown:x"), "筛选")
        self.assertEqual(filter_description("type:位置信息汇报"), "类型：位置信息汇报")
        self.assertIsNone(ov.active_filter)
        self.assertIsNone(ov.empty_message)

        type_rows = ov.groups[0].rows
        self.assertIsInstance(type_rows[0], OverviewRow)
        self.assertEqual(type_rows[0].label, "全部消息")
        self.assertEqual(type_rows[0].count, 11)
        self.assertIsNone(type_rows[0].filter_key)
        self.assertEqual(type_rows[0].kind, "all")
        labels_counts = [(r.label, r.count, r.filter_key) for r in type_rows[1:]]
        self.assertEqual(labels_counts, [
            ("位置信息汇报", 3, "type:位置信息汇报"),
            ("平台通用应答", 3, "type:平台通用应答"),
            ("文本信息下发", 1, "type:文本信息下发"),
            ("未收录消息", 1, "type:未收录消息"),
            ("未识别帧", 1, "type:未识别帧"),
            ("终端心跳", 1, "type:终端心跳"),
            ("终端通用应答", 1, "type:终端通用应答"),
        ])
        self.assertEqual(max(r.bar for r in type_rows[1:]), 1.0)
        self.assertAlmostEqual(type_rows[1].bar, 1.0)
        self.assertAlmostEqual(type_rows[3].bar, 1 / 3)
        self.assertTrue(all(r.kind == "filter" for r in type_rows[1:]))

        status_rows = ov.groups[1].rows
        self.assertEqual([(r.label, r.count, r.filter_key, r.tone, r.tag)
                          for r in status_rows], [
            ("校验失败", 1, "status:fail", "danger", "错误"),
            ("需注意帧", 4, "status:attention", "warn", "注意"),
            ("仅结构解码", 1, "status:structural", "", ""),
            ("完整通过", 5, "status:ok", "", ""),
        ])
        self.assertEqual([(r.label, r.count, r.filter_key)
                          for r in ov.groups[2].rows], [
            ("已匹配应答", 4, "matched"), ("未匹配应答", 0, "unmatched")])
        self.assertEqual([(r.label, r.count, r.filter_key)
                          for r in ov.groups[3].rows], [
            ("位置汇报", 3, "location"), ("未定位", 1, "unlocated"),
            ("活动报警位", 1, "alarm")])

        unknown_rows = ov.groups[4].rows
        self.assertEqual(len(unknown_rows), UNKNOWN_MORE_LIMIT + 1)
        self.assertEqual([r.label for r in unknown_rows], [
            "保留 0x14", "保留 0x15", "保留 0x17", "厂商 0xEA", "厂商 0xEF",
            "… 其余 4 类"])
        self.assertEqual([r.filter_key for r in unknown_rows[:5]], [
            "unknown:extension.reserved:0x14",
            "unknown:extension.reserved:0x15",
            "unknown:extension.reserved:0x17",
            "unknown:extension.vendor:0xEA",
            "unknown:extension.vendor:0xEF"])
        self.assertEqual(unknown_rows[-1].kind, "more")
        self.assertEqual(unknown_rows[-1].count, 0)
        self.assertIsNone(unknown_rows[-1].filter_key)
        self.assertEqual(unknown_rows[-1].tone, "muted")
        self.assertTrue(all(r.tone == "muted" for r in unknown_rows))
        self.assertTrue(all(r.active is False for g in ov.groups
                            for r in g.rows))

        ov_all = build_overview(self.rich_rows, self.rich_rep,
                                show_all_unknowns=True)
        self.assertEqual(len(ov_all.groups[4].rows), 9)
        self.assertFalse(any(r.kind == "more" for r in ov_all.groups[4].rows))

        self.assertEqual(
            ov.footer,
            "非协议数据记录 0 条 · 内部日志 2 条\n未识别/未提取 1 条；均未参与帧判定。")

        # unknown_group_display every branch
        self.assertEqual(unknown_group_display(
            {"code": "extension.reserved", "label": "0x14"}), "保留 0x14")
        self.assertEqual(unknown_group_display(
            {"code": "extension.reserved", "label": ""}), "保留附加项")
        self.assertEqual(unknown_group_display(
            {"code": "extension.vendor", "label": "0xEA"}), "厂商 0xEA")
        self.assertEqual(unknown_group_display(
            {"code": "extension.vendor", "label": ""}), "厂商自定义")
        self.assertEqual(unknown_group_display(
            {"code": "semantic.not_modeled", "label": "文本信息下发"}),
            "仅结构：文本信息下发")
        self.assertEqual(unknown_group_display(
            {"code": "semantic.not_modeled", "label": ""}),
            "仅结构解码消息")
        self.assertEqual(unknown_group_display(
            {"code": "semantic.structure_partial", "label": "消息体未能完整解释"}),
            "消息体未能完整解释")
        self.assertEqual(unknown_group_display(
            {"code": "extension.unknown", "label": "0x64"}), "0x64")
        self.assertEqual(unknown_group_display(
            {"code": "extension.unknown", "label": ""}), "未解释附加项")
        self.assertEqual(unknown_group_display(
            {"code": "relation.unmatched_ack", "label": "x"}), "x")
        self.assertEqual(unknown_group_display(
            {"code": "log.record_incomplete", "label": ""}), "待解释")

        # empty report (garbage text)
        _, rep_empty = _analyze("2026-12-26 INFO nothing here")
        ov_empty = build_overview(build_row_views(rep_empty), rep_empty)
        self.assertEqual(ov_empty.groups, ())
        self.assertIsNotNone(ov_empty.empty_message)
        self.assertIn("没有可汇总的帧", ov_empty.empty_message)
        self.assertIn("可能原因", ov_empty.empty_message)
        self.assertIsNone(ov_empty.active_filter)
        self.assertIn("非协议数据记录 1 条", ov_empty.footer)

    # -- 4. headline / chips / tone / no-frames ----------------------------
    def test_compact_headline_chips_tone_and_no_frames(self):
        rep = self.rich_rep
        self.assertEqual(
            compact_headline(rep),
            "10/11 帧完整通过；1 项确定错误；4 组应答匹配；未定位 1/3；"
            "待解释 9 类；6 项注意。")
        chips = build_metric_chips(rep)
        self.assertEqual([(c.key, c.label, c.value, c.tone) for c in chips], [
            ("integrity:pass", "完整", "10/11", "ok"),
            ("finding:error", "错误", "1", "danger"),
            ("finding:attention", "注意", "6", "warn"),
            ("matched", "匹配", "4", ""),
            ("unlocated", "未定位", "1/3", "warn"),
            ("unknown", "待解释", "9 类", "muted"),
        ])
        self.assertEqual([c.text for c in chips], [
            "完整 10/11", "错误 1", "注意 6", "匹配 4", "未定位 1/3",
            "待解释 9 类"])
        self.assertTrue(all(c.active is False for c in chips))
        active = build_metric_chips(rep, active_filter="finding:attention")
        for c in active:
            self.assertEqual(c.active, c.key == "finding:attention")
        self.assertTrue(next(c for c in active
                             if c.key == "finding:attention").active)
        self.assertIsInstance(chips[0], MetricChip)
        self.assertEqual(summary_tone(rep), "danger")

        # info tone on clean synthetic log (no error/attention findings)
        self.assertEqual(summary_tone(self.syn_rep), "info")
        self.assertEqual(self.syn_rep.exit_code, 0)
        self.assertEqual(compact_headline(self.syn_rep),
                         "2/2 帧完整通过；1 组应答匹配；待解释 5 类。")

        # garbage text: no frames, one text payload record
        _, rep_garbage = _analyze("2026-12-26 INFO nothing here")
        self.assertEqual(rep_garbage.coverage["text_payload_records"], 1)
        self.assertEqual(rep_garbage.coverage["incomplete_text_records"], 0)
        self.assertEqual(rep_garbage.coverage["context_records"], 0)
        self.assertEqual(rep_garbage.coverage["non_protocol_records"], 1)
        self.assertEqual(rep_garbage.coverage["frames_total"], 0)
        self.assertEqual(compact_headline(rep_garbage),
                         "未识别到协议帧；1 条 Text 记录与 0 条内部日志按上下文保留。")
        self.assertEqual(summary_tone(rep_garbage), "warn")
        self.assertEqual([c.text for c in build_empty_chips(rep_garbage)],
                         ["帧 0", "非协议 1", "内部日志 0"])
        self.assertTrue(all(c.key == "" and c.tone == "muted"
                            for c in build_empty_chips(rep_garbage)))
        self.assertEqual(
            no_frames_banner(rep_garbage),
            ("未识别到协议帧",
             "共读取 1 条 Text 记录与 0 条 Hand 内部日志；记录内载荷均不以 "
             "7E / 01 10 起始，未按协议帧解码，也未拼接跨记录字节。"))

        # Hand-only input
        _, rep_hand = _analyze("DEMO 10:00:00 Hand  X\n")
        self.assertEqual(rep_hand.coverage["text_payload_records"], 0)
        self.assertEqual(rep_hand.coverage["context_records"], 1)
        self.assertEqual(
            compact_headline(rep_hand),
            "未识别到协议帧；0 条 Text 记录与 1 条内部日志按上下文保留。")
        self.assertEqual(
            no_frames_banner(rep_hand)[1],
            "共读取 0 条 Text 记录与 1 条 Hand 内部日志；记录内载荷均不以 "
            "7E / 01 10 起始，未按协议帧解码，也未拼接跨记录字节。")

        # incomplete text record + Hand
        _, rep_inc = _analyze(
            "DEMO 10:00:00 Text  ABC.Len=2,Addr=0x1,Data=\n"
            "DEMO 10:00:00 Text  7E0102\n"
            "DEMO 10:00:00 Hand  X\n")
        self.assertEqual(rep_inc.coverage["text_payload_records"], 0)
        self.assertEqual(rep_inc.coverage["incomplete_text_records"], 1)
        self.assertEqual(rep_inc.coverage["context_records"], 1)
        self.assertIn("共读取 1 条 Text 记录与 1 条 Hand 内部日志",
                      no_frames_banner(rep_inc)[1])

        # empty text input
        cap_empty = capture_from_text("", "x", 1)
        rep_empty = analyze_capture(cap_empty)
        self.assertEqual(rep_empty.coverage["text_payload_records"], 1)
        self.assertEqual(rep_empty.coverage["non_protocol_records"], 1)
        self.assertEqual(rep_empty.coverage["context_records"], 0)
        self.assertEqual(rep_empty.input_messages, ["没有从输入中识别出十六进制字节"])
        self.assertEqual(compact_headline(rep_empty),
                         "未识别到协议帧；1 条 Text 记录与 0 条内部日志按上下文保留。")
        self.assertEqual(
            no_frames_banner(rep_empty)[1],
            "共读取 1 条 Text 记录与 0 条 Hand 内部日志；记录内载荷均不以 "
            "7E / 01 10 起始，未按协议帧解码，也未拼接跨记录字节。")

        # empty raw input
        rep_raw = analyze_capture(capture_from_raw(b"", "x", 1))
        self.assertEqual(rep_raw.coverage["text_payload_records"], 1)
        self.assertEqual(rep_raw.coverage["non_protocol_records"], 1)
        self.assertEqual(rep_raw.input_messages, [])
        self.assertEqual(compact_headline(rep_raw),
                         "未识别到协议帧；1 条 Text 记录与 0 条内部日志按上下文保留。")
        self.assertEqual(
            no_frames_banner(rep_raw)[1],
            "共读取 1 条 Text 记录与 0 条 Hand 内部日志；记录内载荷均不以 "
            "7E / 01 10 起始，未按协议帧解码，也未拼接跨记录字节。")

        # defensive fallback branch (not reachable through public captures)
        empty_rep = _no_frames_bulk()
        self.assertEqual(compact_headline(empty_rep), "未识别到协议帧。")
        self.assertEqual(no_frames_banner(empty_rep),
                         ("未识别到协议帧", "本次输入未形成候选帧。 未按协议帧解码，未伪造通过。"))
        self.assertEqual(summary_tone(empty_rep), "warn")

    # -- 5. readings -------------------------------------------------------
    def test_reading_rows_and_boundaries(self):
        rep = self.rich_rep
        ev1 = rep.event(1)
        detail1 = build_event_detail(rep, ev1)
        readings = detail1.readings
        seps = [r for r in readings if r.kind == "sep"]
        self.assertEqual([s.label for s in seps[:4]], [
            "关键读数（6）", "报警位（1）", "状态位（关键）（5）", "附加项（6）"])
        items = [r for r in readings if r.kind == "item"]
        # each group count in the separator matches the item count in that group
        groups = []
        current = None
        for r in readings:
            if r.kind == "sep":
                current = []
                groups.append(current)
            elif r.kind == "item" and current is not None:
                current.append(r)
        self.assertEqual([len(g) for g in groups[:4]], [6, 1, 5, 6])
        for sep, g in zip(seps[:4], groups[:4]):
            self.assertIn(f"（{len(g)}）", sep.label)
        self.assertEqual(READING_GROUPS, (
            ("readings", "关键读数"), ("alarm", "报警位"),
            ("state", "状态位（关键）"), ("extensions", "附加项")))

        lat = next(r for r in items if r.label == "纬度")
        self.assertEqual(lat.decoded_span, (25, 29))
        self.assertEqual(lat.raw, "00 BC 61 4E")
        self.assertEqual(lat.value, "北纬 12.345678°")
        self.assertEqual(lat.path, "position.latitude")
        self.assertEqual(lat.group, "readings")
        self.assertIsNotNone(lat.obs_id)
        self.assertFalse(lat.warning)
        self.assertFalse(lat.candidate)

        # frame 3 (B1 regression): refs carry frame:1 but span belongs to frame 3
        d3 = self._detail(3)
        pos = next(r for r in d3.readings if r.path == "state.positioned")
        self.assertTrue(pos.warning)
        self.assertEqual(pos.decoded_span, (21, 25))
        self.assertEqual(pos.value, "未定位")
        self.assertEqual(pos.group, "state")
        self.assertEqual(next(r for r in d3.readings if r.label == "纬度").decoded_span,
                         (25, 29))
        self.assertEqual(
            next(r for r in d3.readings if r.path == "position.latitude").decoded_span,
            (25, 29))

        # ack frames 2/4/6/8 have body offsets (17,19), (19,21), (21,22)
        for fi in (2, 4, 6, 8):
            d = self._detail(fi)
            self.assertEqual(d.readings[0].kind, "relation")
            by_path = {r.path: r for r in d.readings if r.kind == "item"}
            self.assertEqual(by_path["ack.serial"].decoded_span, (17, 19))
            self.assertEqual(by_path["ack.message_id"].decoded_span, (19, 21))
            self.assertEqual(by_path["ack.result"].decoded_span, (21, 22))

        # frame 5 spans
        d5 = self._detail(5)
        by5 = {r.label: r for r in d5.readings if r.kind == "item"}
        self.assertEqual(by5["纬度"].decoded_span, (25, 29))
        self.assertEqual(by5["速度"].decoded_span, (35, 37))
        self.assertEqual(by5["方向"].decoded_span, (37, 39))
        self.assertEqual(by5["上报时间"].decoded_span, (39, 45))

        # invariant: every observation with a field ref keeps its span
        for fi in range(1, 12):
            ev = rep.event(fi)
            if not ev.observations:
                continue
            d = self._detail(fi)
            # compute field_spans for this frame
            spans = {f.decoded_span for f in d.fields
                     if f.raw_len > 0 and f.decoded_span is not None}
            raw_rows = build_reading_rows(rep, ev, field_spans=spans)
            items = [r for r in raw_rows if r.kind in ("item", "candidate")]
            obs_by_id = {o.id: o for o in ev.observations}
            for b in rep.candidates_for(ev):
                for o in b.observations:
                    obs_by_id[o.id] = o
            for r in items:
                o = obs_by_id.get(r.obs_id)
                if o is not None and span_from_refs(o.refs, ev.frame_index) is not None:
                    self.assertIsNotNone(r.decoded_span,
                                         f"frame {fi} {r.label}")

        # frame 4 first row is the relation row
        d4 = self._detail(4)
        r4 = d4.readings[0]
        self.assertEqual(r4.kind, "relation")
        self.assertEqual(r4.label, "字段匹配")
        self.assertIn("#4", r4.value)
        self.assertIn("#3", r4.value)
        self.assertEqual(r4.qualifier, "仅证明协议字段指向请求")
        self.assertEqual(r4.raw, "rel:2")
        self.assertIsNone(r4.decoded_span)
        self.assertEqual(r4.group, "relation")

        # frame 7 structural: single business summary row, tab_suffix
        d7 = self._detail(7)
        self.assertEqual(len(d7.readings), 1)
        self.assertEqual(d7.readings[0].kind, "item")
        self.assertEqual(d7.readings[0].label, "业务摘要")
        self.assertIn("仅结构解码", d7.readings[0].value)
        self.assertEqual(d7.tab_suffix, " 仅结构")

        # frame 11 integrity failure: only integrity rows, no business items
        d11 = self._detail(11)
        self.assertTrue(d11.readings)
        self.assertTrue(all(r.kind == "integrity" for r in d11.readings))
        self.assertTrue(all(r.label == "完整性问题" for r in d11.readings))
        self.assertIn("异或校验计算", d11.readings[0].value)
        self.assertFalse(any(r.kind == "item" for r in d11.readings))
        self.assertEqual(d11.tab_suffix, " 仅结构")

        # candidates appended on the default synthetic frame
        sd = build_event_detail(self.syn_rep, self.syn_rep.event(1))
        cand_sep = [r for r in sd.readings if r.kind == "sep"
                    and "1078" in r.label]
        self.assertEqual(len(cand_sep), 1)
        self.assertEqual(cand_sep[0].label,
                         "1078 报批稿参考候选（不覆盖核心标准事实）")
        cands = [r for r in sd.readings if r.kind == "candidate"]
        self.assertEqual(len(cands), 3)
        self.assertTrue(all(r.candidate for r in cands))
        self.assertEqual([r.decoded_span for r in cands],
                         [(45, 51), (51, 55), (55, 61)])
        self.assertTrue(all(r.group == "reference" for r in cands))

        # span_from_refs unit assertions (B1: ignores frame number N)
        self.assertEqual(
            span_from_refs([EvidenceRef("field", "frame:1:decoded:25:29")],
                           frame_index=5), (25, 29))
        self.assertEqual(
            span_from_refs([EvidenceRef("field", "frame:7:decoded:0:2")], 0),
            (0, 2))
        self.assertIsNone(
            span_from_refs([EvidenceRef("raw_span", "frame:1:wire:26:30")], 1))
        self.assertIsNone(
            span_from_refs([EvidenceRef("field", "frame:1:decoded:5:5")], 1))
        self.assertEqual(
            wire_span_from_refs([EvidenceRef("raw_span", "frame:1:wire:26:30")],
                                5), (26, 30))
        self.assertIsNone(
            wire_span_from_refs([EvidenceRef("field", "frame:1:decoded:25:29")]))
        self.assertIsNone(span_from_refs([]))
        self.assertIsNone(wire_span_from_refs([]))

        # explicit validation: unknown span is dropped
        ev1_rows = build_reading_rows(rep, ev1, field_spans={(0, 2)})
        lat_row = next(r for r in ev1_rows
                       if r.kind == "item" and r.label == "纬度")
        self.assertIsNone(lat_row.decoded_span)
        # without validation field_spans=None keeps the span
        unvalidated = build_reading_rows(rep, ev1)
        lat_un = next(r for r in unvalidated
                      if r.kind == "item" and r.label == "纬度")
        self.assertEqual(lat_un.decoded_span, (25, 29))
        found = find_reading_for_span(unvalidated, (25, 29))
        self.assertIsNotNone(found)
        self.assertIsInstance(found, ReadingRow)
        self.assertEqual(found.label, "纬度")
        self.assertIsNone(find_reading_for_span(unvalidated, (999, 1000)))
        self.assertIsNone(find_reading_for_span(unvalidated, None))

    # -- 6. fields ---------------------------------------------------------
    def test_fields_flatten_lookup_and_texts(self):
        rep = self.rich_rep
        d1 = self._detail(1)
        fields = d1.fields
        self.assertEqual(len(fields), 35)
        self.assertIsInstance(fields[0], FieldRow)
        self.assertEqual(fields[0].index, 0)
        self.assertEqual(fields[0].depth, 0)
        self.assertEqual(fields[0].name, "消息ID")
        self.assertEqual(fields[0].value_text, "0x0200")
        self.assertEqual(fields[0].decoded_span, (0, 2))
        self.assertEqual(fields[0].wire_span, (1, 3))
        self.assertEqual(field_offset_text(fields[0]), "线上@0x0001 · 2B")
        self.assertIsNone(fields[0].parent_index)
        self.assertFalse(fields[0].has_children)
        self.assertEqual(fields[0].raw_len, 2)

        self.assertEqual(fields[12].name, "纬度")
        self.assertEqual(fields[12].decoded_span, (25, 29))
        self.assertEqual(fields[12].offset, 25)
        self.assertEqual(fields[12].wire_offset, 26)
        self.assertEqual(fields[12].wire_span, (26, 30))
        self.assertEqual(fields[12].value_text, "12345678")

        status_row = fields[6]
        self.assertEqual(status_row.name, "状态")
        self.assertTrue(status_row.has_children)
        self.assertEqual(status_row.depth, 0)
        children = [f for f in fields if f.parent_index == 6]
        self.assertEqual(len(children), 5)
        self.assertTrue(all(c.depth == 1 for c in children))
        self.assertTrue(all(c.decoded_span is None for c in children))
        self.assertTrue(all(c.raw_len == 0 for c in children))
        self.assertEqual(children[0].name, "bit0 ACC")

        self.assertEqual(find_field_for_span(fields, (25, 29)), 12)
        self.assertIsNone(find_field_for_span(fields, (999, 1000)))
        self.assertIsNone(find_field_for_span(fields, None))
        self.assertEqual(field_for_byte(fields, 26), 12)
        self.assertEqual(field_for_byte(fields, 24), 6)
        self.assertEqual(field_for_byte(fields, 0), 0)
        self.assertIsNone(field_for_byte(fields, 999))
        self.assertEqual(field_for_byte(fields, 25), 12)
        self.assertEqual(field_for_byte(fields, 29), 13)

        # child row (no span) offset text has no byte count
        self.assertEqual(field_offset_text(children[0]), "线上@0x0019")

        # header text
        self.assertEqual(d1.header_text,
                         "#1 位置信息汇报 0x0200 · 终端→平台 · DEMO_SEND L1")
        self.assertEqual(header_text(rep, rep.event(2)),
                         "#2 平台通用应答 0x8001 · 平台→终端 · DEMO_RECV L7")
        self.assertEqual(d1.tab_suffix, "")

        # no frame event: build_field_rows returns empty; detail does not raise
        ev_no_frame = rep.event(1)
        self.assertEqual(build_field_rows(ev_no_frame, None), ())
        bare_report = BulkReport(source_name="bare")
        detail_bare = build_event_detail(bare_report, ev_no_frame)
        self.assertIsInstance(detail_bare, EventDetail)
        self.assertEqual(detail_bare.fields, ())
        self.assertEqual(detail_bare.primary_label, "原始线上")
        self.assertFalse(detail_bare.mapping_ok)
        self.assertEqual(detail_bare.raw, b"")
        self.assertEqual(detail_bare.decoded, b"")
        self.assertEqual(detail_bare.primary_bytes, b"")
        self.assertIsNone(detail_bare.frame)

        # byte_maps=None path uses f.wire_offset directly
        frame = rep.frames[1]
        raw_fields = build_field_rows(ev_no_frame, frame)
        self.assertEqual(raw_fields[0].wire_span, (1, 3))
        self.assertEqual(raw_fields[12].wire_span, (26, 30))

        # long value_text truncated to 240 chars
        fake_field = dataclasses.replace(frame.fields[0], value="x" * 300,
                                         raw=b"\x01\x02", children=[])
        fake_frame = dataclasses.replace(frame, fields=[fake_field])
        row0 = build_field_rows(ev_no_frame, fake_frame, byte_maps=None)[0]
        self.assertEqual(len(row0.value_text), 240)

        # raw without value renders as spaced hex
        fake2 = dataclasses.replace(frame.fields[0], value=None, raw=b"\xab\xcd",
                                    children=[])
        row2 = build_field_rows(ev_no_frame,
                                dataclasses.replace(frame, fields=[fake2]))[0]
        self.assertEqual(row2.value_text, "AB CD")

    # -- 7. byte maps / hex / notes ---------------------------------------
    def test_byte_maps_hex_and_escape_linkage(self):
        # synthetic (no escapes) frame 1
        fs = self.syn_rep.frames[1]
        maps = build_byte_maps(fs)
        self.assertTrue(maps.mapping_ok)
        self.assertEqual(maps.primary_label, "去转义后")
        self.assertEqual(len(maps.primary_bytes), 100)
        self.assertEqual(len(maps.raw_bytes), 102)
        self.assertEqual(maps.primary_to_raw[0], 1)
        self.assertEqual(maps.raw_to_primary[0], -1)
        self.assertEqual(maps.raw_to_primary[1], 0)
        self.assertEqual(maps.raw_to_primary[101], -1)
        self.assertEqual(primary_span_to_raw_span(maps, (25, 29)), (26, 30))
        self.assertEqual(raw_span_to_primary_span(maps, (26, 30)), (25, 29))
        self.assertIsNone(raw_span_to_primary_span(maps, (0, 1)))

        # escaped frame (audit B2)
        esc_wire = frame808(0x8300, b"\x01" + b"A\x7eB\x7dC", version="2019")
        _, er = _analyze(esc_wire.hex(), protocol="jt808", source_name="esc")
        frame = er.frames[1]
        self.assertEqual(frame.integrity, "pass")
        self.assertNotEqual(frame.decoded, frame.raw[1:-1])
        self.assertEqual(len(frame.raw), 28)
        self.assertEqual(len(frame.decoded), 24)
        em = build_byte_maps(frame)
        self.assertTrue(em.mapping_ok)
        self.assertEqual(len(em.primary_to_raw), 24)
        self.assertEqual(len(em.raw_to_primary), 28)
        self.assertEqual(em.primary_to_raw[19:23], (20, 22, 23, 25))
        self.assertEqual(em.raw_to_primary[0], -1)
        self.assertEqual(em.raw_to_primary[1], 0)
        self.assertEqual(em.raw_to_primary[20], 19)   # leading 0x7D of escape
        self.assertEqual(em.raw_to_primary[21], -1)   # filler 0x02
        self.assertEqual(em.raw_to_primary[23], 21)   # leading 0x7D
        self.assertEqual(em.raw_to_primary[24], -1)   # filler 0x01
        self.assertEqual(em.raw_to_primary[27], -1)
        self.assertEqual(primary_span_to_raw_span(em, (19, 23)), (20, 26))
        self.assertEqual(raw_span_to_primary_span(em, (20, 26)), (19, 23))
        self.assertIsNone(raw_span_to_primary_span(em, (21, 22)))
        self.assertIsNone(map_span((5, 3), tuple(range(5))))
        self.assertIsNone(map_span(None, tuple(range(5))))
        self.assertIsNone(map_span((0, 2), None))
        self.assertEqual(map_span((1, 4), (-1, 5, -1, 7)), (5, 8))
        self.assertIsNone(map_span((0, 2), (-1, -1)))
        empty_maps = build_byte_maps(None)
        self.assertFalse(empty_maps.mapping_ok)
        self.assertIsNone(empty_maps.primary_to_raw)
        self.assertIsNone(empty_maps.raw_to_primary)
        self.assertEqual(empty_maps.primary_label, "原始线上")

        # legacy frame
        legacy_rep = analyze_capture(capture_from_text(sample_legacy_log(),
                                                       "legacy", 1))
        lframe = legacy_rep.frames[1]
        lm = build_byte_maps(lframe)
        self.assertEqual(lm.primary_label, "原始线上")
        self.assertTrue(lm.mapping_ok)
        self.assertEqual(lm.primary_to_raw, tuple(range(len(lframe.raw))))
        self.assertEqual(lm.raw_to_primary, tuple(range(len(lframe.raw))))

        # illegal escape: auto -> legacy (mapping ok); explicit jt808 -> fail, no map
        for hx in ("7e01107d997e", "7e01107d7e"):
            _, rep_auto = _analyze(hx, source_name="bad")
            frame_a = rep_auto.frames[1]
            self.assertEqual(frame_a.protocol, "legacy")
            self.assertEqual(frame_a.integrity, "fail")
            ma = build_byte_maps(frame_a)
            self.assertTrue(ma.mapping_ok)
            self.assertEqual(ma.primary_label, "原始线上")
            _, rep_j = _analyze(hx, protocol="jt808", source_name="bad")
            frame_j = rep_j.frames[1]
            self.assertEqual(frame_j.protocol, "jt808")
            self.assertEqual(frame_j.integrity, "fail")
            self.assertNotEqual(frame_j.raw[1:-1], frame_j.decoded)
            if hx == "7e01107d997e":
                self.assertEqual(len(frame_j.raw), 6)
                self.assertEqual(len(frame_j.decoded), 2)
            mj = build_byte_maps(frame_j)
            self.assertFalse(mj.mapping_ok)
            self.assertEqual(mj.primary_label, "原始线上")
            self.assertIsNone(mj.primary_to_raw)
            self.assertIsNone(mj.raw_to_primary)

        # hex rows
        rows = build_hex_rows(b"\x00\x01\x7e")
        self.assertEqual(len(rows), 1)
        self.assertIsInstance(rows[0], HexRow)
        self.assertEqual(rows[0].offset, 0)
        self.assertEqual(rows[0].start_index, 0)
        self.assertEqual(rows[0].hex_cells, ("00", "01", "7E"))
        self.assertEqual(rows[0].ascii_text, "..~")
        self.assertEqual(rows[0].byte_offsets, (0, 1, 2))
        rows37 = build_hex_rows(bytes(range(37)))
        self.assertEqual([r.offset for r in rows37], [0, 16, 32])
        offsets = [i for r in rows37 for i in r.byte_offsets]
        self.assertEqual(offsets, list(range(37)))
        self.assertEqual(HEX_WIDTH, 16)
        self.assertEqual(build_hex_rows(b""), ())
        dump = hex_dump_text(b"\x00\x01\x7e")
        self.assertTrue(dump.startswith("00000000  00 01 7E"))
        self.assertIn("|..~|", dump)
        self.assertEqual(spaced_hex_bytes(b"\x00\xbc\x61\x4e"), "00 BC 61 4E")
        self.assertEqual(spaced_hex_bytes(b""), "")

        # notes (frame 1 of synthetic, plannar fields)
        sd = build_event_detail(self.syn_rep, self.syn_rep.event(1))
        smaps = ByteMaps(sd.primary_bytes, sd.primary_label, sd.raw,
                         sd.primary_to_raw, sd.raw_to_primary, sd.mapping_ok)
        self.assertEqual(
            hex_note_for_field(sd.fields, sd.readings, 12, smaps),
            "选中 纬度（字段 #13）· 去转义后字节 [25,29) · 00 BC 61 4E → "
            "北纬 12.345678° · 点击任意字节可反查所属字段")
        self.assertEqual(
            hex_note_for_byte(sd.fields, 26, smaps, view_label="去转义后"),
            "字节 0x001A（去转义后）· BC → 纬度（字段 #13）· 字节区间 [25,29)")
        self.assertIn("未归属于已解码字段",
                      hex_note_for_byte(sd.fields, 999, smaps,
                                        view_label="去转义后"))
        self.assertIn("无独立字节区间",
                      hex_note_for_field(sd.fields, sd.readings, 7, smaps))
        self.assertIn("定界符或转义填充字节", BYTE_DELIMITER_NOTE)
        # field without unique reading match gets no arrow suffix
        note_state = hex_note_for_field(sd.fields, sd.readings, 6, smaps)
        self.assertIn("选中 状态（字段 #7）", note_state)
        self.assertNotIn("→", note_state)
        self.assertTrue(note_state.endswith("点击任意字节可反查所属字段"))

        # escaped-frame field note
        ed = build_event_detail(er, er.events[0])
        text_idx = next(i for i, f in enumerate(ed.fields)
                        if f.name == "文本信息")
        note = hex_note_for_field(ed.fields, ed.readings, text_idx, em)
        self.assertIn("去转义后字节 [19,23)", note)
        self.assertIn("7E 42 7D 43", note)

    # -- 9. Qt-free contract ----------------------------------------------
    def test_presentation_modules_are_qt_free(self):
        import ast
        import pathlib
        import msgcheck.presentation as pkg
        pkg_dir = pathlib.Path(pkg.__file__).resolve().parent
        forbidden = ("PySide6", "PyQt", "shiboken")
        files = sorted(pkg_dir.glob("*.py"))
        self.assertTrue(files)
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name.startswith(forbidden),
                            f"{path.name}: {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.assertFalse(
                        mod.startswith(forbidden),
                        f"{path.name}: from {mod}")
        # every documented public name is exported
        expected = {
            "RowView", "build_row_views", "key_line_text", "origin_text",
            "terminal_short", "event_status", "DIRECTION_TEXT", "STATUS_TEXT",
            "STATUS_RANK",
            "Term", "Query", "EMPTY_QUERY", "parse_query", "matches_query",
            "matches_filter", "filter_description", "FIELD_ALIASES",
            "STATUS_QUERY_ALIASES",
            "OverviewRow", "OverviewGroup", "Overview", "MetricChip",
            "build_overview", "build_metric_chips", "build_empty_chips",
            "compact_headline", "summary_tone", "unknown_group_display",
            "no_frames_banner", "UNKNOWN_MORE_LIMIT",
            "ReadingRow", "FieldRow", "EventDetail", "build_reading_rows",
            "build_field_rows", "build_event_detail", "find_field_for_span",
            "find_reading_for_span", "field_for_byte", "field_offset_text",
            "header_text", "span_from_refs", "wire_span_from_refs",
            "READING_GROUPS",
            "HexRow", "ByteMaps", "build_hex_rows", "hex_dump_text",
            "spaced_hex_bytes", "build_byte_maps",
            "primary_span_to_raw_span", "raw_span_to_primary_span",
            "map_span", "hex_note_for_field", "hex_note_for_byte", "HEX_WIDTH",
            "BYTE_DELIMITER_NOTE",
        }
        self.assertTrue(expected.issubset(set(pkg.__all__)))
        self.assertTrue(expected.issubset(
            {n for n in dir(pkg) if not n.startswith("_")}))
        # run an isolated import in a clean subprocess
        import subprocess
        root = pathlib.Path(__file__).resolve().parents[1]
        proc = subprocess.run(
            [sys.executable, "-B", "-c",
             "import sys; sys.path.insert(0, '.'); import msgcheck.presentation; "
             "assert not any(k.split('.')[0] in ('PySide6', 'PyQt5', 'PyQt6', 'shiboken') "
             "for k in sys.modules)"],
            cwd=str(root), capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0,
                         proc.stderr.decode("utf-8", "replace"))

    # -- 8. export helper --------------------------------------------------
    def test_export_helper_and_cli_equivalence_pure(self):
        cap = self.syn_cap
        ins = build_export_insight([cap])
        self.assertIsInstance(ins, InsightReport)
        self.assertEqual(ins.schema_version, 2)
        self.assertEqual(ins.to_dict()["schema_version"], 2)
        text = export_json_text(ins, indent=2)
        self.assertEqual(text, render_json_v2(ins, indent=2) + "\n")
        self.assertTrue(text.endswith("\n"))
        self.assertFalse(text.endswith("\n\n"))

        # passing report explicitly equals decoding inside the helper
        from msgcheck.engine import decode_sources
        report = decode_sources([cap.to_input_source()])
        ins2 = build_export_insight([cap], report=report)
        self.assertEqual(ins.to_dict(), ins2.to_dict())
        # same source name used by both paths
        self.assertEqual(ins2.captures[0].source_name, cap.source_name)
        # options are threaded through
        ins3 = build_export_insight([cap], protocol="jt808", version="auto",
                                    profile="core")
        self.assertEqual(ins3.protocol, "jt808")
        self.assertEqual(ins3.profile, "core")


if __name__ == "__main__":
    unittest.main()
