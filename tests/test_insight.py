import json
import unittest

from msgcheck import INSIGHT_SCHEMA_VERSION, VERSION
from msgcheck.capture import capture_from_text
from msgcheck.engine import decode_sources
from msgcheck.insight.build import build_insight
from msgcheck.insight.render import (
    render_brief, render_evidence, render_json_v2, _display_width,
)
from msgcheck.samples import sample_legacy_log
from tests.builders import frame808


def synthetic_position_body(*, alarm=0, status=0x00080003, lat=12345678,
                            lon=98765432, alt=77, speed=0, direction=137,
                            time_hex="250101010203", extras=True):
    body = bytearray()
    body += alarm.to_bytes(4, "big") + status.to_bytes(4, "big")
    body += lat.to_bytes(4, "big") + lon.to_bytes(4, "big")
    body += alt.to_bytes(2, "big") + speed.to_bytes(2, "big") + direction.to_bytes(2, "big")
    body += bytes.fromhex(time_hex)
    if extras:
        tlvs = [
            b"\x14\x04\x00\x00\x00\x00", b"\x17\x02\x00\x00", b"\x15\x04\x00\x00\x00\x00",
            b"\x01\x04\x00\x00\x00\x00", b"\x03\x02\x00\x01", b"\x25\x04\x00\x00\x00\x00",
            b"\x2a\x02\x00\x00", b"\x30\x01\x18", b"\x31\x01\x08",
            b"\xea\x04\x02\x00\x80\x00", b"\xef\x04\x00\x00\x00\x00",
        ]
        body += b"".join(tlvs)
    return bytes(body)


def wrap_hex(data):
    text = data.hex().upper()
    # Display wrapping only; capture adapter removes hyphen separators.
    return [text[i:i + 48] for i in range(0, len(text), 48)]


def synthetic_log(*, version="2019", phone=None, ack_serial=24, ack_id=0x0200,
                  ack_result=0, req_serial=24, ack_header_serial=99,
                  status=0x00080003, extras=True, speed=0, alarm=0):
    if phone is None:
        phone = "01234567890123456789" if version == "2019" else "012345678901"
    req = frame808(0x0200, synthetic_position_body(alarm=alarm, status=status,
                              speed=speed, extras=extras),
                   version=version, phone=phone, serial=req_serial)
    ack_body = ack_serial.to_bytes(2, "big") + ack_id.to_bytes(2, "big") + bytes([ack_result])
    ack = frame808(0x8001, ack_body, version=version, phone=phone, serial=ack_header_serial)
    lines = [f"DEMO 10:00:01 Text  DEMO_SEND.Len={len(req)},Addr=0x1234,0,Data="]
    lines += [f"DEMO 10:00:01 Text  {chunk}" for chunk in wrap_hex(req)]
    lines += [
        "DEMO 10:00:01 Hand  命令7A 长度5B 跟踪@RE,RPC out gprs packet len=102 Result=1 校验84",
        "DEMO 10:00:01 Hand  命令7A 长度34 跟踪@KK,Pos_apply.uOut=1,PQ=1,QC=1,DC=0 校验89",
        f"DEMO 10:00:02 Text  DEMO_RECV.Len={len(ack)},Addr=0x5678,0,Data=",
    ]
    lines += [f"DEMO 10:00:02 Text  {chunk}" for chunk in wrap_hex(ack)]
    return "\n".join(lines) + "\n", req, ack


def analyse(log, *, protocol="auto", version="auto", profile="core"):
    cap = capture_from_text(log, "demo", 1)
    raw = decode_sources([cap.to_input_source()], protocol=protocol,
                         version=version, profile=profile)
    ins = build_insight(raw, [cap], protocol=protocol, version=version, profile=profile)
    return cap, raw, ins


class CaptureTests(unittest.TestCase):
    def test_records_provenance_and_len_cross_check(self):
        log, req, ack = synthetic_log()
        cap = capture_from_text(log, "demo", 1)
        self.assertEqual(cap.payload, req + ack)
        self.assertEqual(len(cap.text_records), 2)
        self.assertEqual(len(cap.context_records), 2)
        self.assertEqual(cap.unparsed_records, [])
        send, recv = cap.text_records
        self.assertEqual((send.function_raw, send.declared_len, send.observed_len),
                         ("DEMO_SEND", len(req), len(req)))
        self.assertTrue(send.complete)
        self.assertEqual(send.header_line, 1)
        self.assertEqual(len(send.payload_lines), (len(req.hex()) + 47) // 48)
        self.assertEqual((recv.function_raw, recv.declared_len, recv.observed_len),
                         ("DEMO_RECV", len(ack), len(ack)))
        self.assertTrue(all(r.context_only for r in cap.context_records))
        origin = cap.origin_for(0, len(req))
        self.assertEqual(len(origin), 1)
        self.assertEqual(origin[0]["function_raw"], "DEMO_SEND")
        self.assertTrue(origin[0]["complete"])
        self.assertNotIn("DEMO 10:00:01 Hand", origin[0].get("raw_text", ""))

    def test_hand_and_bad_lines_never_enter_payload(self):
        log, req, ack = synthetic_log()
        log = "unparsed noise line\n" + log
        log += "串4 20:04:27 Text  BAD.Len=99,Addr=0x1,Data=\n"
        log += "串4 20:04:27 Text  7E0102\n"
        cap = capture_from_text(log, "residue", 1)
        self.assertEqual(cap.payload, req + ack + b"\x7e\x01\x02")
        self.assertEqual(len(cap.unparsed_records), 1)
        self.assertEqual(len(cap.context_records), 2)
        tail = cap.records[-1]
        self.assertEqual(tail.kind, "text_payload")
        self.assertFalse(tail.complete)
        self.assertTrue(tail.diagnostics)

    def test_odd_hex_suffix_is_not_silently_folded_into_previous_frame(self):
        cap = capture_from_text("DEMO 00:00:00 Text  7E010\n", "odd", 1)
        self.assertEqual(cap.payload, b"")
        self.assertEqual(len(cap.unparsed_records), 1)


class InsightTests(unittest.TestCase):
    def test_flagship_events_read_as_business_facts(self):
        log, req, ack = synthetic_log()
        cap, raw, ins = analyse(log)
        self.assertEqual(VERSION, "0.9.3")
        self.assertEqual(INSIGHT_SCHEMA_VERSION, 2)
        self.assertEqual(raw.exit_code, 0)
        self.assertEqual(len(ins.events), 2)
        pos, response = ins.events
        self.assertEqual((pos.kind, pos.label, pos.modeled, pos.semantic_level),
                         ("location.report", "位置信息汇报", True, "rich"))
        self.assertEqual((response.kind, response.label, response.modeled),
                         ("ack.general", "平台通用应答", True))
        self.assertEqual(pos.header_serial, 24)
        self.assertEqual(response.header_serial, 99)  # deliberately != request serial
        by = {o.path: o for o in pos.observations}
        self.assertEqual(by["position.latitude"].display, "北纬 12.345678°")
        self.assertEqual(by["position.longitude"].display, "东经 98.765432°")
        self.assertEqual(by["position.latitude"].value, "12.345678")
        self.assertEqual(by["position.altitude"].display, "77 m")
        # Clean synthetic default: speed zero agrees with stopped motion state.
        self.assertEqual((by["motion.speed"].raw_value, by["motion.speed"].display),
                         (0, "0.0 km/h"))
        self.assertIn("0.0 km/h", render_brief(ins))
        self.assertEqual(by["motion.direction"].display, "137°")
        self.assertEqual(by["position.time"].display, "2025-01-01 01:02:03")
        self.assertIn("GMT+8", by["position.time"].qualifier)
        self.assertIn("未校验设备时钟", by["position.time"].qualifier)
        # Meaningful zero states are still shown as typed readings.
        state_displays = [o.display for o in pos.observations if o.group == "state"]
        self.assertIn("ACC 开", state_displays)
        self.assertIn("已定位", state_displays)
        self.assertIn("空车", state_displays)
        self.assertIn("车辆行驶状态：停止", state_displays)
        self.assertIn("车辆行驶状态：停止", [o.display for o in pos.observations if o.prominent])
        # Alarm bit set is a set of real alarms; all zero remains scoped.
        alarm = by["alarm.active"]
        self.assertEqual(alarm.display, "无")
        self.assertEqual(alarm.value, [])
        self.assertNotIn("无故障", render_brief(ins))
        self.assertEqual(by["gnss.satellites"].display, "8 颗")
        self.assertEqual(by["network.signal_raw"].display, "原始值 24（无换算单位）")
        # Numeric raw evidence is preserved next to engineering values.
        self.assertEqual(by["motion.speed"].raw_hex, "00 00")
        self.assertEqual(by["position.latitude"].raw_value, 12345678)
        self.assertEqual(by["state.load"].value, 0)
        ack_by = {o.path: o for o in response.observations}
        self.assertEqual(ack_by["ack.serial"].display, "24")
        self.assertEqual(ack_by["ack.message_id"].display, "0x0200（位置信息汇报）")
        self.assertEqual(ack_by["ack.result"].display, "0（成功/确认）")
        self.assertEqual(response.data["ack"]["serial"], 24)

    def test_engineering_conversion_and_consistency_hints(self):
        # raw123 while moving is consistent and not an attention item.
        moving_status = 0x00480003  # bit22=1 行驶, plus ACC/positioned/BeiDou
        log, _, _ = synthetic_log(speed=123, status=moving_status, extras=False)
        _, raw, ins = analyse(log)
        by = {o.path: o for o in ins.events[0].observations}
        self.assertEqual((by["motion.speed"].raw_value, by["motion.speed"].display,
                          by["motion.speed"].raw_hex, by["motion.speed"].unit),
                         (123, "12.3 km/h", "00 7B", "km/h"))
        self.assertEqual(by["motion.speed"].qualifier, "按定义换算（原始值÷10）")
        self.assertEqual(ins.attentions(), [])
        self.assertFalse(any(f.code.startswith("consistency.") for f in ins.findings))
        # Same raw speed with stopped state is only a review hint, not a frame error.
        log2, _, _ = synthetic_log(speed=123, status=0x00080003, extras=False)
        _, raw2, ins2 = analyse(log2)
        self.assertEqual(raw2.exit_code, 0)
        self.assertTrue(any(f.code == "consistency.speed_motion_diff" and f.severity == "attention"
                            for f in ins2.findings))
        self.assertIn("不判协议错误", next(f.detail for f in ins2.findings
                                          if f.code == "consistency.speed_motion_diff"))

    def test_relation_uses_ack_body_not_header_serial_and_is_scoped(self):
        log, req, ack = synthetic_log(ack_header_serial=99)
        _, _, ins = analyse(log)
        self.assertEqual(len(ins.relations), 1)
        r = ins.relations[0]
        self.assertEqual((r.type, r.status, r.request_event, r.response_event),
                         ("ack_of", "confirmed", "evt:1", "evt:2"))
        self.assertEqual(r.fields["request_header_serial"], 24)
        self.assertEqual(r.fields["ack_serial"], 24)
        self.assertEqual(r.fields["ack_response_id"], "0x0200")
        self.assertIn("不代表", r.boundary)
        # Wrong response ID => no relation, unmatched unknown, never a failure.
        _, _, bad = analyse(synthetic_log(ack_id=0x0002)[0])
        self.assertEqual(bad.relations, [])
        self.assertTrue(any(u.code == "relation.unmatched_ack" for u in bad.unknowns))
        self.assertFalse(any(f.code == "ack.non_success_result" for f in bad.findings))
        # Wrong terminal raw bytes => no relation.
        wrong_phone = "99999999999999999999"
        log2, _, _ = synthetic_log()
        ack_wire = frame808(0x8001, b"\x00\x18\x02\x00\x00", version="2019",
                            phone=wrong_phone, serial=99)
        # Replace just the last record's payload by constructing a new log for it.
        base = log2.split("DEMO 10:00:02 Text  DEMO_RECV.Len=")[0]
        rec = f"DEMO 10:00:02 Text  DEMO_RECV.Len={len(ack_wire)},Addr=0x5678,0,Data=\n"
        _, _, bad_term = analyse(base + rec + "\n".join("DEMO 10:00:02 Text  " + c for c in wrap_hex(ack_wire)) + "\n")
        self.assertEqual(bad_term.relations, [])

    def test_non_success_and_unknown_ack_results_are_distinguished(self):
        _, _, ins = analyse(synthetic_log(ack_result=1)[0])
        obs = {o.path: o for o in ins.events[1].observations}
        self.assertEqual(obs["ack.result"].display, "1（失败）")
        self.assertTrue(any(f.code == "ack.non_success_result" and f.severity == "attention"
                            for f in ins.findings))
        self.assertEqual(ins.raw_report.exit_code, 0)  # structure remains valid
        _, _, unk = analyse(synthetic_log(ack_result=200)[0])
        obs = {o.path: o for o in unk.events[1].observations}
        self.assertIn("未定义结果", obs["ack.result"].display)
        self.assertEqual(unk.relations, [])
        self.assertTrue(any(f.code == "ack.result_unknown" for f in unk.findings))

    def test_unknown_and_vendor_fields_are_separate_from_core_facts(self):
        _, _, ins = analyse(synthetic_log()[0])
        reserved = [u for u in ins.unknowns if u.code == "extension.reserved"]
        vendor = [u for u in ins.unknowns if u.code == "extension.vendor"]
        self.assertEqual([u.title.split()[1] for u in reserved], ["0x14", "0x17", "0x15"])
        self.assertEqual([u.title.split()[1] for u in vendor], ["0xEA", "0xEF"])
        self.assertEqual(len(ins.candidates), 1)
        b = ins.candidates[0]
        self.assertEqual((b.profile, b.authority, b.status), ("jt1078-signal", "reference", "candidate"))
        self.assertEqual(len(b.observations), 3)
        self.assertTrue(all(o.authority == "reference" and o.certainty == "candidate" for o in b.observations))
        self.assertTrue(all("参考" in o.display for o in b.observations))
        self.assertTrue(all("未置位" in o.display or "未标记" in o.display for o in b.observations))
        # Core observations never gain reference claims.
        self.assertEqual(ins.events[0].observations[0].authority, "core")
        self.assertIn("5 项内容需进一步解释", ins.headline)
        # Selecting the reference profile preserves core and labels selected.
        _, _, sig = analyse(synthetic_log()[0], profile="jt1078-signal")
        self.assertEqual(sig.candidates[0].status, "selected_reference")
        self.assertEqual(sig.coverage["findings_error"], 0)

    def test_reference_candidate_is_absent_when_tags_do_not_match(self):
        _, _, ins = analyse(synthetic_log(extras=False)[0])
        self.assertEqual(ins.candidates, [])
        self.assertFalse([u for u in ins.unknowns if u.code.startswith("extension.")])
        self.assertEqual(len(ins.relations), 1)

    def test_alarm_status_version_and_encryption_edges(self):
        # Alarm bits 0,3,31 set under 2019: bit31 reserved must not be an alarm.
        alarm = (1 << 0) | (1 << 3) | (1 << 31)
        log, _, _ = synthetic_log(status=0x00080003)
        cap = capture_from_text(log, "x", 1)
        body = synthetic_position_body(alarm=alarm, extras=False)
        req = frame808(0x0200, body, version="2019", phone="01234567890123456789", serial=24)
        # Direct isolation of just one frame avoids mismatching company record lengths.
        alarm_capture = capture_from_text(req.hex(), "alarm", 1)
        raw = decode_sources([alarm_capture.to_input_source()], protocol="jt808")
        ins = build_insight(raw, [alarm_capture], protocol="jt808")
        by = {o.path: o for o in ins.events[0].observations}
        self.assertEqual(by["alarm.active"].value, ["紧急报警", "危险驾驶行为报警"])
        self.assertEqual(by["alarm.reserved_set"].value, [31])
        # Encrypted status bit5: coordinate raw only, no converted decimal degrees.
        log_enc, _, _ = synthetic_log(status=0x00080023, extras=False)
        _, _, enc = analyse(log_enc)
        eby = {o.path: o for o in enc.events[0].observations}
        self.assertEqual(eby["state.encrypted"].display, "已加密（仅原始值）")
        self.assertEqual(eby["position.latitude"].display, "已加密，仅保留原始值")
        self.assertEqual(eby["position.latitude"].qualifier, "原值保留")
        self.assertNotIn("北纬 12.345678°", render_brief(enc))
        # 2013 bit22 is reserved, never a 2019 "stopped" reading.
        log13, _, _ = synthetic_log(version="2013", status=0x00480003, extras=False)
        # Use a single frame through explicit JT808 for the old version; remove ack
        # because 2013 ack exists too but only first event is inspected here.
        _, _, old = analyse(log13, protocol="jt808", version="2013")
        self.assertFalse(any(o.path == "state.motion" for o in old.events[0].observations))
        self.assertIn(22, old.events[0].data["status_reserved_set"])
        self.assertEqual(old.events[0].data["sys_used"], ["北斗"])

    def test_generic_and_invalid_messages_do_not_invent_readings(self):
        cap = capture_from_text(sample_legacy_log(), "legacy-demo", 1)
        raw = decode_sources([cap.to_input_source()], protocol="auto")
        ins = build_insight(raw, [cap], protocol="auto")
        ev = ins.events[0]
        self.assertEqual((ev.modeled, ev.semantic_level), (False, "structural_only"))
        self.assertEqual(ev.observations, [])
        self.assertTrue(any(u.code == "semantic.not_modeled" for u in ins.unknowns))
        brief = render_brief(ins)
        self.assertIn("仅结构解码", brief)
        self.assertIn("不编造读数", brief)
        bad = frame808(0x0200, synthetic_position_body(extras=False), version="2019",
                       bad_checksum=True)
        raw_bad = decode_sources([capture_from_text(bad.hex(), "bad", 1).to_input_source()],
                                 protocol="jt808")
        ins_bad = build_insight(raw_bad, [capture_from_text(bad.hex(), "bad", 1)], protocol="jt808")
        self.assertEqual(ins_bad.events[0].observations, [])
        self.assertTrue(ins_bad.errors())
        self.assertIn("不生成业务读数", render_brief(ins_bad))

    def test_summary_and_evidence_contracts(self):
        log, _, _ = synthetic_log()
        _, _, ins = analyse(log)
        brief = render_brief(ins)
        self.assertLessEqual(len(brief), 2000)
        self.assertLessEqual(len(brief.splitlines()), 35)
        self.assertLessEqual(max(_display_width(line) for line in brief.splitlines()), 100)
        self.assertIn(f"V{VERSION}", brief)
        self.assertIn("1 组请求—应答字段匹配", brief)
        self.assertIn("5 项内容需进一步解释", brief)
        self.assertIn("不证明平台处理/入库", brief)
        self.assertIn("不代表历史无报警或设备健康", brief)
        self.assertIn("参考", brief)
        self.assertIn("仍可能含终端标识、位置与时间", brief)
        for forbidden in ("车辆正常", "无故障", "定位准确无误", "平台业务处理成功", "已脱敏",
                          "延迟为", "定位成功", "服务器时间"):
            self.assertNotIn(forbidden, brief)
        # Summary has no raw byte dump or long definition walls.
        self.assertNotIn("00 08 00 03", brief)
        self.assertNotIn("表25定义", brief)
        evidence = render_evidence(ins)
        self.assertIn("完整证据", evidence)
        self.assertIn("原始线上字节", evidence)
        self.assertIn(" ".join(f"{b:02X}" for b in ins.raw_report.frames[0].raw), evidence)
        self.assertIn("DEMO_SEND.Len=", evidence)
        self.assertIn("Hand", evidence)
        self.assertIn(f"V{VERSION}", evidence)
        self.assertIn("协议版本号", evidence)
        # Raw evidence is complete, reproducible and schema version is independent.
        obj = json.loads(render_json_v2(ins))
        self.assertEqual(obj["schema_version"], 2)
        self.assertEqual(obj["tool"]["version"], VERSION)
        self.assertEqual(obj["headline"], ins.headline)
        self.assertEqual(len(obj["events"]), 2)
        self.assertEqual(len(obj["evidence"]["raw_report"]["frames"]), 2)
        self.assertEqual(len(obj["evidence"]["captures"][0]["records"]), 4)
        self.assertEqual(render_json_v2(ins), render_json_v2(ins))
        # Auxiliary Hand Result=1 never enters protocol result/relations or findings.
        self.assertEqual(ins.events[1].data["ack"]["result"], 0)
        self.assertFalse(any("Result=1" in f.detail for f in ins.findings))

    def test_input_error_has_no_fabricated_summary(self):
        cap = capture_from_text("2026-12-26 INFO nothing here", "bad-input", 1)
        raw = decode_sources([cap.to_input_source()])
        ins = build_insight(raw, [cap])
        self.assertEqual(raw.exit_code, 2)
        brief = render_brief(ins)
        self.assertIn("未识别到可核对的帧", brief)
        self.assertIn("输入提示", brief)
        self.assertNotIn("校验通过", brief)
        self.assertEqual(ins.relations, [])
        self.assertEqual(ins.events, [])


if __name__ == "__main__":
    unittest.main()
