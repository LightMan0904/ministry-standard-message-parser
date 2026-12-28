"""Synthetic demo fixtures shared by the GUI tests (no Qt imports here)."""
from __future__ import annotations

from tests.builders import frame808
from tests.test_insight import synthetic_position_body, wrap_hex
from tests.test_rtf_bulk import tiny_rtf

PHONE = "01234567890123456789"

EXPECTED = {
    "frames": 11,
    "integrity_pass": 10,
    "integrity_fail": 1,
    "relations": 4,
    "unknown_types": 9,
    "findings_error": 1,
    "findings_attention": 6,
    "positions": 3,
    "unlocated": 1,
    "alarm": 1,
    "statuses": {"ok": 5, "attention": 4, "fail": 1, "structural": 1},
    "attention_frames": [4, 5, 7, 9],
    "fail_frames": [11],
    "structural_frames": [10],
    "ok_frames": [1, 2, 3, 6, 8],
    "matched_frames": [2, 4, 6, 8],
}


def _rec(name: str, data: bytes, declare_delta: int = 0) -> list[str]:
    lines = [f"DEMO 10:00:01 Text  {name}.Len={len(data) + declare_delta},"
             f"Addr=0x1234,0,Data="]
    lines += [f"DEMO 10:00:01 Text  {c}" for c in wrap_hex(data)]
    return lines


def _frame(msg_id: int, body: bytes = b"", serial: int = 1, **kw) -> bytes:
    return frame808(msg_id, body, version="2019", phone=PHONE, serial=serial, **kw)


def rich_demo_log() -> str:
    """12-record synthetic demo log used by the GUI tests."""
    lines: list[str] = []
    lines += _rec("DEMO_SEND", _frame(
        0x0200, synthetic_position_body(status=0x00080003, extras=True),
        serial=24))
    lines += _rec("DEMO_RECV", _frame(
        0x8001, (24).to_bytes(2, "big") + (0x0200).to_bytes(2, "big") + b"\x00",
        serial=99))
    lines += _rec("DEMO_SEND", _frame(
        0x0200, synthetic_position_body(status=0x00080001, lat=0, lon=0,
                                       extras=False), serial=25))
    lines += _rec("DEMO_RECV", _frame(
        0x8001, (25).to_bytes(2, "big") + (0x0200).to_bytes(2, "big") + b"\x01",
        serial=100))
    lines += _rec("DEMO_SEND", _frame(
        0x0200, synthetic_position_body(alarm=1, status=0x00080002, speed=600,
                                       direction=90, extras=True), serial=26))
    lines += _rec("DEMO_RECV", _frame(
        0x8001, (26).to_bytes(2, "big") + (0x0200).to_bytes(2, "big") + b"\x00",
        serial=101))
    lines += _rec("DEMO_RECV", _frame(0x8300, b"\x01" + b"DEMO TEXT", serial=7))
    lines += _rec("DEMO_SEND", _frame(
        0x0001, (7).to_bytes(2, "big") + (0x8300).to_bytes(2, "big") + b"\x00",
        serial=20))
    lines += _rec("DEMO_SEND", _frame(0x9208, b"\x00\x01", serial=1))
    lines += _rec("DEMO_SEND", _frame(0x0002, b"", serial=3))
    lines += _rec("DEMO_SEND", _frame(
        0x0200, synthetic_position_body(status=0x00080003, extras=False),
        serial=28, bad_checksum=True))
    lines += _rec("DEMO_SEND", _frame(
        0x0200, synthetic_position_body(status=0x00080003, extras=False),
        serial=29), declare_delta=-9)
    lines.append("DEMO 10:00:01 Hand  命令7A 长度5B 跟踪@RE,RPC out gprs packet "
                 "len=102 Result=1 校验84")
    lines.append("DEMO 10:00:01 Handset 内部状态快照（合成）")
    lines.append("DEMO 10:00:02 Text  DEMO_CFG.Len=8,Addr=0x1234,0,Data="
                 "4142434445464748")
    return "\n".join(lines) + "\n"


def rich_demo_rtf() -> bytes:
    return tiny_rtf(rich_demo_log().strip())
