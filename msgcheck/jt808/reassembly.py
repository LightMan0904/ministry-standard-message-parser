"""Bounded, in-memory JT/T 808 subpackage reassembly.

The supplied standards require the fragments of one message to carry
consecutively increasing message serial numbers and require a retransmitted
fragment to be byte-for-byte identical to the original.  Therefore the
grouping identity is the *implied first-packet serial* derived from the
fragment's own serial and package index, not the raw serial alone.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from ..diagnostics import (
    Diagnostic, GROUP_COMPLETE, GROUP_CONFLICT, GROUP_DUPLICATE,
    GROUP_INCOMPLETE, GROUP_LIMIT, WARNING, info, warning,
)
from ..report import (
    BODY_FULL, BODY_PARTIAL, BODY_UNSUPPORTED, BODY_FULL as _FULL,
    FrameResult, MessageGroup,
)

MAX_TOTAL_PACKAGES = 4096
MAX_REASSEMBLED_BYTES = 8 * 1024 * 1024


@dataclass
class _Slot:
    first_frame_pos: int
    total: int
    indices: dict = field(default_factory=dict)  # index -> (frame_pos, body)
    diagnostics: list = field(default_factory=list)
    duplicate_count: int = 0
    conflict: bool = False
    limited: bool = False
    assembled_once: bool = False


def _make_group(group_id, key, frame_pos, frame):
    md = frame.metadata
    return MessageGroup(
        group_id=group_id, key=key, protocol="jt808",
        envelope=frame.envelope, version=frame.version,
        schema_profile=frame.schema_profile,
        terminal_hex=md.get("phone_raw_hex", ""),
        message_id=frame.message_id, message_name=frame.message_name,
        direction=frame.direction,
    )


def reassemble(frames: list[FrameResult], decode_message, profile="core"):
    """Return MessageGroup list.  ``decode_message`` has the same keyword
    signature as engine.decode_body_for()."""
    groups: list[MessageGroup] = []
    slots: "OrderedDict[tuple, _Slot]" = OrderedDict()
    group_by_key: dict[tuple, MessageGroup] = {}
    for pos, frame in enumerate(frames, 1):
        if frame.protocol != "jt808" or frame.integrity != "pass":
            continue
        md = frame.metadata
        if not md.get("has_subpackage"):
            continue
        idx = md.get("package_index")
        total = md.get("total_packages")
        if not idx or not total:
            continue
        first_serial = (md["serial"] - (idx - 1)) & 0xFFFF
        key = (md.get("source_id"), frame.envelope, md.get("phone_raw_hex"),
               frame.message_id, first_serial)
        body = frame.decoded[md["header_len"]:md["header_len"] + md["declared_body_length"]]
        if key not in slots:
            gid = f"G{len(slots) + 1:03d}"
            grp = _make_group(gid, key, pos, frame)
            grp.expected_first_serial = first_serial
            grp.total = total
            groups.append(grp)
            group_by_key[key] = grp
            slots[key] = _Slot(pos, total)
            if total > MAX_TOTAL_PACKAGES:
                slot = slots[key]
                slot.limited = True
                slot.diagnostics.append(warning(
                    GROUP_LIMIT,
                    f"消息总包数 {total} 超过上限 {MAX_TOTAL_PACKAGES}，不组装",
                    "reassembly"))
        slot = slots[key]
        grp = group_by_key[key]
        grp.fragment_numbers.append(pos)
        if not slot.assembled_once:
            if total != slot.total:
                slot.conflict = True
                slot.diagnostics.append(warning(
                    GROUP_CONFLICT,
                    f"同组分包声明的总包数不一致：{slot.total} ≠ {total}",
                    "reassembly"))
            if idx in slot.indices:
                old_pos, old_body = slot.indices[idx]
                if old_body == body:
                    slot.duplicate_count += 1
                    slot.diagnostics.append(info(
                        GROUP_DUPLICATE,
                        f"包序号 {idx} 重复且内容完全相同（帧 #{old_pos} 与 #{pos}），只计一次",
                        "reassembly"))
                else:
                    slot.conflict = True
                    slot.diagnostics.append(warning(
                        GROUP_CONFLICT,
                        f"包序号 {idx} 重复但内容不同（帧 #{old_pos} 与 #{pos}），不覆盖、不组装",
                        "reassembly"))
            else:
                current_bytes = sum(len(v[1]) for v in slot.indices.values()) + len(body)
                if current_bytes > MAX_REASSEMBLED_BYTES:
                    slot.limited = True
                    slot.diagnostics.append(warning(
                        GROUP_LIMIT,
                        f"累计消息体超过上限 {MAX_REASSEMBLED_BYTES} 字节，不组装",
                        "reassembly"))
                slot.indices[idx] = (pos, body)
        else:
            # A completed group is frozen.  Only an identical retransmission
            # is absorbed as a duplicate; anything else is a conflict.
            old = slot.indices.get(idx)
            if old is not None and old[1] == body:
                slot.duplicate_count += 1
                slot.diagnostics.append(info(
                    GROUP_DUPLICATE,
                    f"已完成组的包序号 {idx} 再次同内容出现（帧 #{pos}），只计一次",
                    "reassembly"))
            else:
                slot.conflict = True
                slot.diagnostics.append(warning(
                    GROUP_CONFLICT,
                    f"已完成组收到同键新内容（帧 #{pos}，包序号 {idx}）；冻结旧结果并标记冲突",
                    "reassembly"))
        # Refresh status for this group after each arrival.
        grp.received_indices = sorted(slot.indices)
        grp.missing_indices = [k for k in range(1, slot.total + 1)
                               if k not in slot.indices]
        grp.duplicate_count = slot.duplicate_count
        grp.diagnostics = list(slot.diagnostics)
        grp.message_name = frame.message_name or grp.message_name
        if slot.conflict or slot.limited:
            grp.status = "limit" if slot.limited and not slot.conflict else "conflict"
            grp.body_status = BODY_UNSUPPORTED
            grp.assembled_body = b""
            grp.fields = []
            grp.message = "分包冲突，未产生组装消息体"
            slot.assembled_once = False
            continue
        if len(slot.indices) == slot.total and all(
                k in slot.indices for k in range(1, slot.total + 1)):
            if not slot.assembled_once:
                assembled = b"".join(slot.indices[k][1] for k in range(1, slot.total + 1))
                if len(assembled) > MAX_REASSEMBLED_BYTES:
                    slot.limited = True
                    slot.diagnostics.append(warning(
                        GROUP_LIMIT, "组装后长度超过资源上限", "reassembly"))
                    grp.status = "limit"
                    grp.body_status = BODY_UNSUPPORTED
                    continue
                slot.assembled_once = True
                grp.status = "assembled"
                grp.assembled_body = assembled
                grp.diagnostics.append(info(
                    GROUP_COMPLETE,
                    f"已按包序 1..{slot.total} 组装 {len(assembled)} 字节消息体",
                    "reassembly"))
                result = decode_message(
                    message_id=frame.message_id,
                    schema_version=md.get("schema_version"),
                    body=assembled,
                    profile=profile,
                    envelope=frame.envelope,
                    base_offset=0,
                )
                if result is None:
                    grp.body_status = BODY_UNSUPPORTED
                else:
                    grp.message_name = result.name or grp.message_name
                    grp.body_status = result.status
                    grp.fields = list(result.fields)
                    grp.diagnostics.extend(result.diagnostics)
                grp.message = f"分包组装完成：{len(assembled)} 字节，{slot.total}/{slot.total} 包"
            # identical retransmissions after completion keep assembled state
        else:
            grp.status = "incomplete"
            grp.body_status = BODY_UNSUPPORTED
            missing_text = ", ".join(str(k) for k in grp.missing_indices)
            grp.diagnostics.append(warning(
                GROUP_INCOMPLETE,
                f"已收 {len(slot.indices)}/{slot.total} 包，缺包序号：{missing_text}",
                "reassembly"))
            grp.message = f"分包未完成：{len(slot.indices)}/{slot.total}"
    return groups

