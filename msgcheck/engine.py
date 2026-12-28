"""Offline decoding orchestration: inputs -> frames -> bodies -> groups."""
from __future__ import annotations

from dataclasses import replace

from .diagnostics import (
    AMBIGUOUS_PROTOCOL, DIRECTORY_ONLY, ENCRYPTED_BODY, EXPERIMENTAL_COMBINATION,
    GROUP_COMPLETE, NO_DATA, PROFILE_MISMATCH, REFERENCE_ONLY, TOO_SHORT,
    UNCLOSED_FRAME, UNKNOWN_STRUCTURE, UNSUPPORTED_ENCRYPTION,
    UNSUPPORTED_MESSAGE, Diagnostic, INFO, WARNING, error, info, warning,
)
from .framing.jt808 import EnvelopeResult, attach_wire_offsets, parse_808_inner, unescape
from .framing.legacy import _normalized, looks_like_legacy, parse_legacy_frame, scan_legacy
from .jt1078 import PROFILE as JTT1078_PROFILE, REFERENCE_NOTE
from .jt808.header import SCHEMA_2013, SCHEMA_2019
from .jt808.reassembly import reassemble
from .jt808.schemas import get_schema
from .jt808.schemas._base import decode_schema
from .readers import DecodeContext
from .report import (
    BODY_FULL, BODY_PARTIAL, BODY_UNSUPPORTED, INTEGRITY_AMBIGUOUS,
    INTEGRITY_INCOMPLETE, INTEGRITY_PASS, BodyResult, Field, FrameResult,
    MessageGroup, NoiseRegion, Report, bytes_hex,
)

MAX_RAW_INNER = 4096  # far above worst-case escaped 808 frame (~2.1 KiB)

# 2019 Appendix B still lists these names but chapter 8 no longer specifies a
# body.  They are deliberately not registered as 2019 decoders.
DIRECTORY_ONLY_2019 = {
    0x8301: "事件设置（仅目录）",
    0x0301: "事件报告（仅目录）",
    0x8302: "提问下发（仅目录）",
    0x0302: "提问应答（仅目录）",
    0x8303: "信息点播菜单设置（仅目录）",
    0x0303: "信息点播/取消（仅目录）",
    0x8304: "信息服务（仅目录）",
}


def _vendor_or_reserved_name(message_id: int) -> str:
    if 0xE000 <= message_id <= 0xEFFF:
        return "厂商自定义上行（原始消息体）"
    if 0xF000 <= message_id <= 0xFFFF:
        return "厂商自定义下行（原始消息体）"
    if 0x0F00 <= message_id <= 0x0FFF:
        return "终端上行保留范围"
    if 0x8F00 <= message_id <= 0x8FFF:
        return "平台下行保留范围"
    return ""


def _resolve_schema(schema_version: str, message_id: int, profile: str):
    """Return (schema, is_reference) for a JT808 body under the given profile.

    ``core`` only knows the 808 registry.  ``jt1078-signal`` explicitly puts
    the 1078 report-for-approval signalling table in front.  ``auto`` keeps
    core semantics for every message the 808 registry knows and falls back
    to the 1078 reference signalling table only for IDs core does not know.
    """
    if schema_version not in (SCHEMA_2013, SCHEMA_2019):
        return None, False
    schema_obj = get_schema(schema_version, message_id)
    if schema_obj is not None:
        return schema_obj, False
    if profile in (JTT1078_PROFILE, "auto"):
        from .jt1078.signaling import get_extension_schema
        schema_obj = get_extension_schema(schema_version, message_id, JTT1078_PROFILE)
        if schema_obj is not None:
            return schema_obj, True
    return None, False


def decode_body_for(*, message_id: int, schema_version: str, body: bytes,
                    profile: str = "core", envelope: str = "",
                    base_offset: int = 0):
    """Return BodyResult, or None when no schema is registered."""
    schema_obj, is_reference = _resolve_schema(schema_version, message_id, profile)
    if schema_obj is None:
        return None
    effective_profile = (JTT1078_PROFILE if is_reference else
                         ("core" if profile == "auto" else profile))
    return decode_schema(schema_obj, body, version=schema_version,
                         profile=effective_profile, message_id=message_id,
                         base_offset=base_offset, envelope=envelope)


def _raw_body_field(body: bytes, header_len: int, label: str, note: str):
    return Field(name=label, raw=body, value=None, offset=header_len, note=note)


def _finalize_808(env: EnvelopeResult, profile: str, *, source_id: int):
    f = env.frame
    h = env.header
    f.metadata["source_id"] = source_id
    if h is None:
        f.metadata.pop("wire_map", None)
        return f
    if f.integrity != INTEGRITY_PASS:
        # Never decode a body whose transport integrity did not pass.
        f.metadata.pop("wire_map", None)
        return f
    # Profiles are explicitly labelled for every framed 808 message so a
    # draft-derived interpretation cannot be mistaken for formal conformance.
    if profile == JTT1078_PROFILE:
        f.add(info(REFERENCE_ONLY, REFERENCE_NOTE, "profile"))
        if f.envelope == "jt808-2019":
            f.add(info(EXPERIMENTAL_COMBINATION,
                       "1078 报批稿承载于 2019 新版信封：工程兼容试验，不是标准符合性结论",
                       "profile"))
    if h.encrypted:
        code = ENCRYPTED_BODY if h.encryption_bits == 1 else UNSUPPORTED_ENCRYPTION
        f.add(warning(code,
                      "消息体属性标明加密/RSA；仅验证帧完整性，不尝试解密消息体",
                      "body"))
        f.body_status = BODY_UNSUPPORTED
        f.message_name = "加密消息体（未解码）"
        f.fields.append(_raw_body_field(env.body, h.header_len, "消息体（密文）",
                                        "原始密文字节，未解密"))
        attach_wire_offsets(f.fields[-1:], env.wire_map)
        f.summary = "帧完整性通过；消息体加密，未解码"
        f.metadata.pop("wire_map", None)
        return f
    schema_version = h.schema_version
    if schema_version not in (SCHEMA_2013, SCHEMA_2019):
        f.body_status = BODY_UNSUPPORTED
        f.message_name = "未知协议版本"
        f.fields.append(_raw_body_field(env.body, h.header_len, "消息体（未知版本）",
                                        "不套用其他版本的字段布局"))
        attach_wire_offsets(f.fields[-1:], env.wire_map)
        f.summary = "帧完整性通过；协议版本未知，消息体未解码"
        f.metadata.pop("wire_map", None)
        return f
    result = decode_body_for(
        message_id=h.message_id, schema_version=schema_version, body=env.body,
        profile=profile, envelope=f.envelope, base_offset=h.header_len,
    )
    if result is None:
        name = _vendor_or_reserved_name(h.message_id)
        if schema_version == SCHEMA_2019 and h.message_id in DIRECTORY_ONLY_2019:
            name = DIRECTORY_ONLY_2019[h.message_id]
            f.add(info(DIRECTORY_ONLY,
                       "2019 附录仍列该 ID 名称，但第 8 章已删除其数据格式；不自动按 2013 结构解码",
                       "body"))
        else:
            f.add(warning(UNSUPPORTED_MESSAGE,
                          f"当前 {schema_version}/{profile} 语义表未收录 0x{h.message_id:04X}；消息体原样保留，不代表帧损坏",
                          "body"))
        f.message_name = name or "未收录消息"
        f.body_status = BODY_UNSUPPORTED
        label = "消息体（仅目录，无格式定义）" if (schema_version == SCHEMA_2019 and
                h.message_id in DIRECTORY_ONLY_2019) else "消息体（未解析，原始字节）"
        f.fields.append(_raw_body_field(env.body, h.header_len, label,
                                        "按原始字节保留，无字段推断"))
        attach_wire_offsets(f.fields[-1:], env.wire_map)
        f.summary = f"帧有效；消息体未支持（0x{h.message_id:04X}）"
        f.metadata.pop("wire_map", None)
        return f
    # Under the auto profile a 1078 draft-signalling body is a per-frame
    # reference fallback only: it is labelled as reference, and never becomes
    # the authoritative core interpretation for IDs the 808 registry knows.
    _, is_reference = _resolve_schema(schema_version, h.message_id, profile)
    if is_reference and profile == "auto":
        f.add(info(REFERENCE_ONLY, REFERENCE_NOTE, "profile"))
        if f.envelope == "jt808-2019":
            f.add(info(EXPERIMENTAL_COMBINATION,
                       "1078 报批稿承载于 2019 新版信封：工程兼容试验，不是标准符合性结论",
                       "profile"))
        f.metadata["reference_fallback"] = True
    f.message_name = result.name
    f.body_status = result.status
    for d in result.diagnostics:
        f.add(d)
    f.fields.extend(result.fields)
    attach_wire_offsets(result.fields, env.wire_map)
    f.summary = f"{result.name}；完整性通过；消息体{ {'full': '完整', 'partial': '部分', 'unsupported': '未支持'}.get(result.status, result.status) }"
    f.metadata.pop("wire_map", None)
    return f


def _unclosed_808(segment: bytes, *, wire_start, source, idx, requested_version,
                  envelope_hint=None) -> FrameResult | None:
    """Classify a plausible unclosed 808 candidate as incomplete, not noise."""
    if len(segment) < 2 or segment[0] != 0x7E:
        return None
    inner = segment[1:]
    decoded, wire_map, esc = unescape(inner)
    from .jt808.header import inspect_content
    hdr, _ = inspect_content(decoded) if len(decoded) >= 4 else (None, [])
    if hdr is None:
        return None
    f = FrameResult(raw=segment, decoded=decoded, protocol="jt808",
                    envelope=hdr.envelope, version=hdr.version_label,
                    schema_profile="core", input_index=idx, source=source,
                    wire_start=wire_start, wire_end=wire_start + len(segment),
                    integrity=INTEGRITY_INCOMPLETE, body_status=BODY_UNSUPPORTED,
                    message_id=hdr.message_id,
                    direction=("终端→平台" if (hdr.message_id & 0x8000) == 0 else "平台→终端"))
    f.add(warning(UNCLOSED_FRAME,
                  "帧缺少结束 7E、校验和或消息体在输入末尾被截断；不能判为完整性通过",
                  "framing"))
    f.fields = list(hdr.fields)
    f.metadata.update({"header_len": hdr.header_len,
                       "declared_body_length": hdr.body_length,
                       "schema_version": hdr.schema_version,
                       "has_subpackage": hdr.has_subpackage,
                       "source_id": 0})
    f.summary = "JT808 帧未闭合/输入截断"
    return f


def _scan_explicit_808(data: bytes, *, source, source_id, requested_version,
                       profile="core"):
    frames: list[FrameResult] = []
    noise: list[NoiseRegion] = []
    pos = [i for i, b in enumerate(data) if b == 0x7E]
    allowed = list(enumerate(pos))
    produced_ranges = []
    idx = 1
    if not pos:
        return frames, noise, idx
    if pos[0] > 0:
        noise.append(NoiseRegion(source, 0, pos[0], "首个 7E 前的字节"))
    for a, p in enumerate(pos):
        for q in pos[a + 1:]:
            # Only consecutive delimiters delimit a candidate.
            if q != pos[a + 1]:
                break
            if q == p + 1:
                break
            inner = data[p + 1:q]
            if len(inner) > MAX_RAW_INNER:
                raw = data[p:q + 1]
                f = FrameResult(raw=raw, decoded=b"", protocol="jt808",
                                envelope="jt808-unknown", version="unknown",
                                schema_profile="core", input_index=idx,
                                source=source, wire_start=p,
                                wire_end=q + 1, integrity="fail",
                                body_status=BODY_UNSUPPORTED)
                f.add(error("FRAME_TOO_LONG",
                            f"两个 7E 之间有 {len(inner)} 字节，超过最大合法原始帧上限 {MAX_RAW_INNER}",
                            "framing", 0, len(raw)))
                f.summary = "JT808 候选超长"
                frames.append(f)
                idx += 1
                break
            env = parse_808_inner(inner, wire_start=p, source=source,
                                  input_index=idx,
                                  requested_version=requested_version)
            frames.append(_finalize_808(env, profile, source_id=source_id))
            idx += 1
            break
    last = pos[-1]
    if last < len(data) - 1:
        segment = data[last:]
        unclosed = _unclosed_808(segment, wire_start=last, source=source,
                                 idx=idx, requested_version=requested_version)
        if unclosed is not None:
            unclosed.metadata["source_id"] = source_id
            frames.append(unclosed)
            idx += 1
        else:
            noise.append(NoiseRegion(source, last + 1, len(data),
                                     "末个有效 7E 后不能构成候选的字节"))
    # A stream containing only one non-empty delimiter... is never produced
    # by the loop above; it was handled as trailing segment.
    return frames, noise, idx


def _scan_auto(data: bytes, *, source, source_id, requested_version, profile):
    # Bare legacy convenience when no opening delimiter exists.
    if len(data) >= 2 and data[0] != 0x7E and data[:2] in (b"\x01\x10", b"\x01\x05"):
        frames, pairs = scan_legacy(data, source=source)
        noise = [NoiseRegion(source, a, b, d) for a, b, d in pairs]
        for f in frames:
            f.metadata["source_id"] = source_id
        return frames, noise, len(frames) + 1
    frames: list[FrameResult] = []
    noise: list[NoiseRegion] = []
    pos = [i for i, b in enumerate(data) if b == 0x7E]
    idx = 1
    if not pos:
        return frames, [NoiseRegion(source, 0, len(data), "未找到任何 7E 定界符")], idx
    if pos[0] > 0:
        noise.append(NoiseRegion(source, 0, pos[0], "首个 7E 前的非帧字节"))
    for a in range(len(pos) - 1):
        p, q = pos[a], pos[a + 1]
        if q == p + 1:
            continue
        inner = data[p + 1:q]
        if len(inner) > MAX_RAW_INNER:
            noise.append(NoiseRegion(source, p, q + 1, "7E 之间内容超过合法帧上限"))
            continue
        raw = data[p:q + 1]
        env = parse_808_inner(inner, wire_start=p, source=source, input_index=idx,
                              requested_version=requested_version)
        jt_ok = env.frame.integrity == INTEGRITY_PASS
        legacy_signature = looks_like_legacy(inner)
        li = parse_legacy_frame(raw) if legacy_signature else None
        lex_ok = bool(legacy_signature) and (
            li.get("kind") == "heartbeat" or
            (li.get("kind") == "command" and li.get("ok") is True))
        if jt_ok and lex_ok:
            f = FrameResult(raw=raw, decoded=b"", protocol="ambiguous",
                            envelope="ambiguous", version="ambiguous",
                            schema_profile="core", input_index=idx, source=source,
                            wire_start=p, wire_end=q + 1,
                            integrity=INTEGRITY_AMBIGUOUS,
                            body_status=BODY_UNSUPPORTED,
                            message_name="协议候选歧义")
            f.add(warning(AMBIGUOUS_PROTOCOL,
                          "同一候选既通过旧私有格式校验，也通过 JT808 校验；不静默择优，请用 --protocol 指定",
                          "framing"))
            f.summary = "旧私有格式与 JT808 两种解释都成立，需显式选择"
            frames.append(f)
            idx += 1
        elif jt_ok:
            f = _finalize_808(env, profile, source_id=source_id)
            frames.append(f)
            idx += 1
        elif lex_ok:
            f = _normalized(li, raw, source=source, input_index=idx, wire_start=p)
            f.metadata["source_id"] = source_id
            frames.append(f)
            idx += 1
        elif looks_like_legacy(inner):
            f = _normalized(li, raw, source=source, input_index=idx, wire_start=p)
            f.metadata["source_id"] = source_id
            frames.append(f)
            idx += 1
        elif env.header is not None:
            f = _finalize_808(env, profile, source_id=source_id)
            # finalize marks failed frame metadata but returns it for display.
            frames.append(f)
            idx += 1
        else:
            noise.append(NoiseRegion(source, p, q + 1, "不能识别为任何已支持协议的候选"))
    # Trailing unclosed 808 or legacy candidate after the last delimiter.
    last = pos[-1]
    if last < len(data) - 1:
        segment = data[last:]
        if data[last + 1:last + 3] in (b"\x01\x10", b"\x01\x05"):
            li = parse_legacy_frame(segment)
            f = _normalized(li, segment, source=source, input_index=idx,
                            wire_start=last)
            f.metadata["source_id"] = source_id
            frames.append(f)
            return frames, noise, idx + 1
        unclosed = _unclosed_808(segment, wire_start=last, source=source, idx=idx,
                                 requested_version=requested_version)
        # For auto, only claim a plausible 808 header (not arbitrary bytes).
        if unclosed is not None and unclosed.metadata.get("schema_version") in (
                SCHEMA_2013, SCHEMA_2019):
            unclosed.metadata["source_id"] = source_id
            frames.append(unclosed)
            idx += 1
        elif not frames or (last + 1 < len(data) and data[last + 1:last + 3] in
                            (b"\x01\x10", b"\x01\x05")):
            noise.append(NoiseRegion(source, last + 1, len(data),
                                     "末尾未闭合且不能确认协议的字节"))
    return frames, noise, idx


def decode_sources(sources, *, protocol="auto", version="auto", profile="core"):
    report = Report(protocol_mode=protocol, version_mode=version, profile=profile)
    report.sources = [s.name for s in sources]
    input_error = False
    for sid, src in enumerate(sources, 1):
        if len(sources) == 1:
            report.sources = [src.name]
        report.diagnostics.extend(src.diagnostics)
        if any(d.severity == "error" for d in src.diagnostics):
            input_error = True
        if not src.data:
            continue
        if protocol == "legacy":
            frames, noise_tuples = scan_legacy(src.data, source=src.name)
            noise = [NoiseRegion(src.name, a, b, d) for a, b, d in noise_tuples]
            for f in frames:
                f.metadata["source_id"] = sid
            report.groups.extend(reassemble(frames, decode_body_for, profile))
            # Legacy frames never form 808 groups; reassemble skips them.
            groups = report.groups
            report.groups = groups
            report.frames.extend(frames)
        elif protocol == "jt808":
            frames, noise, _ = _scan_explicit_808(
                src.data, source=src.name, source_id=sid,
                requested_version=version, profile=profile)
            for f in frames:
                if f.metadata.get("schema_profile") != profile:
                    f.schema_profile = profile
            report.groups.extend(reassemble(frames, decode_body_for, profile))
            report.frames.extend(frames)
        else:
            frames, noise, _ = _scan_auto(
                src.data, source=src.name, source_id=sid,
                requested_version=version, profile=profile)
            report.groups.extend(reassemble(frames, decode_body_for, profile))
            report.frames.extend(frames)
        report.noise.extend(noise)
    # Re-index report frames globally for stable display/JSON regardless of
    # input-source-local original indices.
    for n, f in enumerate(report.frames, 1):
        f.metadata["report_index"] = n
        if f.integrity == INTEGRITY_PASS and f.protocol == "jt808" and not f.summary:
            f.summary = "JT808 帧有效"
    # Profile label propagation for legacy/ambiguous frames is not applicable;
    # for 808 frames that fail before finalization, set profile for clarity.
    # Under profile="auto" a frame that fell back to the 1078 draft signalling
    # table stays labelled as reference so the fallback is never mistaken for
    # core 808 semantics.
    for f in report.frames:
        if f.protocol == "jt808" or f.envelope.startswith("jt808"):
            if profile == "auto" and f.metadata.get("reference_fallback"):
                f.schema_profile = JTT1078_PROFILE
            else:
                f.schema_profile = profile
    if not report.frames:
        report.exit_code = 2
        report.headline = "未识别出任何候选帧"
    else:
        report.exit_code = report.compute_exit()
        if input_error:
            report.exit_code = 1
        c = report.counts()
        report.headline = (
            f"共识别 {c['frames']} 帧：完整性通过 {c['integrity_pass']}，"
            f"失败 {c['integrity_fail']}，未闭合 {c['integrity_incomplete']}，"
            f"歧义 {c['integrity_ambiguous']}；组装完整 {c['groups_assembled']} 组"
        )
    return report
