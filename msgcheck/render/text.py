"""Human-readable report for CLI and copy-to-ticket use."""
from __future__ import annotations

from ..report import (
    BODY_FULL, BODY_PARTIAL, BODY_UNSUPPORTED, INTEGRITY_AMBIGUOUS,
    INTEGRITY_FAIL, INTEGRITY_INCOMPLETE, INTEGRITY_PASS, Report, bytes_hex,
    spaced_hex,
)

RESET = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"

INTEGRITY_TEXT = {
    INTEGRITY_PASS: "通过",
    INTEGRITY_FAIL: "失败",
    INTEGRITY_INCOMPLETE: "未闭合/截断",
    INTEGRITY_AMBIGUOUS: "协议歧义",
}
BODY_TEXT = {
    BODY_FULL: "完整解码",
    BODY_PARTIAL: "部分解码",
    BODY_UNSUPPORTED: "未解码/仅原始",
}
VERSION_DISPLAY = {
    "2013-reference": "808-2013参考版（旧版头）",
    "2019": "JT/T 808-2019",
    "legacy-private": "旧私有格式",
}


def _display_version(version, envelope):
    if version in VERSION_DISPLAY:
        return VERSION_DISPLAY[version]
    if envelope == "legacy":
        return "旧私有格式"
    return version or envelope or "未知"


def _value_text(field, full, limit):
    v = field.value
    if isinstance(v, str):
        # Empty string is meaningful for STRING fields.
        return repr(v) if v == "" else v
    if isinstance(v, int):
        return str(v)
    if isinstance(v, dict):
        return str(v)
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v)
    data = field.raw
    if not data:
        return "（无原始字节）"
    shown = data if full or len(data) <= limit else data[:limit]
    text = spaced_hex(shown)
    if len(shown) < len(data):
        text += f" …（共{len(data)}字节，加 --full 显示全部）"
    return text


def _render_field(f, indent, full, limit, lines, palette):
    off = "----" if f.offset is None else f"0x{f.offset:04X}"
    wire = ""
    if f.wire_offset is not None and f.offset is not None and f.wire_offset != f.offset:
        wire = f" 线上@0x{f.wire_offset:04X}"
    size = f.length if f.length is not None else len(f.raw)
    val = _value_text(f, full, limit)
    note = f"  · {f.note}" if f.note else ""
    lines.append(f"{' ' * indent}{off}  {size:>5}B  {f.name}: {val}{wire}{note}")
    for c in f.children:
        _render_field(c, indent + 2, full, limit, lines, palette)


def _diag_line(d):
    label = {"error": "错误", "warning": "警告", "info": "提示"}.get(d.severity, d.severity)
    where = ""
    if d.start is not None:
        where = f" @0x{d.start:04X}"
        if d.end is not None and d.end != d.start:
            where += f"..0x{d.end - 1:04X}"
    return f"  [{label}] {d.code}{where}: {d.message}"


def render_text(report: Report, *, full=False, summary=False, color=False) -> str:
    """Plain text with optional ANSI; deterministic and copy friendly."""
    def pal(text, code):
        return code + text + RESET if color and code else text

    lines: list[str] = []
    if report.profile == "jt1078-signal":
        lines.append(pal("语义档：1078 报批稿参考（非正式标准符合性；2019 信封承载为工程试验组合）", YELLOW))
    if summary:
        lines.append(pal(f"{'#':>4} {'协议/版本':<26} {'完整性':<12} {'消息体':<10} 摘要", BOLD))
        for n, f in enumerate(report.frames, 1):
            integ = INTEGRITY_TEXT.get(f.integrity, f.integrity)
            body = BODY_TEXT.get(f.body_status, f.body_status)
            fmt = f"{f.envelope}/{f.version}/{f.schema_profile}"
            ident = (f"0x{f.message_id:04X} " if f.message_id is not None else "") + (f.message_name or "")
            line = f"{n:>4} {fmt:<26} {integ:<12} {body:<10} {ident} {f.summary}".rstrip()
            lines.append(pal(line, GREEN if f.integrity == INTEGRITY_PASS and
                             f.body_status == BODY_FULL else
                             RED if f.integrity == INTEGRITY_FAIL else YELLOW))
        for g in report.groups:
            line = (f"  组 {g.group_id} {g.envelope}/{g.version} "
                    f"0x{g.message_id:04X} {g.message_name} [{g.status}] {g.message}")
            lines.append(pal(line, GREEN if g.status == "assembled" else YELLOW))
    else:
        for n, f in enumerate(report.frames, 1):
            lines.append(pal("=" * 86, DIM))
            ver = _display_version(f.version, f.envelope)
            title = (f"报文 #{n}  共{len(f.raw)}字节  {ver}  profile={f.schema_profile}  "
                     f"完整性={INTEGRITY_TEXT.get(f.integrity, f.integrity)}  "
                     f"消息体={BODY_TEXT.get(f.body_status, f.body_status)}")
            lines.append(pal(title, BOLD))
            if f.protocol == "legacy":
                lines.append(f"  方向/类型: {f.direction or '—'}  {f.message_name or ''}")
            else:
                ident = f"0x{f.message_id:04X}" if f.message_id is not None else "—"
                lines.append(f"  消息: {ident} {f.message_name or '（未命名）'}  方向: {f.direction or '—'}"
                             f"  来源: {f.source} @字节{f.wire_start}..{f.wire_end - 1}")
                md = f.metadata
                if "checksum_calculated" in md:
                    lines.append(
                        f"  完整性证据: XOR计算 {md['checksum_calculated']:02X} / 帧内 "
                        f"{md['checksum_received']:02X}；去转义后 {len(f.decoded)} 字节，"
                        f"声明体长 {md.get('declared_body_length')}，头长 {md.get('header_len')}")
                elif f.integrity in (INTEGRITY_INCOMPLETE, INTEGRITY_AMBIGUOUS):
                    lines.append("  完整性证据: 见下方诊断；未对消息体作语义推断")
            lines.append(pal("─" * 86, DIM))
            if f.fields:
                lines.append("  解码后帧内偏移 / 长度 / 字段（线上@为转义前原始帧偏移，仅不同时标出）")
                for field in f.fields:
                    _render_field(field, 2, full, 128, lines, pal)
            elif f.raw:
                preview = f.raw if full else f.raw[:256]
                lines.append("  原始字节: " + spaced_hex(preview) +
                             (" …" if len(preview) < len(f.raw) else ""))
            if f.protocol == "legacy" and f.metadata.get("cmd_hex"):
                md = f.metadata
                if md.get("checksum_calculated") is not None and md.get("checksum_received") is not None:
                    alt = md.get("checksum_alternatives") or {}
                    lines.append(f"  校验口径: 原算法计算 {md['checksum_calculated']:02X} / "
                                 f"帧内 {md['checksum_received']:02X}；"
                                 f"对照 含SOH={alt.get('soh', 0):02X} 含7E={alt.get('head', 0):02X} "
                                 f"全含={alt.get('all', 0):02X}")
            for d in f.diagnostics:
                lines.append(pal(_diag_line(d), RED if d.severity == "error" else
                                 YELLOW if d.severity == "warning" else DIM))
            lines.append("")
        if report.groups:
            lines.append(pal("=" * 86, DIM))
            lines.append(pal("分包重组结果（每个原始分包仍在上方独立报告）", BOLD))
            for g in report.groups:
                state = {"assembled": "已组装完整", "incomplete": "未收齐",
                         "conflict": "冲突", "limit": "超资源上限"}.get(g.status, g.status)
                lines.append(pal(f"  组 {g.group_id}  {g.envelope}/{g.version}  0x{g.message_id:04X} "
                                 f"{g.message_name}  方向:{g.direction}  [{state}]  {g.message}", BOLD))
                lines.append(f"    终端标识(原始): {g.terminal_hex}  总包数:{g.total}  已收:{g.received_indices}  "
                             f"缺:{g.missing_indices}  重复:{g.duplicate_count}  原帧:{g.fragment_numbers}")
                for field in g.fields:
                    _render_field(field, 4, full, 128, lines, pal)
                for d in g.diagnostics:
                    lines.append(pal(_diag_line(d), RED if d.severity == "error" else
                                     YELLOW if d.severity == "warning" else DIM))
                lines.append("")
        if report.noise:
            for n in report.noise:
                lines.append(pal(f"  非帧/噪声: {n.source} 字节 {n.wire_start}..{n.wire_end - 1}（{n.length}B） {n.detail}", DIM))
    for d in report.diagnostics:
        lines.append(pal(_diag_line(d), RED if d.severity == "error" else
                         YELLOW if d.severity == "warning" else DIM))
    if report.headline:
        lines.append(pal(report.headline, GREEN if report.exit_code == 0 else
                         RED if report.exit_code == 1 else YELLOW))
    if report.profile == "jt1078-signal":
        lines.append(pal("声明：以上 1078 解释来自报批稿参考，不代表正式 JT/T 1078 符合性；媒体/FTP/HTTP/809 未解析。", YELLOW))
    if report.frames:
        lines.append("提示：结果/JSON含输入原始字节，可能包含设备号、卡号、位置或凭证；分享前请自行脱敏。")
    return "\n".join(lines).rstrip() + "\n"


def render_legacy_compat(info, idx, total, pal, opts):
    """Compatibility helper used only by callers of the old module API."""
    from ..report import Report
    from ..framing.legacy import _normalized
    f = _normalized(info, info["raw"], input_index=idx)
    r = Report(frames=[f], protocol_mode="legacy", profile="core")
    r.exit_code = 0 if f.integrity == INTEGRITY_PASS else 1
    return render_text(r, full=bool(getattr(opts, "full", False)),
                       summary=False, color=bool(getattr(pal, "enabled", False)))

