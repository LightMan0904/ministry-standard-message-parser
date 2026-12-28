"""Command-line interface for the neutral multprotocol checker."""
from __future__ import annotations

import argparse
import os
import sys

from . import APP_NAME, PRODUCT_STAGE, VERSION
from .capture import (
    CaptureDocument, capture_from_bytes, capture_from_raw, capture_from_text,
)
from .diagnostics import Diagnostic, NO_DATA, UNREADABLE_FILE, error
from .engine import decode_sources
from .inputs import (
    InputSource, load_inline_source, load_raw_bytes, load_text_source,
    read_file_source, read_stdin_source,
)
from .render.jsonout import render_json
from .render.text import render_text
from .insight.export import build_export_insight, export_json_text
from .insight.bulk import analyze_capture, render_bulk_brief


def build_parser():
    ap = argparse.ArgumentParser(
        prog="frame_check.py",
        description="离线校验/解析旧私有帧、JT/T 808（2013参考旧头、2019）及 JT/T 1078 报批稿终端信令。",
        epilog="示例：\n"
               "  python frame_check.py \"7E ...\"\n"
               "  python frame_check.py -f sample.rtf                  # 默认：RTF/日志批量总览\n"
               "  python frame_check.py -f sample.txt --protocol jt808 --version auto\n"
               "  python frame_check.py -f log.txt --protocol jt808 --profile jt1078-signal\n"
               "  python frame_check.py -f log.txt --detail --full      # 完整字段证据\n"
               "  支持 RTF/文本十六进制/串口及 Text/Hand 日志；--raw 读取原始字节，不解析 pcap。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("data", nargs="*", help="十六进制报文、既有串口日志行，或已是文件路径的输入")
    ap.add_argument("-f", "--file", action="append", default=[], help="输入文件（可重复；不同文件不参与同一分包重组）")
    ap.add_argument("-q", "--summary", action="store_true", help="兼容的逐帧结构摘要（旧格式）")
    ap.add_argument("--detail", action="store_true", help="显示完整字段明细/长定义等证据（旧字段视图，不是默认）")
    ap.add_argument("--full", action="store_true", help="原始数据区完整输出；默认摘要下等同请求详细证据")
    ap.add_argument("--json", action="store_true", help="输出纯 JSON；默认 schema v2（摘要+语义事实+完整证据）")
    ap.add_argument("--json-version", choices=["2", "1"], default="2", help="JSON契约：2=新语义报告（默认），1=冻结的旧结构投影")
    ap.add_argument("--no-color", action="store_true", help="不使用 ANSI 颜色")
    ap.add_argument("--protocol", choices=["auto", "legacy", "jt808"], default="auto",
                    help="信封/定界协议；auto 两种都验证，均成立时报歧义")
    ap.add_argument("--version", choices=["auto", "2013", "2019"], default="auto",
                    help="JT808 语义版本；2013 指提供的旧版头参考文本，不代表正式编号符合性")
    ap.add_argument("--profile", choices=["auto", "core", "jt1078-signal"], default="auto",
                    help="auto 默认：核心 808 语义优先，仅核心未收录的消息 ID 按 1078 报批稿参考信令回退；"
                         "core 纯 808 语义；jt1078-signal 显式启用 1078 报批稿参考档")
    ap.add_argument("--raw", action="store_true", help="把文件/stdin 当作原始字节，不做十六进制文本转换")
    ap.add_argument("-V", "--app-version", action="version",
                    version=f"{APP_NAME} V{VERSION} {PRODUCT_STAGE}")
    return ap


def _validate_args(ap, args):
    if args.protocol == "legacy" and args.version != "auto":
        ap.error("--version 只用于 JT808；legacy 没有 2013/2019 版本选择")
    if args.protocol == "legacy" and args.profile == "jt1078-signal":
        ap.error("--profile jt1078-signal 需要 JT808 信封承载，不能与 --protocol legacy 同用")
    if args.json and args.summary:
        ap.error("--json 与 --summary 不能同时使用；JSON 已包含结构化和摘要字段")
    if args.raw and args.data:
        ap.error("--raw 只读取 -f 文件或标准输入；位置参数始终按十六进制/日志文本解释")


def _interactive_text():
    print("=" * 72)
    print(f" {APP_NAME} —— 粘贴十六进制/串口日志行（可多行，空行后开始校验）")
    print(" 示例：7E 01 10 ...  或  串4 14:17:16 Text 01:7E0110...")
    print("=" * 72)
    lines = []
    try:
        while True:
            line = input(" 报文 > " if not lines else "      > ")
            if not line.strip():
                break
            lines.append(line)
    except (EOFError, KeyboardInterrupt):
        pass
    return "\n".join(lines)


def _empty_error_capture(name, message, sid):
    cap = CaptureDocument(source_name=name, source_id=sid, payload=b"",
                          records=[], diagnostics=[error(UNREADABLE_FILE, message, "input")])
    return cap


def collect_captures(args) -> list[CaptureDocument]:
    captures: list[CaptureDocument] = []
    inline: list[str] = []

    def add(cap):
        cap.source_id = len(captures) + 1
        captures.append(cap)

    def from_path(path, raw):
        sid = len(captures) + 1
        if raw:
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError as exc:
                add(_empty_error_capture(path, f"无法读取输入文件：{exc.strerror or exc}", sid))
                return
            add(capture_from_raw(data, path, sid))
        else:
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError as exc:
                add(_empty_error_capture(path, f"无法读取输入文件：{exc.strerror or exc}", sid))
                return
            add(capture_from_bytes(data, path, sid))

    for item in args.data:
        try:
            is_file = os.path.isfile(item)
        except (OSError, ValueError):
            is_file = False
        if is_file:
            from_path(item, raw=False)
        else:
            inline.append(item)
    if inline:
        text = "\n".join(inline)
        if len(text) > 2 and text.startswith("@"):
            # Do not silently guess: make accidental missing-file usage clear.
            candidate = text[1:]
            if not os.path.isfile(candidate):
                return [_empty_error_capture(
                    candidate, f"输入文件不存在或不可读：{candidate}", 1)]
        add(capture_from_text(text, "<argument>", len(captures) + 1))
    for path in args.file:
        from_path(path, args.raw)
    if not args.data and not args.file:
        if args.raw:
            stream = getattr(sys.stdin, "buffer", None)
            data = stream.read() if stream is not None else sys.stdin.read().encode("utf-8")
            add(capture_from_raw(data, "<stdin>", len(captures) + 1))
        elif not sys.stdin.isatty():
            stream = getattr(sys.stdin, "buffer", None)
            data = stream.read() if stream is not None else sys.stdin.read().encode("utf-8")
            add(capture_from_bytes(data, "<stdin>", len(captures) + 1))
        else:
            add(capture_from_text(_interactive_text(), "<interactive>", len(captures) + 1))
    return captures


def collect_sources(args) -> list[InputSource]:
    """Compatibility helper for earlier callers; new code uses captures."""
    return [c.to_input_source() for c in collect_captures(args)]


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    _validate_args(ap, args)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    captures = collect_captures(args)
    sources = [c.to_input_source() for c in captures]
    report = decode_sources(sources, protocol=args.protocol,
                            version=args.version, profile=args.profile)
    # Input-only failures (missing file, empty/garbage input) use exit 2.
    if not report.frames:
        report.exit_code = 2
        if any(d.severity == "error" for d in report.diagnostics):
            report.exit_code = 2
    insight = build_export_insight(captures, protocol=args.protocol,
                                   version=args.version, profile=args.profile,
                                   report=report)
    bulk_reports = [analyze_capture(c, protocol=args.protocol,
                                    version=args.version, profile=args.profile)
                    for c in captures]
    if args.json:
        if args.json_version == "1":
            text = render_json(report) + "\n"
        else:
            text = export_json_text(insight)
    elif args.detail or args.full:
        color = (not args.no_color and not os.environ.get("NO_COLOR")
                 and bool(getattr(sys.stdout, "isatty", lambda: False)()))
        text = render_text(report, full=args.full, summary=args.summary, color=color)
    elif args.summary:
        text = render_text(report, full=False, summary=True, color=False)
    else:
        text = "\n".join(render_bulk_brief(b) for b in bulk_reports)
        if len(bulk_reports) == 1 and bulk_reports[0].exit_code == 1:
            report.exit_code = 1
        elif any(b.exit_code == 1 for b in bulk_reports):
            report.exit_code = 1
        elif any(b.exit_code == 3 for b in bulk_reports):
            report.exit_code = 3
        elif all(b.exit_code == 2 for b in bulk_reports):
            report.exit_code = 2
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:
            pass
        return report.exit_code
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
