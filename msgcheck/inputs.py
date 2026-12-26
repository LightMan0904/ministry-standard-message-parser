"""Loss-aware input adapters.

Hex/log input is intentionally not a general "find hex words in any text"
scanner.  A line must either be a pure hex byte stream or use the documented
serial-log prefix (optionally with a chunk number).  Dates, clock times and
ordinary words never enter the byte stream.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
import sys

from .diagnostics import (
    Diagnostic, ODD_HEX_DIGIT, NO_DATA, UNREADABLE_FILE, WARNING,
    info as make_info,
)

HEXCHARS = set("0123456789abcdefABCDEF")
TIME_RE = re.compile(r"^\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d{1,3})?$")
DATE_RE = re.compile(
    r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[T_]\d{1,2}:\d{2}(?::\d{2})?)?$"
)
SEP_RE = re.compile(r"[-_\s]")
HEX_SEP_RE = re.compile(r"[\s_:-]+")


@dataclass
class InputSource:
    name: str
    data: bytes = b""
    binary: bool = False
    diagnostics: list[Diagnostic] = field(default_factory=list)

    @property
    def size(self):
        return len(self.data)


def decode_log_bytes(raw: bytes) -> tuple[str, str]:
    """Decode text logs without replacement characters.

    UTF-8 (with optional BOM) is preferred; GB18030 covers Windows Chinese
    logs; Latin-1 is a final byte-preserving fallback for arbitrary ASCII/hex.
    """
    for enc in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1"), "latin-1"


def _token_hex(tok: str):
    """Convert one token using the documented legacy separators, or None."""
    tok = tok.strip().strip(",;")
    if not tok or TIME_RE.match(tok) or DATE_RE.match(tok):
        return None
    t = tok.replace("：", ":")
    if t.lower().startswith("0x"):
        t = t[2:]
        if not t:
            return None
    if ":" in t:
        segs = [SEP_RE.sub("", s) for s in t.split(":")]
        if segs and segs[-1] == "":       # e.g. "01:"
            return None
        if (len(segs) == 2 and 0 < len(segs[0]) <= 4
                and len(segs[1]) % 2 == 0 and segs[1]
                and all(c in HEXCHARS for c in segs[0] + segs[1])):
            # chunk/index prefix followed by an even-length byte stream
            t = segs[1]
        elif all(1 <= len(s) <= 2 and all(c in HEXCHARS for c in s) for s in segs):
            t = "".join(segs)             # 7E:01:10
        else:
            return None
    t = SEP_RE.sub("", t)
    if t and all(c in HEXCHARS for c in t):
        return t
    return None


def _has_digit(hexstr: str) -> bool:
    return any("0" <= c <= "9" for c in hexstr)


def extract_hex(text: str) -> tuple[bytes, list[Diagnostic]]:
    """Extract a byte stream from strict hex or documented serial lines."""
    parts: list[str] = []
    diags: list[Diagnostic] = []
    for lineno, original in enumerate(text.splitlines(), 1):
        line = original.strip()
        if not line:
            continue
        tokens = line.split()
        # First interpret an all-hex line (including one bare lowercase word)
        # as an explicit byte stream.  Anything that fails token conversion,
        # such as a serial prefix, falls through to the embedded-line parser.
        pure = []
        pure_ok = True
        for tok in tokens:
            h = _token_hex(tok)
            if h is None:
                pure_ok = False
                break
            pure.append(h)
        if pure_ok and pure:
            parts.extend(pure)
            continue
        # Serial/log line: ignore metadata before the payload; from the first
        # payload-like token onward collect contiguous hex tokens.  Requiring
        # at least one decimal digit in a payload token prevents words made of
        # A-F letters ("deadbeef", "cafe") from being swallowed as log noise.
        started = False
        for tok in tokens:
            h = _token_hex(tok)
            if h is not None and _has_digit(h):
                started = True
                parts.append(h)
            elif started:
                # A non-hex word after payload starts ends this line's payload;
                # stop rather than concatenate trailing comment digits.
                break
    s = "".join(parts)
    if not s:
        diags.append(make_info(NO_DATA, "没有从输入中识别出十六进制字节", "input"))
        return b"", diags
    if len(s) % 2:
        diags.append(Diagnostic(
            ODD_HEX_DIGIT, WARNING, "input",
            f"十六进制字符总数为奇数（{len(s)}），末尾多出的 1 个半字节已忽略",
        ))
        s = s[:-1]
    return bytes.fromhex(s), diags


def load_text_source(name: str, text: str) -> InputSource:
    data, diags = extract_hex(text)
    return InputSource(name=name, data=data, binary=False, diagnostics=diags)


def load_raw_bytes(name: str, raw: bytes) -> InputSource:
    return InputSource(name=name, data=raw, binary=True)


def read_file_source(path: str, raw: bool = False) -> InputSource:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        return InputSource(name=path, diagnostics=[
            Diagnostic(UNREADABLE_FILE, "error", "input",
                       f"无法读取输入文件：{exc.strerror or exc}")
        ])
    if raw:
        return load_raw_bytes(path, data)
    text, _enc = decode_log_bytes(data)
    return load_text_source(path, text)


def read_stdin_source(raw: bool = False) -> InputSource:
    stream = getattr(sys.stdin, "buffer", None)
    data = stream.read() if stream is not None else sys.stdin.read().encode("utf-8")
    if raw:
        return load_raw_bytes("<stdin>", data)
    text, _enc = decode_log_bytes(data)
    return load_text_source("<stdin>", text)


def load_inline_source(text: str) -> InputSource:
    # Older drag/CLI use passed raw hex strings as positional arguments.
    # On Windows os.path.isfile on long hex strings may raise; callers only
    # try existing paths first.
    return load_text_source("<argument>", text)
