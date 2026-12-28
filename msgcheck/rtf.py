"""Small, independent RTF reader for serial-log wrappers (V0.9.3).

The RTF container is treated as presentation only.  This module extracts its
plain text in memory and never creates a temp file or cache.  It is written
from the RTF syntax and observed log structure; it does not reuse another
project's converter code.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class RtfDecoded:
    text: str
    codepage: Optional[int]
    encoding: str
    original_size: int
    decoded_chars: int
    decoded_lines: int
    replacement_count: int
    warnings: list[str] = field(default_factory=list)

    def to_dict(self):
        return {
            "codepage": self.codepage, "encoding": self.encoding,
            "original_size": self.original_size, "decoded_chars": self.decoded_chars,
            "decoded_lines": self.decoded_lines,
            "replacement_count": self.replacement_count,
            "warnings": list(self.warnings),
        }


def looks_like_rtf(raw: bytes) -> bool:
    head = raw[:64]
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    return head.lstrip().lower().startswith(b"{\\rtf")


_IGNORED_DESTINATIONS = {
    "fonttbl", "colortbl", "stylesheet", "info", "generator", "pict",
    "object", "header", "footer", "listtable", "listoverridetable",
    "latentstyles", "datastore", "themedata", "colorschememapping",
    "rsidtbl", "mmathPr", "fldinst", "filetbl", "revtbl", "xmlnstbl",
    "listoverridetable", "listtable", "pnseclvl", "protusertbl",
}
_CODE_ALIASES = {54936: "gb18030", 936: "gb18030", 65001: "utf-8",
                 1252: "cp1252", 20127: "ascii", 437: "cp437", 850: "cp850",
                 932: "cp932", 949: "cp949", 950: "big5", 1250: "cp1250",
                 1251: "cp1251", 1253: "cp1253", 1254: "cp1254",
                 1255: "cp1255", 1256: "cp1256", 1257: "cp1257",
                 1258: "cp1258", 874: "cp874"}


def codec_name(codepage: Optional[int]) -> str:
    if codepage is None:
        return "cp1252"
    if codepage in _CODE_ALIASES:
        return _CODE_ALIASES[codepage]
    name = f"cp{codepage}"
    try:
        "".encode(name)
        return name
    except LookupError:
        return "cp1252"


def decode_rtf(raw: bytes) -> RtfDecoded:
    """Extract plain text from one RTF byte string.

    Supports grouped destinations, ANSI codepage byte runs (including GBK
    double-byte characters), ``\\uN`` with fallback skip count, escaped
    literals and line/paragraph controls.  Character colours/fonts are ignored.
    """
    src = raw.decode("latin-1")
    n = len(src)
    i = 0
    out: list[str] = []
    hex_bytes = bytearray()
    stack: list[dict] = []
    state = {"cp": None, "uc": 1, "skip": 0, "ignore": False}
    warnings: list[str] = []
    replacements = 0
    saw_header = False
    declared_cp = None
    opened = 0
    closed = 0
    pending_high = ""

    def flush_hex():
        nonlocal replacements
        if not hex_bytes:
            return
        try:
            text = bytes(hex_bytes).decode(codec_name(state["cp"]), "replace")
        except LookupError:
            text = bytes(hex_bytes).decode("cp1252", "replace")
        replacements += text.count("\ufffd")
        out.append(text)
        hex_bytes.clear()

    def emit_char(ch: str):
        nonlocal pending_high
        flush_hex()
        if state["ignore"]:
            return
        if state["skip"] > 0:
            state["skip"] -= 1
            return
        if pending_high:
            # Combine UTF-16 surrogate pair when possible.
            if len(ch) == 1 and 0xDC00 <= ord(ch) <= 0xDFFF:
                out.append(chr(0x10000 + ((ord(pending_high) - 0xD800) << 10)
                               + (ord(ch) - 0xDC00)))
                pending_high = ""
                return
            out.append("\ufffd")
            pending_high = ""
        if len(ch) == 1 and 0xD800 <= ord(ch) <= 0xDBFF:
            pending_high = ch
        elif len(ch) == 1 and 0xDC00 <= ord(ch) <= 0xDFFF:
            out.append("\ufffd")
        else:
            out.append(ch)

    while i < n:
        ch = src[i]
        if ch == "{":
            flush_hex()
            opened += 1
            stack.append(dict(state))
            state["ignore"] = state["ignore"]  # destinations inherit until group end
            i += 1
            continue
        if ch == "}":
            flush_hex()
            closed += 1
            if stack:
                state = stack.pop()
            i += 1
            continue
        if ch in "\r\n":
            # Formatting whitespace in the RTF container is not log content.
            i += 1
            continue
        if ch != "\\":
            if ch == "\x00":
                i += 1
                continue
            emit_char(ch)
            i += 1
            continue
        # Escape/control sequence.
        i += 1
        if i >= n:
            warnings.append("RTF 末尾孤立反斜杠")
            break
        c = src[i]
        if c == "*":
            state["ignore"] = True
            i += 1
            continue
        if not c.isalpha():
            i += 1
            if c == "'":
                h = src[i:i + 2]
                i += 2
                if len(h) == 2 and all(x in "0123456789abcdefABCDEF" for x in h):
                    if not state["ignore"]:
                        if state["skip"] > 0:
                            state["skip"] -= 1
                        else:
                            hex_bytes.append(int(h, 16))
                else:
                    warnings.append("RTF 非法十六进制转义")
                continue
            if c in "\\{}":
                emit_char(c)
            elif c == "~":
                emit_char("\u00a0")
            elif c in "-_":
                pass
            elif c in "\r\n":
                # backslash followed by physical newline is a control break
                if c == "\r" and i < n and src[i] == "\n":
                    i += 1
                emit_char("\n")
            else:
                # unknown control symbol: presentation only
                pass
            continue
        # Control word.
        j = i
        while j < n and src[j].isalpha():
            j += 1
        word = src[i:j]
        k = j
        if k < n and src[k] in "+-":
            k += 1
        while k < n and src[k].isdigit():
            k += 1
        param = None
        s = src[j:k]
        if s and s not in "+-":
            try:
                param = int(s)
            except ValueError:
                param = None
        if k < n and src[k] == " ":
            k += 1
        i = k
        if word == "rtf":
            saw_header = True
            continue
        if word in _IGNORED_DESTINATIONS:
            state["ignore"] = True
            continue
        if word == "ansicpg" and param is not None:
            state["cp"] = param
            declared_cp = param
            continue
        if word == "uc" and param is not None:
            state["uc"] = max(0, param)
            state["skip"] = 0
            continue
        if word == "bin" and param is not None:
            flush_hex()
            i += max(0, param)
            continue
        if state["ignore"]:
            continue
        if word in ("line", "par", "page"):
            emit_char("\n")
            continue
        if word == "tab":
            emit_char("\t")
            continue
        if word == "u" and param is not None:
            flush_hex()
            cp = param if param >= 0 else param + 65536
            emit_char(chr(cp) if 0 <= cp <= 0x10FFFF else "\ufffd")
            state["skip"] = state["uc"]
            continue
        # Other control words: style, language, spacing, paragraph settings...
        # They change presentation only and are ignored as text.
    flush_hex()
    if pending_high:
        out.append("\ufffd")
    if not saw_header:
        warnings.append("文件头不是 {\\rtf")
    if opened != closed:
        warnings.append(f"RTF 分组括号不平衡：打开{opened}，关闭{closed}")
    text = "".join(out).replace("\r\n", "\n").replace("\r", "\n")
    text = text.lstrip("\n")
    if text.endswith("\n"):
        text = text.rstrip("\n") + "\n"
    return RtfDecoded(text="\n".join(x for x in text.splitlines() if x.strip()) + ("\n" if text.strip() else ""),
                      codepage=declared_cp if declared_cp is not None else state["cp"],
                      encoding=codec_name(declared_cp if declared_cp is not None else state["cp"]),
                      original_size=len(raw), decoded_chars=len(text),
                      decoded_lines=sum(bool(x.strip()) for x in text.splitlines()),
                      replacement_count=replacements, warnings=warnings)
