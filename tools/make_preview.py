"""Regenerate the public interface preview (界面预览.png) from synthetic data.

Usage (from anywhere):
    python -B tools/make_preview.py [--out PATH] [--tab readings|fields|hex]

The script:
1. Forces ``QT_QPA_PLATFORM=offscreen`` and disables bytecode writing.
2. Builds the real workbench window (``msgcheck.gui_dense.window``) at
   1400x860, loads the synthetic RTF fixture (``tests.gui_fixtures.rich_demo_rtf``,
   obviously fictional values, no real vehicle/terminal/platform logs) and
   waits for the background parse.
3. Selects frame #1 (位置信息汇报), switches to the requested detail tab and,
   for the default ``fields`` tab, selects the 纬度 field so the three-page
   linkage highlight is visible.
4. Grabs the window into a temporary PNG, then rewrites it with only
   ``IHDR/IDAT/IEND`` chunks (drops ``pHYs``/``tEXt``/``iTXt``/``zTXt``/``eXIf``
   metadata) using the standard library only.
5. Prints the output path, size, SHA-256 and PNG chunk list.

No network access, no cache/log files; only the explicitly requested output
image is written (plus a short-lived temp file in the system temp directory).
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import zlib

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

sys.dont_write_bytecode = True
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

WINDOW_WIDTH = 1400
WINDOW_HEIGHT = 860
PREVIEW_NAME = "合成示例.rtf"
DEFAULT_OUT = PROJECT_ROOT / "界面预览.png"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
KEEP_CHUNKS = (b"IHDR", b"IDAT", b"IEND")


def png_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    """Parse PNG into (type, payload) pairs (signature excluded)."""
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError("not a PNG file")
    chunks: list[tuple[bytes, bytes]] = []
    pos = len(PNG_SIGNATURE)
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        payload = data[pos + 8:pos + 8 + length]
        chunks.append((ctype, payload))
        pos += 12 + length
    return chunks


def strip_png_metadata(data: bytes) -> bytes:
    """Return a PNG that only keeps IHDR/IDAT/IEND chunks."""
    chunks = png_chunks(data)
    if not chunks or chunks[0][0] != b"IHDR":
        raise ValueError("PNG missing IHDR")
    out = bytearray(PNG_SIGNATURE)
    for ctype, payload in chunks:
        if ctype not in KEEP_CHUNKS:
            continue
        out += struct.pack(">I", len(payload))
        out += ctype
        out += payload
        out += struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF)
    return bytes(out)


def render_preview(out_path: Path, tab: str = "fields") -> Path:
    from msgcheck.gui_dense.window import WorkbenchWindow, create_application
    from tests.gui_fixtures import rich_demo_rtf

    app = create_application(["make_preview"])
    window = WorkbenchWindow(app)
    window.resize(WINDOW_WIDTH, WINDOW_HEIGHT)
    window.show()
    app.processEvents()
    window.load_bytes(rich_demo_rtf(), PREVIEW_NAME)
    if not window.wait_for_parse(15000):
        window.close()
        raise RuntimeError("synthetic fixture parse failed")
    app.processEvents()
    window.select_event(1)
    window.detail_panel.set_current_tab(tab)
    if tab == "fields":
        rows = window.detail_panel.fields_model.rows
        idx = next(i for i, r in enumerate(rows) if r.name == "纬度")
        window.detail_panel.select_field_row(idx)
    app.processEvents()

    with tempfile.TemporaryDirectory() as td:
        raw_png = Path(td) / "grab.png"
        if not window.grab().save(str(raw_png)):
            window.close()
            raise RuntimeError("window grab failed")
        cleaned = strip_png_metadata(raw_png.read_bytes())
    window.close()
    app.processEvents()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(cleaned)
    return out_path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(DEFAULT_OUT),
                    help="output PNG path (default: project 界面预览.png)")
    ap.add_argument("--tab", default="fields",
                    choices=("readings", "fields", "hex"),
                    help="detail tab shown in the preview (default: fields)")
    args = ap.parse_args(argv)
    out_path = Path(args.out).resolve()
    render_preview(out_path, tab=args.tab)
    data = out_path.read_bytes()
    chunks = [ctype.decode("ascii") for ctype, _ in png_chunks(data)]
    width, height = struct.unpack(">II", data[16:24])
    print(f"saved: {out_path}")
    print(f"size: {width}x{height}")
    print(f"chunks: {'/'.join(chunks)}")
    print(f"sha256: {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
