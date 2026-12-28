"""Application icon drawn in code (no external image assets required).

The icon is a rounded blue tile with a white "7E … 7E" frame outline and
three field bars — a compact visual shorthand for "protocol frame checker".
Both the window icon and the PyInstaller ``--icon`` file come from here.
"""
from __future__ import annotations

import os
import struct
import sys

from . import theme

_ICON_SIZES = (16, 24, 32, 48, 64, 128, 256)


def paint_icon(painter, size: float) -> None:
    """Paint the icon into a ``size`` x ``size`` square (Qt QPainter)."""
    from PySide6.QtCore import QRectF, Qt
    from PySide6.QtGui import QBrush, QColor, QLinearGradient, QPen

    painter.setRenderHint(getattr(painter, "RenderHint").Antialiasing, True)
    s = float(size)
    radius = s * 0.22
    grad = QLinearGradient(0, 0, s, s)
    grad.setColorAt(0.0, QColor(theme.TOKENS["accent"]))
    grad.setColorAt(1.0, QColor(theme.TOKENS["accent-ink"]))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QBrush(grad))
    painter.drawRoundedRect(QRectF(0, 0, s, s), radius, radius)

    # White frame outline (the 7E ... 7E delimiter), inset.
    pad = s * 0.17
    frame = QRectF(pad, pad, s - 2 * pad, s - 2 * pad)
    stroke = max(1.2, s * 0.055)
    painter.setPen(QPen(QColor(theme.EXTRA["icon_ink"]), stroke))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawRoundedRect(frame, s * 0.08, s * 0.08)

    # Three field bars inside: long, medium, short (protocol body fields).
    bar_h = max(1.2, s * 0.075)
    left = frame.left() + s * 0.13
    widths = (0.42, 0.30, 0.36)
    ys = (0.30, 0.46, 0.62)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(theme.EXTRA["icon_ink"]))
    for frac, wfrac in zip(ys, widths):
        w = (s - 2 * pad) * wfrac
        painter.drawRoundedRect(
            QRectF(left, s * frac, w, bar_h), bar_h / 2, bar_h / 2)

    # Two small delimiter dots at the top-left and bottom-right of the frame.
    dot = max(1.5, s * 0.10)
    painter.setBrush(QColor(theme.EXTRA["icon_dot"]))
    painter.drawEllipse(QRectF(frame.left() - dot * 0.35, frame.top() - dot * 0.35,
                               dot, dot))
    painter.drawEllipse(QRectF(frame.right() - dot * 0.65, frame.bottom() - dot * 0.65,
                               dot, dot))


def _qimage(size: int):
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QImage, QPainter

    img = QImage(size, size, QImage.Format.Format_ARGB32)
    img.fill(Qt.GlobalColor.transparent)
    p = QPainter(img)
    paint_icon(p, size)
    p.end()
    return img


def app_icon():
    """Return a QIcon containing all standard sizes (drawn at runtime)."""
    from PySide6.QtGui import QIcon, QPixmap

    icon = QIcon()
    for size in _ICON_SIZES:
        icon.addPixmap(QPixmap.fromImage(_qimage(size)))
    return icon


def _png_bytes(size: int) -> bytes:
    from PySide6.QtCore import QBuffer, QByteArray, QIODevice

    ba = QByteArray()
    buf = QBuffer(ba)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    _qimage(size).save(buf, "PNG")
    buf.close()
    return bytes(ba)


def save_ico(path: str) -> str:
    """Write a multi-size Windows .ico (PNG-compressed entries) to *path*."""
    sizes = (16, 24, 32, 48, 64, 128, 256)
    images = [(size, _png_bytes(size)) for size in sizes]
    count = len(images)
    header = struct.pack("<HHH", 0, 1, count)
    entries = b""
    offset = 6 + 16 * count
    data = b""
    for size, png in images:
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        offset += len(png)
        data += png
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(header + entries + data)
    return path


def changelog_candidates() -> list[str]:
    """Candidate locations for CHANGELOG.md (source tree and frozen bundle)."""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(here))
    out = [os.path.join(root, "CHANGELOG.md")]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        out.append(os.path.join(meipass, "CHANGELOG.md"))
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    out.append(os.path.join(exe_dir, "CHANGELOG.md"))
    out.append(os.path.join(exe_dir, "_internal", "CHANGELOG.md"))
    return out


if __name__ == "__main__":  # pragma: no cover - build helper
    from PySide6.QtGui import QGuiApplication

    if QGuiApplication.instance() is None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = QGuiApplication(sys.argv[:1])
    target = sys.argv[1] if len(sys.argv) > 1 else "app.ico"
    print(save_ico(target))
