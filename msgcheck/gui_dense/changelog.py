"""Version history dialog (reads CHANGELOG.md and renders it in a scroll area).

No Qt imports at module import time beyond typing: the dialog class imports
PySide6 when constructed, and the changelog parsing helpers stay pure so they
can be unit-tested without a display.
"""
from __future__ import annotations

import os
import re


def changelog_path() -> str | None:
    """Locate CHANGELOG.md in source tree or frozen executable bundle."""
    here = os.path.dirname(os.path.abspath(__file__))
    pkg_root = os.path.dirname(os.path.dirname(here))  # .../<repo>
    candidates = [os.path.join(pkg_root, "CHANGELOG.md")]
    meipass = getattr(__import__("sys"), "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, "CHANGELOG.md"))
    exe_dir = os.path.dirname(os.path.abspath(__import__("sys").executable))
    candidates.append(os.path.join(exe_dir, "CHANGELOG.md"))
    candidates.append(os.path.join(exe_dir, "_internal", "CHANGELOG.md"))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def parse_changelog(text: str) -> list[dict]:
    """Parse ``## Vx.y.z — ...`` sections into [{version, title, lines}].

    Lines inside a section are kept as markdown-ish bullets (leading ``- ``
    and blank lines preserved) so the dialog can render them verbatim.
    """
    sections: list[dict] = []
    cur: dict | None = None
    for line in (text or "").splitlines():
        m = re.match(r"^##\s+(V\d+\.\d+\.\d+.*)$", line.strip())
        if m:
            head = m.group(1).strip()
            ver, _, rest = head.partition(" ")
            cur = {"version": ver, "title": rest.strip("——- ").strip(),
                   "lines": []}
            sections.append(cur)
            continue
        if cur is not None:
            cur["lines"].append(line.rstrip())
    for s in sections:
        # trim leading/trailing blank lines
        lines = s["lines"]
        while lines and not lines[0].strip():
            lines.pop(0)
        while lines and not lines[-1].strip():
            lines.pop()
        s["lines"] = lines
    return sections


def load_sections() -> list[dict]:
    path = changelog_path()
    if not path:
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            return parse_changelog(fh.read())
    except OSError:
        return []


def _inline(text: str) -> str:
    """Escape HTML then render simple `code` spans and **bold**."""
    import html
    out = html.escape(text)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    out = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", out)
    return out


def sections_to_html(sections: list[dict], *, current_version: str = "") -> str:
    """Render parsed sections as rich-text HTML for QTextBrowser."""
    if not sections:
        return "<p>未找到版本记录（CHANGELOG.md 不在当前发布包中）。</p>"
    from . import theme
    accent = theme.TOKENS["accent-ink"]
    parts: list[str] = []
    for s in sections:
        badge = ""
        if current_version and s["version"].lstrip("Vv") == current_version.lstrip("Vv"):
            badge = (f" <span style='color:{accent};"
                     f"font-weight:600'>（当前版本）</span>")
        parts.append(
            f"<h3 style='margin:14px 0 2px 0'>{html_escape(s['version'])}"
            f"{' — ' + html_escape(s['title']) if s['title'] else ''}{badge}</h3>")
        if not s["lines"]:
            continue
        parts.append("<ul style='margin:4px 0 0 0;padding-left:18px'>")
        for ln in s["lines"]:
            st = ln.strip()
            if not st:
                continue
            if st.startswith("### "):
                parts.append(f"<li style='list-style:none;font-weight:700;margin-top:6px'>"
                             f"{_inline(st[4:])}</li>")
            elif st.startswith("- ") or st.startswith("* "):
                parts.append(f"<li>{_inline(st[2:])}</li>")
            else:
                parts.append(f"<li style='list-style:none'>{_inline(st)}</li>")
        parts.append("</ul>")
    return "".join(parts)


def html_escape(text: str) -> str:
    import html
    return html.escape(text or "")
