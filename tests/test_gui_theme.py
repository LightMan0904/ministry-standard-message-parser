"""Static checks for the GUI theme layer (no Qt import in this module)."""
import ast
import pathlib
import re
import subprocess
import sys
import unittest

from msgcheck.gui_dense import theme

HERE = pathlib.Path(__file__).resolve()
REPO = HERE.parents[1]
GUI_DIR = REPO / "msgcheck" / "gui_dense"
PRES_DIR = REPO / "msgcheck" / "presentation"
HEX_LITERAL_RE = re.compile(r"#[0-9a-fA-F]{6}\b")

# Expected palette: the 22 colour tokens from the design palette.
EXPECTED_TOKENS = {
    "bg": "#f6f7f9", "surface": "#ffffff", "surface-2": "#eef1f5", "bar": "#e9edf2",
    "border": "#c9d0d9", "border-soft": "#dde2e8", "text": "#1f2329", "text-2": "#475467",
    "text-3": "#667085", "accent": "#2563eb", "accent-soft": "#dbeafe", "accent-ink": "#175cd3",
    "ok": "#067647", "ok-soft": "#ecfdf3", "warn": "#b54708", "warn-soft": "#fffaeb",
    "warn-border": "#fec84b", "danger": "#d92d20", "danger-soft": "#fef3f2",
    "danger-border": "#fda29b", "info-soft": "#eef4ff", "purple": "#5b4bd6",
}


class GuiThemeTests(unittest.TestCase):
    def test_tokens_match_design_palette(self):
        self.assertEqual(theme.TOKENS, EXPECTED_TOKENS)
        self.assertEqual(len(theme.TOKENS), 22)

    def test_qss_contains_required_selectors(self):
        qss = theme.build_qss()
        for selector in (
            "QTableView", "QHeaderView::section", "#summaryBar", "#metricChip",
            "#tableTabs", "#filterTag", "#detailPanel", "#dropOverlay",
            "#welcomeCard", "#parsingBanner", "#bannerBar", "#overviewPanel",
            "#statusBar", "#hexHead", "#hexNote", "#topbar", "#searchEdit",
            "#pastePanel",
        ):
            self.assertIn(selector, qss, selector)

    def test_gui_modules_have_no_inline_styles_or_hex_literals(self):
        set_style_calls = {}
        for path in sorted(GUI_DIR.glob("*.py")):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            names = [node.attr for node in ast.walk(tree)
                     if isinstance(node, ast.Attribute)
                     and node.attr == "setStyleSheet"]
            if names:
                set_style_calls[path.name] = len(names)
            if path.name == "theme.py":
                continue
            literals = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    literals.extend(HEX_LITERAL_RE.findall(node.value))
            self.assertEqual(literals, [], path.name)
        self.assertEqual(set_style_calls, {"window.py": 1})

    def test_gui_uses_qtableview_only(self):
        for path in sorted(GUI_DIR.glob("*.py")):
            self.assertNotIn("QTableWidget", path.read_text(encoding="utf-8"),
                             path.name)

    def test_presentation_has_no_qt_imports(self):
        forbidden = ("PySide6", "PyQt", "shiboken")
        for path in sorted(PRES_DIR.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(alias.name.startswith(forbidden),
                                         f"{path.name}: {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.assertFalse(mod.startswith(forbidden),
                                     f"{path.name}: {mod}")
        code = (
            "import sys; sys.path.insert(0, '.'); "
            "import msgcheck.presentation; "
            "assert not any(k.startswith(('PySide6', 'PyQt', 'shiboken')) "
            "for k in sys.modules)"
        )
        proc = subprocess.run([sys.executable, "-B", "-c", code], cwd=str(REPO),
                              capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
