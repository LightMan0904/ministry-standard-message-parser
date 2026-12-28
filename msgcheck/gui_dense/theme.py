"""Theme tokens and QSS for the compact workbench (no Qt imports).

The token names and values follow the design palette so the PySide6
workbench keeps a single, consistent colour set.
"""
from __future__ import annotations

TOKENS = {
    "bg": "#f6f7f9", "surface": "#ffffff", "surface-2": "#eef1f5", "bar": "#e9edf2",
    "border": "#c9d0d9", "border-soft": "#dde2e8", "text": "#1f2329", "text-2": "#475467",
    "text-3": "#667085", "accent": "#2563eb", "accent-soft": "#dbeafe", "accent-ink": "#175cd3",
    "ok": "#067647", "ok-soft": "#ecfdf3", "warn": "#b54708", "warn-soft": "#fffaeb",
    "warn-border": "#fec84b", "danger": "#d92d20", "danger-soft": "#fef3f2",
    "danger-border": "#fda29b", "info-soft": "#eef4ff", "purple": "#5b4bd6",
}

SIZES = {
    "topbar_h": 34, "button_h": 26, "search_h": 26, "paste_edit_h": 72,
    "table_row_h": 29, "table_header_h": 29, "detail_row_h": 24, "detail_header_h": 26,
    "detail_default_h": 252, "detail_min_h": 120, "detail_max_ratio": 0.45,
    "summary_h": 32, "filterbar_h": 27, "status_h": 23,
    "sidebar_w": 264, "sidebar_collapsed_w": 34,
    "radius": 4, "search_debounce_ms": 120, "skeleton_rows": 9,
}

EXTRA = {
    "row_alt": "#f7f9fc", "row_hover": "#f0f5fd", "ok_border": "#abefc6",
    "bar_track": "#e8ecf2", "bar_fill": "#9bbcf5", "structural_bg": "#f2f4f7",
    "warn_dot": "#dc6803", "info_border": "#c7d7fe", "info_text": "#1d3a6e",
    "warn_text": "#7a4a08", "danger_text": "#912018", "hex_sel": "#fdecc8",
    "hex_main": "#f7c948", "drop_bg": "rgba(37, 99, 235, 0.10)", "drop_border": "#2563eb",
    "purple_soft": "#eef0ff", "purple_border": "#c9c5f5", "skeleton_bar": "#e8ecf2",
    "grab_bar": "#b9c1cc", "icon_dot": "#ffd66b", "icon_ink": "#ffffff",
}

FONT_FAMILY = '"Microsoft YaHei UI", "Microsoft YaHei", "Segoe UI", sans-serif'
MONO_FAMILY = 'Consolas, "Cascadia Mono", "Courier New", monospace'

STATUS_COLORS = {
    "ok": (TOKENS["ok"], TOKENS["ok-soft"], EXTRA["ok_border"]),
    "attention": (TOKENS["warn"], TOKENS["warn-soft"], TOKENS["warn-border"]),
    "fail": (TOKENS["danger"], TOKENS["danger-soft"], TOKENS["danger-border"]),
    "structural": (TOKENS["text-2"], EXTRA["structural_bg"], TOKENS["border-soft"]),
    "reference": (TOKENS["purple"], EXTRA["purple_soft"], EXTRA["purple_border"]),
}

SUMMARY_COLORS = {
    "info": (TOKENS["info-soft"], EXTRA["info_border"], EXTRA["info_text"], TOKENS["ok"]),
    "warn": (TOKENS["warn-soft"], TOKENS["warn-border"], EXTRA["warn_text"], EXTRA["warn_dot"]),
    "danger": (TOKENS["danger-soft"], TOKENS["danger-border"], EXTRA["danger_text"], TOKENS["danger"]),
}

CHIP_COLORS = {
    "": (TOKENS["text"], "#ffffff", TOKENS["border-soft"]),
    "ok": ("#05603a", "#dcfae6", "#a6f4c5"),
    "warn": (EXTRA["warn_text"], "#fef0c7", TOKENS["warn-border"]),
    "danger": (EXTRA["danger_text"], "#fee4e2", TOKENS["danger-border"]),
    "muted": (TOKENS["text-2"], TOKENS["surface-2"], TOKENS["border-soft"]),
}

# Buttons / generic inputs derived from tokens (kept here so QSS stays literal-free).
_BTN_BORDER = "#b9c1cc"
_BTN_BG = "#f8fafc"
_BTN_HOVER_BG = "#e8f0fb"
_BTN_HOVER_BORDER = "#6b9bd2"
_MUTED_TEXT = TOKENS["text-3"]
_TAB_TEXT = "#344054"
_HEX_BG = "#fafbfc"
_PROGRESS_TRACK = "#dbe7fb"
_DROP_BORDER = EXTRA["info_border"]


def build_qss() -> str:
    """Return the complete application stylesheet (pure string, no Qt)."""
    t = TOKENS
    e = EXTRA
    s = SIZES
    font = FONT_FAMILY
    mono = MONO_FAMILY
    rules: list[str] = []

    rules.append(
        f"QMainWindow {{ background: {t['bg']}; color: {t['text']}; "
        f"font-family: {font}; font-size: 12px; }}"
    )
    rules.append(
        f"QWidget {{ background: transparent; color: {t['text']}; "
        f"font-family: {font}; font-size: 12px; }}"
    )
    rules.append(f"QWidget#root, QWidget#workPage {{ background: {t['bg']}; }}")
    # Labels are always transparent so coloured containers (bars, cards,
    # banners) show through instead of a default window-background patch.
    rules.append("QLabel { background: transparent; }")

    # Buttons
    rules.append(
        f"QPushButton, QToolButton {{ background: {_BTN_BG}; border: 1px solid {_BTN_BORDER}; "
        f"border-radius: {s['radius']}px; padding: 0 10px; min-height: 24px; "
        f"color: {t['text']}; }}"
    )
    rules.append(
        f"QPushButton:hover, QToolButton:hover {{ background: {_BTN_HOVER_BG}; "
        f"border-color: {_BTN_HOVER_BORDER}; }}"
    )
    rules.append(
        f"QPushButton:disabled, QToolButton:disabled {{ color: {t['text-3']}; "
        f"background: {t['surface-2']}; border-color: {t['border-soft']}; }}"
    )
    rules.append(
        f"QPushButton[primary=\"true\"] {{ background: {t['accent']}; "
        f"border-color: {t['accent']}; color: {t['surface']}; font-weight: 600; }}"
    )
    rules.append(
        f"QPushButton[primary=\"true\"]:hover {{ background: {t['accent-ink']}; }}"
    )
    rules.append(
        f"QPushButton#linkButton, QToolButton#linkButton {{ border: none; "
        f"background: transparent; color: {t['text-3']}; padding: 0 4px; }}"
    )
    rules.append(
        f"QToolButton::menu-indicator {{ subcontrol-origin: padding; "
        f"subcontrol-position: right center; right: 4px; }}"
    )

    # Search
    rules.append(
        f"QFrame#searchBox {{ min-height: {s['search_h']}px; "
        f"max-height: {s['search_h']}px; border: 1px solid {_BTN_BORDER}; "
        f"border-radius: {s['radius']}px; background: {t['surface']}; }}"
    )
    rules.append(
        f"QFrame#searchBox[focused=\"true\"] {{ border-color: {t['accent']}; }}"
    )
    rules.append(
        f"QLabel#searchIcon {{ color: {t['text-3']}; font-size: 13px; }}"
    )
    rules.append(
        f"QLineEdit#searchEdit {{ border: none; background: transparent; "
        f"min-height: 24px; max-height: 24px; padding: 0 2px; color: {t['text']}; }}"
    )
    rules.append(
        f"QLabel#searchKeycap {{ color: {t['text-3']}; font-family: {mono}; "
        f"font-size: 10.5px; border: 1px solid {t['border-soft']}; "
        f"border-radius: 3px; padding: 0 4px; background: {_BTN_BG}; "
        f"min-height: 16px; max-height: 16px; }}"
    )

    # Top bar
    rules.append(
        f"QFrame#topbar {{ background: {t['bar']}; border: none; "
        f"border-bottom: 1px solid {t['border']}; min-height: {s['topbar_h']}px; }}"
    )
    rules.append(
        f"QFrame#fileChip {{ background: {e['structural_bg']}; "
        f"border: 1px solid {t['border']}; border-radius: {s['radius']}px; }}"
    )
    rules.append(
        f"QLabel#fileName {{ font-weight: 600; color: {t['text']}; }}"
    )
    rules.append(f"QLabel#fileMeta {{ color: {t['text-3']}; }}")
    rules.append(
        f"QToolButton#fileCloseButton {{ border: none; background: transparent; "
        f"color: {t['text-3']}; min-height: 18px; padding: 0 2px; }}"
    )

    # Paste panel
    rules.append(
        f"QFrame#pastePanel {{ background: {t['surface-2']}; "
        f"border: none; border-bottom: 1px solid {t['border']}; }}"
    )
    rules.append(
        f"QPlainTextEdit#pasteEdit {{ font-family: {mono}; font-size: 11px; "
        f"background: {t['surface']}; border: 1px solid {_BTN_BORDER}; "
        f"border-radius: {s['radius']}px; min-height: {s['paste_edit_h']}px; "
        f"max-height: {s['paste_edit_h']}px; color: {t['text-2']}; padding: 4px 6px; }}"
    )
    rules.append(f"QLabel#pasteHint {{ color: {t['text-3']}; font-size: 11px; }}")

    # Summary bar
    for tone, (bg, border, fg, _dot) in SUMMARY_COLORS.items():
        rules.append(
            f"QFrame#summaryBar[tone=\"{tone}\"] {{ background: {bg}; "
            f"border: none; border-bottom: 1px solid {border}; color: {fg}; "
            f"min-height: {s['summary_h']}px; }}"
        )
        rules.append(
            f"QLabel#summaryHeadline[tone=\"{tone}\"] {{ color: {fg}; font-weight: 600; }}"
        )
        rules.append(
            f"QLabel#summaryDot[tone=\"{tone}\"] {{ background: {_dot}; "
            f"min-width: 8px; max-width: 8px; min-height: 8px; max-height: 8px; "
            f"border-radius: 4px; }}"
        )
    rules.append(
        f"QToolButton#linkButton {{ border: none; background: transparent; "
        f"color: {t['text-3']}; font-size: 11px; padding: 0 4px; }}"
    )

    for tone, (fg, bg, border) in CHIP_COLORS.items():
        prop = tone if tone else "default"
        rules.append(
            f"QPushButton#metricChip[tone=\"{prop}\"] {{ min-height: 21px; "
            f"max-height: 21px; border-radius: 3px; padding: 0 7px; font-size: 11px; "
            f"color: {fg}; background: {bg}; border: 1px solid {border}; }}"
        )
        rules.append(
            f"QPushButton#metricChip[tone=\"{prop}\"][active=\"true\"] {{ "
            f"border: 1px solid {t['accent']}; background: {t['accent-soft']}; "
            f"color: {t['accent-ink']}; font-weight: 600; }}"
        )
    rules.append(
        f"QPushButton#metricChip:disabled {{ color: {t['text-3']}; "
        f"background: {t['surface-2']}; border-color: {t['border-soft']}; }}"
    )

    # Filter bar / table tabs
    rules.append(
        f"QFrame#tableTabs {{ background: {t['bar']}; border: none; "
        f"border-bottom: 1px solid {t['border']}; min-height: {s['filterbar_h']}px; "
        f"max-height: {s['filterbar_h']}px; }}"
    )
    rules.append(
        f"QLabel#tableTab {{ font-weight: 600; color: {t['accent-ink']}; "
        f"background: {t['surface']}; padding: 0 10px; height: {s['filterbar_h']}px; "
        f"border-right: 1px solid {t['border']}; }}"
    )
    rules.append(
        f"QFrame#filterTag {{ background: {t['accent-soft']}; color: {t['accent-ink']}; "
        f"border-radius: 3px; min-height: 20px; max-height: 20px; }}"
    )
    rules.append(f"QLabel#filterTagLabel {{ color: {t['accent-ink']}; font-size: 10.5px; }}")
    rules.append(
        f"QToolButton#filterTagClose {{ border: none; background: transparent; "
        f"color: {t['accent-ink']}; min-height: 16px; padding: 0 2px; font-size: 10px; }}"
    )
    rules.append(f"QLabel#countNote, QLabel#sortNote {{ font-size: 11px; color: {t['text-3']}; }}")

    # Tables
    for name in ("messageView", "readingsView", "fieldsView"):
        rules.append(
            f"QTableView#{name} {{ background: {t['surface']}; "
            f"alternate-background-color: {e['row_alt']}; show-decoration-selected: 0; "
            f"gridline-color: transparent; border: none; "
            f"selection-background-color: {t['accent-soft']}; "
            f"selection-color: {t['text']}; outline: 0; }}"
        )
        rules.append(
            f"QTableView#{name}::item {{ padding: 0 7px; border: 0; }}"
        )
    rules.append(
        f"QTableView {{ background: {t['surface']}; gridline-color: transparent; "
        f"alternate-background-color: {e['row_alt']}; border: none; outline: 0; "
        f"selection-background-color: {t['accent-soft']}; selection-color: {t['text']}; }}"
    )
    rules.append(
        f"QTableView::item {{ padding: 0 7px; border: 0; }}"
    )
    rules.append(
        f"QHeaderView::section {{ background: {t['bar']}; "
        f"border: none; border-right: 1px solid {t['border-soft']}; "
        f"border-bottom: 1px solid {t['border']}; font-weight: 600; "
        f"padding: 0 7px; color: {_TAB_TEXT}; font-size: 11px; }}"
    )
    rules.append(f"QHeaderView::section:last {{ border-right: none; }}")
    rules.append(
        f"QTableCornerButton::section {{ background: {t['bar']}; "
        f"border: none; border-bottom: 1px solid {t['border']}; }}"
    )
    rules.append(
        f"QTableView#messageView {{ font-size: 11px; }}"
    )
    rules.append(
        f"QTableView#readingsView {{ font-size: 11px; }}"
    )

    # Detail panel
    rules.append(
        f"QFrame#detailPanel {{ background: {t['surface']}; border: none; "
        f"border-top: 1px solid {t['border']}; }}"
    )
    rules.append(
        f"QFrame#detailTabs {{ min-height: 29px; max-height: 29px; "
        f"background: {t['bar']}; border: none; "
        f"border-bottom: 1px solid {t['border']}; }}"
    )
    rules.append(
        f"QToolButton#detailTab {{ background: {t['bar']}; "
        f"border: 1px solid {t['border']}; border-bottom: 0; "
        f"border-radius: 3px 3px 0 0; color: {t['text-2']}; "
        f"font-size: 11.5px; padding: 0 13px; height: 29px; min-height: 29px; }}"
    )
    rules.append(
        f"QToolButton#detailTab[selected=\"true\"] {{ background: {t['surface']}; "
        f"color: {t['accent-ink']}; font-weight: 600; }}"
    )
    rules.append(f"QLabel#detailContext {{ font-size: 11px; color: {t['text-3']}; }}")
    rules.append(
        f"QToolButton#copyHexButton {{ font-size: 10.5px; min-height: 20px; "
        f"max-height: 20px; padding: 0 6px; }}"
    )
    rules.append(
        f"QFrame#hexHead {{ background: {_HEX_BG}; "
        f"border: none; border-bottom: 1px solid {t['border-soft']}; }}"
    )
    rules.append(f"QLabel#hexViewLabel {{ font-size: 11px; color: {t['text-3']}; }}")
    for mode in ("primary", "raw"):
        rules.append(
            f"QToolButton#hexModeBtn[mode=\"{mode}\"] {{ min-height: 20px; "
            f"max-height: 20px; padding: 0 8px; border-radius: 3px; "
            f"border: 1px solid {t['border']}; background: {t['surface']}; "
            f"color: {t['text-2']}; font-size: 11px; }}"
        )
    rules.append(
        f"QToolButton#hexModeBtn[selected=\"true\"] {{ background: {t['accent']}; "
        f"color: {t['surface']}; border-color: {t['accent']}; }}"
    )
    rules.append(
        f"QLabel#hexLegendSwatch[kind=\"main\"] {{ background: {e['hex_main']}; "
        f"border-radius: 2px; min-width: 9px; max-width: 9px; "
        f"min-height: 9px; max-height: 9px; }}"
    )
    rules.append(
        f"QLabel#hexLegendSwatch[kind=\"cursor\"] {{ background: {e['hex_sel']}; "
        f"border: 1px solid {t['accent']}; border-radius: 2px; "
        f"min-width: 7px; max-width: 9px; min-height: 9px; max-height: 9px; }}"
    )
    rules.append(f"QLabel#hexLegendText {{ font-size: 11px; color: {t['text-3']}; }}")
    rules.append(
        f"QScrollArea#hexScroll {{ background: {t['surface']}; border: none; }}"
    )
    rules.append(
        f"QLabel#hexNote {{ font-size: 10.5px; color: {t['text-3']}; "
        f"background: {_HEX_BG}; border: none; "
        f"border-top: 1px solid {t['border-soft']}; padding: 3px 9px; }}"
    )

    # Overview panel
    rules.append(
        f"QFrame#overviewPanel {{ background: {t['surface']}; border: none; "
        f"border-left: 1px solid {t['border']}; }}"
    )
    rules.append(
        f"QFrame#overviewHeader {{ min-height: 30px; max-height: 30px; "
        f"background: {t['bar']}; border: none; "
        f"border-bottom: 1px solid {t['border']}; }}"
    )
    rules.append(
        f"QLabel#overviewTitle {{ font-weight: 700; color: {_TAB_TEXT}; }}"
    )
    rules.append(
        f"QToolButton#overviewCollapse {{ border: none; background: transparent; "
        f"color: {t['text-3']}; padding: 0 4px; font-size: 11px; }}"
    )
    rules.append(f"QListView#overviewList {{ border: none; background: {t['surface']}; outline: 0; }}")
    rules.append(
        f"QLabel#overviewEmpty {{ color: {t['text-3']}; font-size: 11px; "
        f"padding: 10px; }}"
    )
    rules.append(
        f"QLabel#overviewFooter {{ font-size: 10.5px; color: {t['text-3']}; "
        f"background: {_HEX_BG}; border: none; "
        f"border-top: 1px solid {t['border-soft']}; padding: 5px 8px; }}"
    )
    rules.append(
        f"QFrame#overviewRail {{ background: {t['surface-2']}; "
        f"border: none; border-left: 1px solid {t['border']}; }}"
    )
    rules.append(
        f"QToolButton#overviewRailButton {{ background: {t['surface-2']}; "
        f"border: none; color: {t['text-3']}; padding: 6px 2px; }}"
    )

    # Status bar
    rules.append(
        f"QFrame#statusBar {{ min-height: {s['status_h']}px; "
        f"max-height: {s['status_h']}px; background: {t['bar']}; border: none; "
        f"border-top: 1px solid {t['border']}; }}"
    )
    rules.append(f"QLabel#statusLeft {{ font-size: 10.5px; color: {t['text-2']}; }}")
    rules.append(f"QLabel#statusMid {{ font-size: 10.5px; color: {t['text-3']}; }}")
    rules.append(f"QLabel#statusRight {{ font-size: 10.5px; color: {t['text-3']}; }}")

    # Welcome
    rules.append(f"QFrame#welcomeView {{ background: {t['bg']}; }}")
    rules.append(
        f"QFrame#welcomeCard {{ background: {t['surface']}; "
        f"border: 1px solid {t['border']}; border-radius: 6px; }}"
    )
    rules.append(
        f"QLabel#welcomeTitle {{ font-size: 17px; font-weight: 700; color: {t['text']}; }}"
    )
    rules.append(
        f"QLabel#welcomeTitleVersion {{ font-size: 12px; font-weight: 400; "
        f"color: {t['text-3']}; }}"
    )
    rules.append(f"QLabel#welcomeSub {{ font-size: 11.5px; color: {t['text-3']}; }}")
    rules.append(
        f"QLabel#kbdKey {{ font-family: {mono}; font-size: 10px; "
        f"color: {t['text-2']}; background: {t['surface']}; "
        f"border: 1px solid {t['border']}; border-bottom: 2px solid {t['border']}; "
        f"border-radius: 3px; padding: 0 4px; min-height: 15px; "
        f"max-height: 17px; }}"
    )
    rules.append(f"QLabel#welcomeKeySep {{ font-size: 11.5px; color: {t['text-2']}; }}")
    rules.append(f"QLabel#welcomeBullet {{ font-size: 11.5px; color: {t['text-2']}; }}")
    rules.append(
        f"QFrame#dropZone {{ background: {_HEX_BG}; "
        f"border: 1.5px dashed {_BTN_BORDER}; border-radius: 6px; }}"
    )
    rules.append(f"QLabel#dzIcon {{ font-size: 22px; color: {t['text-3']}; }}")
    rules.append(f"QLabel#dzMain {{ font-size: 13px; font-weight: 600; color: {t['text-2']}; }}")
    rules.append(f"QLabel#dzSub {{ font-size: 11.5px; color: {t['text-3']}; }}")
    rules.append(
        f"QFrame#welcomeCard2 {{ background: {_HEX_BG}; "
        f"border: 1px solid {t['border-soft']}; border-radius: 5px; }}"
    )
    rules.append(
        f"QLabel#welcomeCardTitle {{ font-size: 12px; font-weight: 700; color: {t['text']}; }}"
    )
    rules.append(f"QLabel#welcomeCardLine {{ font-size: 11.5px; color: {t['text-2']}; }}")
    rules.append(f"QLabel#recentTitle {{ font-size: 11.5px; color: {t['text-2']}; }}")
    rules.append(
        f"QPushButton#recentRow {{ border: none; background: transparent; "
        f"text-align: left; padding: 0 6px; min-height: 26px; }}"
    )
    rules.append(
        f"QPushButton#recentRow:hover {{ background: {e['row_hover']}; }}"
    )
    rules.append(f"QLabel#recentMeta {{ color: {t['text-3']}; font-size: 11px; }}")

    # Drop overlay
    rules.append(
        f"QFrame#dropOverlay {{ background: {e['drop_bg']}; "
        f"border: 2px dashed {e['drop_border']}; }}"
    )
    rules.append(
        f"QFrame#dropOverlayBox {{ background: {t['surface']}; "
        f"border: 1px solid {_DROP_BORDER}; border-radius: 8px; }}"
    )
    rules.append(
        f"QLabel#dropOverlayBig {{ font-size: 16px; font-weight: 700; "
        f"color: {t['accent-ink']}; }}"
    )
    rules.append(f"QLabel#dropOverlaySmall {{ font-size: 11.5px; color: {t['text-3']}; }}")

    # Parsing banner / progress
    rules.append(
        f"QFrame#parsingBanner {{ background: {t['info-soft']}; "
        f"border: none; border-bottom: 1px solid {_DROP_BORDER}; "
        f"color: {e['info_text']}; }}"
    )
    rules.append(f"QLabel#parsingLabel {{ font-size: 11.5px; color: {e['info_text']}; }}")
    rules.append(f"QLabel#parsingSpinner {{ font-size: 12px; color: {t['accent']}; }}")
    rules.append(
        f"QToolButton#parsingCancel {{ font-size: 11px; min-height: 21px; "
        f"max-height: 21px; padding: 0 8px; border: 1px solid {_DROP_BORDER}; "
        f"background: {t['surface']}; color: {t['accent-ink']}; }}"
    )
    rules.append(
        f"QProgressBar#progressBar {{ min-height: 3px; max-height: 3px; "
        f"border: none; background: {_PROGRESS_TRACK}; text-align: center; "
        f"color: transparent; }}"
    )
    rules.append(
        f"QProgressBar#progressBar::chunk {{ background: {t['accent']}; "
        f"border-radius: 2px; }}"
    )

    # Banner bar
    rules.append(
        f"QFrame#bannerBar[kind=\"info\"] {{ background: {t['info-soft']}; "
        f"border: 1px solid {_DROP_BORDER}; border-radius: 5px; "
        f"color: {e['info_text']}; }}"
    )
    rules.append(
        f"QFrame#bannerBar[kind=\"danger\"] {{ background: {t['danger-soft']}; "
        f"border: 1px solid {t['danger-border']}; border-radius: 5px; "
        f"color: {e['danger_text']}; }}"
    )
    for kind, color in (("info", e["info_text"]), ("danger", e["danger_text"])):
        rules.append(
            f"QLabel#bannerTitle[kind=\"{kind}\"] {{ font-weight: 700; "
            f"font-size: 12.5px; color: {color}; }}"
        )
        rules.append(
            f"QLabel#bannerDetail[kind=\"{kind}\"] {{ font-size: 11.5px; "
            f"color: {color}; }}"
        )
        rules.append(
            f"QLabel#bannerIcon[kind=\"{kind}\"] {{ font-size: 15px; "
            f"color: {color}; }}"
        )

    # Menus / dialogs
    rules.append(
        f"QMenu {{ background: {t['surface']}; border: 1px solid {t['border']}; "
        f"padding: 4px; border-radius: 5px; }}"
    )
    rules.append(
        f"QMenu::item {{ min-height: 25px; padding: 0 18px 0 10px; "
        f"color: {t['text']}; border-radius: 3px; }}"
    )
    rules.append(
        f"QMenu::item:selected {{ background: {t['accent-soft']}; "
        f"color: {t['accent-ink']}; }}"
    )
    rules.append(
        f"QMenu::item:disabled {{ color: {t['text-3']}; }}"
    )
    rules.append(f"QMenu::separator {{ height: 1px; background: {t['border-soft']}; margin: 4px; }}")
    rules.append(f"QDialog, QMessageBox {{ background: {t['surface']}; color: {t['text']}; }}")

    # Scrollbars
    rules.append(
        f"QScrollBar:vertical {{ width: 8px; background: transparent; margin: 0; }}"
    )
    rules.append(
        f"QScrollBar::handle:vertical {{ background: {t['border']}; "
        f"border-radius: 4px; min-height: 24px; }}"
    )
    rules.append("QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }")
    rules.append(
        f"QScrollBar:horizontal {{ height: 8px; background: transparent; margin: 0; }}"
    )
    rules.append(
        f"QScrollBar::handle:horizontal {{ background: {t['border']}; "
        f"border-radius: 4px; min-width: 24px; }}"
    )
    rules.append("QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }")

    # Splitters
    rules.append(
        f"QSplitter::handle {{ background: {t['border-soft']}; }}"
    )
    rules.append(
        f"QSplitter#detailSplitter::handle {{ background: transparent; "
        f"height: 5px; }}"
    )
    rules.append(
        f"QToolButton#searchIcon {{ background: transparent; border: none; "
        f"color: {t['text-3']}; padding: 0 2px; }}"
    )

    # Version history dialog
    rules.append(f"QDialog#historyDialog {{ background: {t['bg']}; }}")
    rules.append(
        f"QLabel#historyTitle {{ font-size: 15px; font-weight: 700; "
        f"color: {t['text']}; }}"
    )
    rules.append(
        f"QTextBrowser#historyBrowser {{ background: {t['surface']}; "
        f"border: 1px solid {t['border']}; border-radius: 4px; "
        f"padding: 6px 10px; color: {t['text']}; }}"
    )
    rules.append(
        f"QLabel#historyNote {{ font-size: 10.5px; color: {t['text-3']}; }}"
    )
    rules.append(
        f"QPushButton#historyClose {{ background: {_BTN_BG}; "
        f"border: 1px solid {_BTN_BORDER}; border-radius: {s['radius']}px; "
        f"padding: 3px 16px; color: {t['text']}; min-height: 24px; }}"
    )
    rules.append(
        f"QPushButton#historyClose:hover {{ background: {_BTN_HOVER_BG}; "
        f"border-color: {_BTN_HOVER_BORDER}; }}"
    )
    rules.append(
        f"QLabel#statusRight:hover {{ color: {t['accent-ink']}; }}"
    )
    rules.append(
        f"QTextBrowser#historyBrowser h3 {{ color: {t['text']}; }}"
    )
    rules.append(
        f"QTextBrowser#historyBrowser code {{ background: {t['surface-2']}; "
        f"color: {t['text']}; }}"
    )

    return "\n".join(rules) + "\n"
