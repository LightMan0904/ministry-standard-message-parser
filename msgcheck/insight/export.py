"""Shared schema-v2 JSON export helpers for the CLI (--json) and GUI.

Both the command line ``--json`` output and the GUI's "导出核对结果 JSON"
action use the same two functions below so that identical inputs with the
same ``source_name`` produce equal JSON documents.
"""
from __future__ import annotations

from .build import build_insight
from .model import InsightReport
from .render import render_json_v2


def build_export_insight(captures, *, protocol="auto", version="auto",
                         profile="core", report=None) -> InsightReport:
    """Build the insight report for JSON export.

    When ``report`` is not supplied the captures are decoded as one document
    via :func:`msgcheck.engine.decode_sources`.
    """
    captures = list(captures)
    if report is None:
        from ..engine import decode_sources
        report = decode_sources([c.to_input_source() for c in captures],
                                protocol=protocol, version=version,
                                profile=profile)
    return build_insight(report, captures, protocol=protocol, version=version,
                         profile=profile)


def export_json_text(insight: InsightReport, *, indent: int = 2) -> str:
    """Serialize an insight report as schema-v2 JSON text (trailing newline)."""
    return render_json_v2(insight, indent=indent) + "\n"
