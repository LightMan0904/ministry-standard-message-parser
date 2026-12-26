"""Machine output: pure JSON on stdout, deterministic, no ANSI or banners."""
from __future__ import annotations

import json

from ..report import Report


def render_json(report: Report, *, indent=2) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=indent,
                      sort_keys=False)

