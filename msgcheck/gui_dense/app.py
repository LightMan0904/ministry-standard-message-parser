"""Compact reference-style workbench facade (PySide6)."""
from __future__ import annotations

from .window import WorkbenchWindow, create_application, main

__all__ = ["WorkbenchWindow", "create_application", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
