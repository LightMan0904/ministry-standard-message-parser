# -*- coding: utf-8 -*-
"""图形界面入口：PySide6 本地诊断工作台。

核心解码/摘要不依赖 Qt；只有本入口与 msgcheck.gui_dense 使用 PySide6。
"""
from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True


def _launch():
    try:
        from msgcheck.gui_dense.app import main
    except Exception as exc:
        # Keep the failure neutral; set MSGCHECK_DEBUG=1 only for local detail.
        detail = f"{type(exc).__name__}: {exc}"
        if os.environ.get("MSGCHECK_DEBUG") == "1":
            import traceback
            detail += "\n" + traceback.format_exc(limit=6)
        try:
            from msgcheck import APP_NAME, PRODUCT_STAGE, VERSION
            title = f"{APP_NAME} V{VERSION} {PRODUCT_STAGE}"
        except Exception:
            title = "报文校验解析工具"
        try:
            from PySide6.QtWidgets import QApplication, QMessageBox
            app = QApplication.instance() or QApplication(sys.argv[:1])
            QMessageBox.critical(None, title, "启动失败：" + detail)
        except Exception:
            pass
        sys.stderr.write(detail + "\n")
        return 1
    return main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(_launch())
