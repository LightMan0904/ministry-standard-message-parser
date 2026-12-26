#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""命令行入口（兼容旧调用路径）。

真正的实现位于 msgcheck 包。默认自动识别旧私有 7E 帧与 JT/T 808；
JT/T 1078 报批稿参考信令须显式指定 --profile jt1078-signal。
退出码：0 完整通过；1 确定错误；2 用法/输入错误或无候选帧；3 有效但
不完整、未支持、有歧义或待标准确认。详见使用说明。
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from msgcheck.cli import main  # noqa: E402
from msgcheck.framing.legacy import parse_legacy_frame as parse_frame  # noqa: E402,F401


if __name__ == "__main__":
    raise SystemExit(main())

