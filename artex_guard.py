#!/usr/bin/env python3
"""Convenience launcher: python3 artex_guard.py <paths>

Import safety: Python puts the current working directory first on sys.path, so a
planted artex_guard package or module in the folder you run from could be loaded
instead of ours. We drop the cwd entries and put this script's own folder first.
For the strongest isolation on an untrusted machine use: python3 -I artex_guard.py
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_CWD = os.getcwd()
sys.path = [_HERE] + [p for p in sys.path
                      if p not in ("", ".") and os.path.abspath(p) not in (_CWD, _HERE)]

from artex_guard.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
