#!/usr/bin/env python3
"""Entry point for the AMT Rule-Based File Scanner with Optional Local AI."""

from __future__ import annotations

import os
import tkinter as tk

# Suppress macOS system Tk deprecation banner on stdout/stderr
os.environ.setdefault("TK_SILENCE_DEPRECATION", "1")

from app.ui import MainWindow  # noqa: E402


def main() -> None:
    root = tk.Tk()
    MainWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
