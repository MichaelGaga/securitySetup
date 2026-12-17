"""Runs a PowerShell script and reads its JSON output. Never shows a console window."""

import json
import subprocess
import sys
from typing import Any, Optional

IS_WINDOWS = sys.platform == "win32"
_NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW


def run_ps(script: str, timeout: int = 120) -> Optional[Any]:
    """Run `script`; it must print one JSON value. Returns the parsed value, or None."""
    if not IS_WINDOWS:
        return None
    wrapped = ("$ErrorActionPreference='SilentlyContinue';"
               "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script)
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", "-"],
            input=wrapped, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, creationflags=_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_json(out.stdout)


def run_cmd(args, timeout: int = 30) -> str:
    """Run a plain command (netsh, ping...) and return its text output."""
    try:
        out = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout,
                             creationflags=_NO_WINDOW if IS_WINDOWS else 0)
        return out.stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def parse_json(text: str) -> Optional[Any]:
    text = (text or "").strip()
    if not text:
        return None
    start = min([i for i in (text.find("{"), text.find("[")) if i >= 0], default=-1)
    if start < 0:
        return None
    try:
        return json.loads(text[start:])
    except ValueError:
        return None


def as_list(v) -> list:
    """PowerShell turns a one-item list into a plain object: undo that."""
    if v is None:
        return []
    return v if isinstance(v, list) else [v]
