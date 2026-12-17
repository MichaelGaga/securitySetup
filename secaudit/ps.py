"""Runs a PowerShell script and reads its JSON output. Never shows a console window."""

import base64
import json
import os
import subprocess
import sys
import tempfile
from typing import Any, Optional

IS_WINDOWS = sys.platform == "win32"
_NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW
last_error = ""  # what went wrong on the last run, for the self-test


def run_ps(script: str, timeout: int = 120) -> Optional[Any]:
    """Run `script`; it must print one JSON value. Returns the parsed value, or None."""
    if not IS_WINDOWS:
        return None
    global last_error
    wrapped = ("$ErrorActionPreference='SilentlyContinue'\n"
               "[Console]::OutputEncoding=[Text.Encoding]::UTF8\n" + script)
    # A script file, not stdin: PowerShell runs piped scripts line by line, which breaks
    # anything spread over several lines.
    fd, path = tempfile.mkstemp(prefix="secaudit-", suffix=".ps1")
    try:
        with os.fdopen(fd, "w", encoding="utf-8-sig") as f:
            f.write(wrapped)
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        last_error = f"{type(exc).__name__}: {exc}"
        return None
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    value = parse_json(out.stdout)
    if value is None:
        # Some company PCs block script files; a short script can go on the command line instead.
        encoded = base64.b64encode(wrapped.encode("utf-16-le")).decode()
        if len(encoded) < 30000:
            try:
                out = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=timeout, creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL)
                value = parse_json(out.stdout)
            except (OSError, subprocess.TimeoutExpired):
                pass
    last_error = "" if value is not None else f"exit {out.returncode}; out: {out.stdout[-600:]!r}; err: {out.stderr[-1200:]!r}"
    return value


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
