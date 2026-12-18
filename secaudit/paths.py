"""Where the app's files live.

Audit results are kept in an "Audit data" folder beside the exe when that folder can
be written to. So you can run the exe from a USB stick on each PC at a client's site
and every PC's results collect on the stick. Otherwise they go in AppData. A copy put
on the PC by the installer always uses AppData, so its results survive an uninstall
or an upgrade.
"""

import os
import sys
from pathlib import Path


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[1]


def resource(name: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", app_dir()))
    return base / "assets" / name


def installed() -> bool:
    """True when this copy came from Security-Audit-Setup.exe (it leaves this file)."""
    return (app_dir() / "installed.txt").exists()


def _writable(folder: Path) -> bool:
    try:
        folder.mkdir(parents=True, exist_ok=True)
        probe = folder / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def data_dir() -> Path:
    override = os.environ.get("SECAUDIT_DATA")
    if override:
        p = Path(override)
        p.mkdir(parents=True, exist_ok=True)
        return p
    beside = app_dir() / "Audit data"
    if getattr(sys, "frozen", False) and not installed() and _writable(beside):
        return beside
    base = Path(os.environ.get("APPDATA") or Path.home() / ".config") / "Security Audit"
    base.mkdir(parents=True, exist_ok=True)
    return base
