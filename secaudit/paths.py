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


def is_vault_test() -> bool:
    """True for the separate Vault test build (its installer drops this marker)."""
    return (app_dir() / "vault-test.txt").exists()


def installed() -> bool:
    """True when this copy came from Security-Audit-Setup.exe (it leaves this file)."""
    return (app_dir() / "installed.txt").exists()


def pentest_enabled() -> bool:
    """True when the Pentest Pack is installed. The pack's installer leaves a marker file,
    and the SECAUDIT_PENTEST environment variable unlocks it for a portable or dev copy."""
    if os.environ.get("SECAUDIT_PENTEST", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    for folder in (app_dir(), data_dir_quiet()):
        if folder and (folder / "pentest.enabled").exists():
            return True
    return False


def data_dir_quiet():
    """data_dir without creating anything, for a plain existence check."""
    override = os.environ.get("SECAUDIT_DATA")
    if override:
        return Path(override)
    base = os.environ.get("APPDATA")
    return Path(base) / "Security Audit" if base else None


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
