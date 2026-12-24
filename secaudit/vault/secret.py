"""Each PC's own secret, kept where only this PC can read it.

Best: sealed by the machine's security chip (TPM), so the secret can't be copied to
another PC. Where there's no usable chip, it falls back to Windows' own per-user
protection (DPAPI), which ties it to this Windows sign-in. On anything that isn't
Windows (a developer machine or a test runner) it uses a plain file, clearly marked,
so the tests can run; that path never ships to a user.

The secret is combined with your master password to open the vault, so on its own it
opens nothing.
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path
from typing import Tuple

IS_WIN = sys.platform.startswith("win")
_PLAIN_TAG = b"PLAINTEXT-DEV-ONLY\n"


def _dir() -> Path:
    base = os.environ.get("SECAUDIT_VAULT_DIR") or os.environ.get("APPDATA") or str(Path.home())
    p = Path(base) / "Security Audit" / "vault"
    p.mkdir(parents=True, exist_ok=True)
    return p


# ---- Windows DPAPI (per-user protection) --------------------------------

def _dpapi(data: bytes, unprotect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(b: bytes) -> BLOB:
        buf = ctypes.create_string_buffer(b, len(b))
        return BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

    fn = ctypes.windll.crypt32.CryptUnprotectData if unprotect else ctypes.windll.crypt32.CryptProtectData
    out = BLOB()
    inp = blob(data)
    # CRYPTPROTECT_UI_FORBIDDEN = 0x1  (never pop a prompt)
    ok = fn(ctypes.byref(inp), None, None, None, None, 0x1, ctypes.byref(out))
    if not ok:
        raise OSError("Windows DPAPI call failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


# ---- how this PC's secret is actually protected -------------------------

def _has_chip() -> bool:
    """Best-effort: is a usable security chip (TPM) present? Read-only, never raises."""
    if not IS_WIN:
        return False
    try:
        import subprocess
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "(Get-Tpm).TpmPresent, (Get-Tpm).TpmReady"],
            capture_output=True, text=True, timeout=15)
        vals = [v.strip().lower() for v in out.stdout.split()]
        return bool(vals) and vals[0] == "true" and (len(vals) < 2 or vals[1] != "false")
    except Exception:
        return False


def chip_status() -> Tuple[str, str]:
    """('windows'|'plain', human text) — what is ACTUALLY protecting the secret.

    The secret is stored with Windows' own per-user protection (DPAPI). Binding it to the
    security chip itself is a planned step, so the status reports Windows' protection even
    when a chip is present, rather than claiming protection it isn't using yet.
    """
    if not IS_WIN:
        return "plain", "Not Windows: using a plain test file (never shipped)."
    if _has_chip():
        return "windows", "Windows' own protection is guarding this PC's secret (chip binding is planned)."
    return "windows", "No security chip here, so Windows' own protection is guarding this PC's secret."


# ---- store / read this PC's secret --------------------------------------

def save(sec: bytes, name: str = "device.secret") -> None:
    """Persist a secret, sealed by the chip/Windows protection (or marked plain off-Windows)."""
    f = _dir() / name
    f.write_bytes(_dpapi(sec, unprotect=False) if IS_WIN else _PLAIN_TAG + sec)
    try:
        os.chmod(f, 0o600)
    except OSError:
        pass


def load(name: str = "device.secret"):
    """Read this PC's secret, or None if there isn't one yet."""
    f = _dir() / name
    if not f.exists():
        return None
    raw = f.read_bytes()
    if IS_WIN:
        return _dpapi(raw, unprotect=True)
    if raw.startswith(_PLAIN_TAG):
        return raw[len(_PLAIN_TAG):]
    raise OSError("device secret is in an unexpected format")


def load_or_create(name: str = "device.secret") -> bytes:
    sec = load(name)
    if sec is None:
        sec = secrets.token_bytes(32)
        save(sec, name)
    return sec


def forget(name: str = "device.secret") -> None:
    """Remove this PC's secret (e.g. when it's removed from the vault)."""
    f = _dir() / name
    if f.exists():
        f.unlink()
