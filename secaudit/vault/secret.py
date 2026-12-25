"""Each PC's own secret, kept where only this PC can read it.

Best: wrapped by a key that lives inside the machine's security chip (TPM), through
Windows' "Microsoft Platform Crypto Provider". That key can't be copied off the chip,
so the secret can't be moved to another PC. Where there's no usable chip (or the chip
step fails), it falls back to Windows' own per-user protection (DPAPI), which ties the
secret to this Windows sign-in. On anything that isn't Windows it uses a plain file,
clearly marked, so the tests can run; that path never ships.

The stored secret carries a one-letter tag for how it was actually protected, so the
status we show always matches reality: 'T' chip, 'D' Windows protection, 'P' plain.

The secret is combined with your master password to open the vault, so on its own it
opens nothing.
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path
from typing import Optional, Tuple

IS_WIN = sys.platform.startswith("win")
_PLAIN = b"P"
_DPAPI = b"D"
_TPM = b"T"
_KEY_NAME = "SecurityAuditVaultDeviceKey"
_MS_PLATFORM = "Microsoft Platform Crypto Provider"
_PAD_OAEP = 0x00000004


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
    if not fn(ctypes.byref(inp), None, None, None, None, 0x1, ctypes.byref(out)):  # UI_FORBIDDEN
        raise OSError("Windows DPAPI call failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


# ---- TPM via the Microsoft Platform Crypto Provider ---------------------

def _ncrypt():
    import ctypes
    from ctypes import c_void_p, c_ulong, c_wchar_p, c_long, c_char_p, POINTER
    nc = ctypes.WinDLL("ncrypt")
    H, PH, ST = c_void_p, POINTER(c_void_p), c_long
    nc.NCryptOpenStorageProvider.argtypes = [PH, c_wchar_p, c_ulong]; nc.NCryptOpenStorageProvider.restype = ST
    nc.NCryptOpenKey.argtypes = [H, PH, c_wchar_p, c_ulong, c_ulong]; nc.NCryptOpenKey.restype = ST
    nc.NCryptCreatePersistedKey.argtypes = [H, PH, c_wchar_p, c_wchar_p, c_ulong, c_ulong]; nc.NCryptCreatePersistedKey.restype = ST
    nc.NCryptSetProperty.argtypes = [H, c_wchar_p, c_void_p, c_ulong, c_ulong]; nc.NCryptSetProperty.restype = ST
    nc.NCryptFinalizeKey.argtypes = [H, c_ulong]; nc.NCryptFinalizeKey.restype = ST
    nc.NCryptEncrypt.argtypes = [H, c_char_p, c_ulong, c_void_p, c_char_p, c_ulong, POINTER(c_ulong), c_ulong]; nc.NCryptEncrypt.restype = ST
    nc.NCryptDecrypt.argtypes = [H, c_char_p, c_ulong, c_void_p, c_char_p, c_ulong, POINTER(c_ulong), c_ulong]; nc.NCryptDecrypt.restype = ST
    nc.NCryptFreeObject.argtypes = [H]; nc.NCryptFreeObject.restype = ST
    return nc


def _oaep():
    import ctypes
    from ctypes import c_wchar_p, c_void_p, c_ulong

    class OAEP(ctypes.Structure):
        _fields_ = [("pszAlgId", c_wchar_p), ("pbLabel", c_void_p), ("cbLabel", c_ulong)]
    return OAEP("SHA256", None, 0)


def _tpm_key(nc, create: bool):
    """Open the persisted chip key, or create it. Returns the key handle or raises."""
    import ctypes
    hprov = ctypes.c_void_p()
    if nc.NCryptOpenStorageProvider(ctypes.byref(hprov), _MS_PLATFORM, 0) != 0:
        raise OSError("no platform crypto provider")
    hkey = ctypes.c_void_p()
    if nc.NCryptOpenKey(hprov, ctypes.byref(hkey), _KEY_NAME, 0, 0) == 0:
        return hkey
    if not create:
        raise OSError("chip key not found")
    if nc.NCryptCreatePersistedKey(hprov, ctypes.byref(hkey), "RSA", _KEY_NAME, 0, 0) != 0:
        raise OSError("couldn't create a chip key")
    length = ctypes.c_ulong(2048)
    nc.NCryptSetProperty(hkey, "Length", ctypes.byref(length), 4, 0)
    if nc.NCryptFinalizeKey(hkey, 0) != 0:
        raise OSError("couldn't finalise the chip key")
    return hkey


def _tpm_wrap(sec: bytes) -> bytes:
    import ctypes
    from ctypes import c_ulong
    nc = _ncrypt()
    hkey = _tpm_key(nc, create=True)
    pad = _oaep()
    size = c_ulong(0)
    if nc.NCryptEncrypt(hkey, sec, len(sec), ctypes.byref(pad), None, 0, ctypes.byref(size), _PAD_OAEP) != 0:
        raise OSError("chip encrypt sizing failed")
    buf = ctypes.create_string_buffer(size.value)
    if nc.NCryptEncrypt(hkey, sec, len(sec), ctypes.byref(pad), buf, size.value, ctypes.byref(size), _PAD_OAEP) != 0:
        raise OSError("chip encrypt failed")
    return buf.raw[:size.value]


def _tpm_unwrap(blob: bytes) -> bytes:
    import ctypes
    from ctypes import c_ulong
    nc = _ncrypt()
    hkey = _tpm_key(nc, create=False)
    pad = _oaep()
    size = c_ulong(0)
    if nc.NCryptDecrypt(hkey, blob, len(blob), ctypes.byref(pad), None, 0, ctypes.byref(size), _PAD_OAEP) != 0:
        raise OSError("chip decrypt sizing failed")
    buf = ctypes.create_string_buffer(size.value)
    if nc.NCryptDecrypt(hkey, blob, len(blob), ctypes.byref(pad), buf, size.value, ctypes.byref(size), _PAD_OAEP) != 0:
        raise OSError("chip decrypt failed")
    return buf.raw[:size.value]


def _chip_works() -> bool:
    try:
        return _tpm_unwrap(_tpm_wrap(b"x" * 32)) == b"x" * 32
    except Exception:
        return False


# ---- store / read this PC's secret --------------------------------------

def save(sec: bytes, name: str = "device.secret") -> str:
    """Persist a secret with the strongest protection that works. Returns the method tag."""
    f = _dir() / name
    if not IS_WIN:
        f.write_bytes(_PLAIN + sec)
        method = "plain"
    else:
        try:
            f.write_bytes(_TPM + _tpm_wrap(sec))
            method = "chip"
        except Exception:
            f.write_bytes(_DPAPI + _dpapi(sec, unprotect=False))
            method = "windows"
    try:
        os.chmod(f, 0o600)
    except OSError:
        pass
    return method


def load(name: str = "device.secret"):
    """Read this PC's secret, or None if there isn't one yet."""
    f = _dir() / name
    if not f.exists():
        return None
    raw = f.read_bytes()
    tag, body = raw[:1], raw[1:]
    if tag == _TPM:
        return _tpm_unwrap(body)
    if tag == _DPAPI:
        return _dpapi(body, unprotect=True)
    if tag == _PLAIN:
        return body
    raise OSError("device secret is in an unexpected format")


def load_or_create(name: str = "device.secret") -> bytes:
    sec = load(name)
    if sec is None:
        sec = secrets.token_bytes(32)
        save(sec, name)
    return sec


def method_of(name: str = "device.secret") -> Optional[str]:
    """How the stored secret is actually protected, read from the file itself."""
    f = _dir() / name
    if not f.exists():
        return None
    return {_TPM: "chip", _DPAPI: "windows", _PLAIN: "plain"}.get(f.read_bytes()[:1])


def chip_status() -> Tuple[str, str]:
    """('chip'|'windows'|'plain', human text) — reflects how the secret is ACTUALLY saved
    once one exists, or what this PC would use if none does yet."""
    stored = method_of()
    if stored == "chip":
        return "chip", "The security chip (TPM) is guarding this PC's secret."
    if stored == "windows":
        return "windows", "Windows' own protection is guarding this PC's secret (no usable chip)."
    if stored == "plain":
        return "plain", "Plain test file (never shipped)."
    if not IS_WIN:
        return "plain", "Not Windows: a plain test file will be used (never shipped)."
    if _chip_works():
        return "chip", "This PC's security chip (TPM) will guard its secret."
    return "windows", "No usable security chip, so Windows' own protection will guard this PC's secret."


def forget(name: str = "device.secret") -> None:
    f = _dir() / name
    if f.exists():
        f.unlink()
