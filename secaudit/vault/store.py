"""Vault on disk: the scrambled file lives in your chosen sync folder (your Google
Drive folder), this device's private keys, secret and the device list it trusts live
locally. Handles creating, opening, saving (merging in others' changes first), and
approving, removing or recovering devices.

Google Drive's own desktop app syncs the file, so there's no extra Google setup.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from . import crypto, secret

VAULT_FILE = "vault.secauditvault"


class NeedsRecovery(Exception):
    """This PC can't unlock on its own (its security key is gone). Use the recovery key."""


# ---- where things live ---------------------------------------------------

def _local() -> Path:
    return secret._dir()

def _config_path() -> Path: return _local() / "config.json"
def _keyblob_path() -> Path: return _local() / "device.key"
def _trusted_path() -> Path: return _local() / "trusted.json"

def get_config() -> Dict:
    p = _config_path()
    return json.loads(p.read_text()) if p.exists() else {}

def _set_config(cfg: Dict) -> None:
    _config_path().write_text(json.dumps(cfg))

def _get_trusted() -> Optional[Dict]:
    p = _trusted_path()
    return json.loads(p.read_text()) if p.exists() else None

def _set_trusted(trusted: Dict) -> None:
    _trusted_path().write_text(json.dumps(trusted))

def is_set_up() -> bool:
    return bool(get_config().get("sync_dir")) and _keyblob_path().exists()

def _keyblob() -> Dict:
    return json.loads(_keyblob_path().read_text())

def _vault_path(sync_dir: str) -> Path:
    return Path(sync_dir) / VAULT_FILE

def _read_file(sync_dir: str) -> Dict:
    return crypto.load(_vault_path(sync_dir).read_bytes())

def _write_file(sync_dir: str, file: Dict) -> None:
    p = _vault_path(sync_dir)
    tmp = p.with_suffix(".tmp")
    tmp.write_bytes(crypto.dump(file))
    os.replace(tmp, p)                 # atomic: a half-written file never reaches Drive


def _write_keeping_requests(sync_dir: str, file: Dict) -> None:
    """Write, but first fold in any join requests the file on disk has that this copy
    doesn't, so a request posted on another PC isn't wiped. The caller has already pulled,
    so this copy's logins and generation are at least as new as the disk's."""
    try:
        disk = _read_file(sync_dir)
    except FileNotFoundError:
        disk = None
    if disk is not None:
        file["requests"] = crypto.merge_requests(file, disk, file["members"])
    _write_file(sync_dir, file)


# the password is kept for the life of a session, to re-open a freshly pulled remote copy
_SESSION_PW: Optional[str] = None


# ---- a session you hold while unlocked ----------------------------------

class Session:
    def __init__(self, keys: "crypto.Keys", file: Dict, sync_dir: str):
        self.keys, self.file, self.sync_dir = keys, file, sync_dir

    def logins(self) -> List[Dict]:
        return crypto.visible(crypto.read_logins(self.file, self.keys.master))

    def _all(self) -> List[Dict]:
        return crypto.read_logins(self.file, self.keys.master)

    def save_logins(self, logins: List[Dict]) -> None:
        """Pull anyone else's changes first, merge, then write."""
        self._pull()
        crypto.write_logins(self.file, self.keys.master, crypto.merge_logins(self._all(), logins))
        _write_keeping_requests(self.sync_dir, self.file)

    def _pull(self) -> None:
        try:
            remote = _read_file(self.sync_dir)
        except FileNotFoundError:
            return
        if crypto.dump(remote) == crypto.dump(self.file):
            return
        rk = crypto.device_unlock(remote, _keyblob(), _SESSION_PW, secret.load(), _get_trusted())
        self.file = crypto.reconcile(self.file, self.keys, remote, rk.master, _get_trusted())
        _set_trusted(crypto.trust_from(self.file))


# ---- lifecycle -----------------------------------------------------------

def create_vault(password: str, device_name: str, sync_dir: str) -> str:
    """Make a new vault in the sync folder. Returns the recovery key (show once)."""
    if _vault_path(sync_dir).exists():
        raise ValueError("A vault already exists in this folder. To use it on this PC, "
                         "choose \u201cAdd this PC to a vault I already have\u201d, or open it "
                         "with your recovery key \u2014 don't start a new one here, or the "
                         "old one is replaced.")
    file, local, sec, recovery = crypto.new_vault(password, device_name)
    secret.save(sec)
    _keyblob_path().write_text(json.dumps(local))
    _set_config({"sync_dir": sync_dir, "device_name": device_name})
    _set_trusted(crypto.trust_from(file))
    _write_file(sync_dir, file)
    global _SESSION_PW
    _SESSION_PW = password
    return recovery


# ---- the new PC's pending join, kept encrypted until the join finishes ----
# pending holds this PC's brand-new private keys, so it's wrapped by the chip/Windows
# exactly like device.secret, never left as plain text.

def _save_pending(d: Dict) -> None:
    secret.save(json.dumps(d).encode(), name="pending.enc")

def _load_pending() -> Dict:
    raw = secret.load("pending.enc")
    if raw is None:
        raise ValueError("No join is in progress on this PC.")
    return json.loads(raw.decode())

def _clear_pending() -> None:
    secret.forget("pending.enc")

def is_joining() -> bool:
    return (_local() / "pending.enc").exists()


def lock() -> None:
    """Forget the session password this process kept for re-opening pulled copies."""
    global _SESSION_PW
    _SESSION_PW = None


def unlock(password: str) -> Session:
    cfg = get_config()
    sync_dir = cfg["sync_dir"]
    file = _read_file(sync_dir)
    try:
        sec = secret.load()
    except Exception:
        # the chip key can be wiped by a BIOS update or a Windows reset
        raise NeedsRecovery("This PC's security key is gone (a BIOS or Windows update can clear it). "
                            "Open the vault with your recovery key to set this PC up again.")
    if sec is None:
        raise ValueError("This PC isn't set up for the vault yet.")
    keys = crypto.device_unlock(file, _keyblob(), password, sec, _get_trusted())
    _set_trusted(crypto.trust_from(file))        # advance trust to what we just accepted
    global _SESSION_PW
    _SESSION_PW = password
    return Session(keys, file, sync_dir)


# ---- device approval -----------------------------------------------------

def start_join(sync_dir: str, device_name: str) -> str:
    """On the new PC: post a join request into the vault and stash our private keys.
    Returns the fingerprint to compare with the approving PC."""
    file = _read_file(sync_dir)
    request, xp, sp, sec = crypto.request_join(device_name)
    file.setdefault("requests", []).append(request)
    _write_keeping_requests(sync_dir, file)
    _save_pending({"req_id": request["req_id"], "x": crypto._b(xp), "s": crypto._b(sp),
                   "secret": crypto._b(sec), "name": device_name, "sync_dir": sync_dir})
    return crypto.fingerprint(crypto._ub(request["pub"]), crypto._ub(request["spub"]))


def pending_requests(session: Session) -> List[Dict]:
    session._pull()                      # read the latest file so a just-posted request shows
    return [{"req_id": r["req_id"], "name": r["name"], "fingerprint": crypto.fingerprint(crypto._ub(r["pub"]), crypto._ub(r["spub"]))}
            for r in session.file.get("requests", [])]


def approve(session: Session, req_id: str) -> str:
    """On an unlocked PC, after the user confirms the fingerprint matches. Returns the vault
    code for the person to read out to the new PC, so it confirms it's joining this vault."""
    session._pull()                      # don't drop logins or requests another PC just saved
    req = next(r for r in session.file.get("requests", []) if r["req_id"] == req_id)
    crypto.approve_join(session.file, session.keys, req)
    _set_trusted(crypto.trust_from(session.file))
    _write_keeping_requests(session.sync_dir, session.file)
    return crypto.vault_fingerprint(session.file)


def _norm_code(s: str) -> str:
    return "".join(ch for ch in (s or "").upper() if ch.isalnum())


def finish_join(password: str, vault_code: str) -> Session:
    """On the new PC once it's been approved. vault_code is what the approving PC showed;
    confirming it means this PC is joining the same vault, not a swapped file."""
    pend = _load_pending()
    file = _read_file(pend["sync_dir"])
    if _norm_code(crypto.vault_fingerprint(file)) != _norm_code(vault_code):
        raise ValueError("The vault code doesn't match the one on your other PC. "
                         "This PC may be seeing a different file, so it wasn't set up.")
    keys, local = crypto.finish_join(file, crypto._ub(pend["x"]), crypto._ub(pend["s"]),
                                     password, crypto._ub(pend["secret"]))
    secret.save(crypto._ub(pend["secret"]))
    _keyblob_path().write_text(json.dumps(local))
    _set_config({"sync_dir": pend["sync_dir"], "device_name": pend["name"]})
    _set_trusted(crypto.trust_from(file))
    _clear_pending()
    global _SESSION_PW
    _SESSION_PW = password
    return Session(keys, file, pend["sync_dir"])


def recovery_preview(sync_dir: str, recovery_key: str) -> List[str]:
    """All devices lost: check the recovery key opens this vault and return the device names
    in it, so the person can confirm they recognise them before this PC trusts the file.
    Raises if the key is wrong or the file is tampered."""
    file = _read_file(sync_dir)
    crypto.recovery_unlock(file, recovery_key)   # raises on a wrong key or a tampered file
    return [m["name"] for m in file["members"]]


def recover(recovery_key: str, password: str, device_name: str, sync_dir: str) -> Session:
    """All devices lost (or this PC's chip key gone): open with the recovery key and set
    THIS PC up as a fresh device. Call only after recovery_preview and the person's OK."""
    file = _read_file(sync_dir)
    sec = os.urandom(32)
    keys, local = crypto.recover_enroll(file, recovery_key, device_name, password, sec)
    secret.save(sec)
    _keyblob_path().write_text(json.dumps(local))
    _set_config({"sync_dir": sync_dir, "device_name": device_name})
    _set_trusted(crypto.trust_from(file))
    _write_keeping_requests(sync_dir, file)
    global _SESSION_PW
    _SESSION_PW = password
    return Session(keys, file, sync_dir)


def remove_device(session: Session, device_id: str) -> None:
    session._pull()                      # don't drop logins another PC just saved
    crypto.remove_device(session.file, session.keys, device_id)
    _set_trusted(crypto.trust_from(session.file))
    _write_keeping_requests(session.sync_dir, session.file)


def rotate_recovery(session: Session) -> str:
    session._pull()                      # don't drop logins another PC just saved
    code = crypto.new_recovery_key(session.file, session.keys)
    _set_trusted(crypto.trust_from(session.file))
    _write_keeping_requests(session.sync_dir, session.file)
    return code


def devices(session: Session) -> List[Dict]:
    mine = get_config().get("device_name")
    return [{"id": m["id"], "name": m["name"], "this": m["name"] == mine} for m in session.file["members"]]
