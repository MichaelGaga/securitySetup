"""Vault on disk: the scrambled file lives in your chosen sync folder (your Google
Drive folder), this device's private key and secret live locally. Handles creating,
opening, saving (merging in anyone else's changes first), and approving new devices.

Google Drive's own desktop app syncs the file, so there's no extra Google setup.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import crypto, secret

VAULT_FILE = "vault.secauditvault"


# ---- where things live ---------------------------------------------------

def _local() -> Path:
    return secret._dir()

def _config_path() -> Path:
    return _local() / "config.json"

def _keyblob_path() -> Path:
    return _local() / "device.key"

def get_config() -> Dict:
    p = _config_path()
    return json.loads(p.read_text()) if p.exists() else {}

def _set_config(cfg: Dict) -> None:
    _config_path().write_text(json.dumps(cfg))

def is_set_up() -> bool:
    cfg = get_config()
    return bool(cfg.get("sync_dir")) and _keyblob_path().exists()

def _vault_path(sync_dir: str) -> Path:
    return Path(sync_dir) / VAULT_FILE

def _read_file(sync_dir: str) -> Dict:
    return crypto.load(_vault_path(sync_dir).read_bytes())

def _write_file(sync_dir: str, file: Dict) -> None:
    p = _vault_path(sync_dir)
    tmp = p.with_suffix(".tmp")
    tmp.write_bytes(crypto.dump(file))
    os.replace(tmp, p)                 # atomic: a half-written file never reaches Drive


# ---- a session you hold while unlocked ----------------------------------

class Session:
    def __init__(self, master: bytes, file: Dict, sync_dir: str):
        self.master, self.file, self.sync_dir = master, file, sync_dir

    def logins(self) -> List[Dict]:
        return crypto.visible(crypto.read_logins(self.file, self.master))

    def _all(self) -> List[Dict]:
        return crypto.read_logins(self.file, self.master)

    def save_logins(self, logins: List[Dict]) -> None:
        """Pull anyone else's changes first, merge, then write — so a two-PC clash
        never loses or resurrects a login."""
        self._pull()
        merged = crypto.merge_logins(self._all(), logins)
        crypto.write_logins(self.file, self.master, merged)
        _write_file(self.sync_dir, self.file)

    def _pull(self) -> None:
        try:
            remote = _read_file(self.sync_dir)
        except FileNotFoundError:
            return
        if crypto.dump(remote) == crypto.dump(self.file):
            return
        # someone else saved: reconcile (keeps the newer rotation and all logins)
        remote_master = crypto.device_unlock(remote, _keyblob(), *(_pw_sec()))
        self.file, self.master = crypto.reconcile(self.file, self.master, remote, remote_master)


# the password + secret used to re-open a freshly pulled remote copy during a save
_SESSION_PW: Optional[str] = None

def _keyblob() -> Dict:
    return json.loads(_keyblob_path().read_text())

def _pw_sec() -> Tuple[str, bytes]:
    if _SESSION_PW is None:
        raise RuntimeError("no active session")
    return _SESSION_PW, secret.load()


# ---- lifecycle -----------------------------------------------------------

def create_vault(password: str, device_name: str, sync_dir: str) -> str:
    """Make a new vault in the sync folder. Returns the recovery key (show once)."""
    file, local, sec, recovery = crypto.new_vault(password, device_name)
    secret.save(sec)
    _keyblob_path().write_text(json.dumps(local))
    _set_config({"sync_dir": sync_dir, "device_name": device_name})
    _write_file(sync_dir, file)
    return recovery


def unlock(password: str) -> Session:
    cfg = get_config()
    sync_dir = cfg["sync_dir"]
    file = _read_file(sync_dir)
    sec = secret.load()
    if sec is None:
        raise ValueError("This PC isn't set up for the vault yet.")
    master = crypto.device_unlock(file, _keyblob(), password, sec)
    global _SESSION_PW
    _SESSION_PW = password
    return Session(master, file, sync_dir)


def unlock_with_recovery(password_to_set: str, sync_dir: str) -> Session:
    """Open with the recovery key on a PC that isn't set up, then enrol this PC."""
    # caller validates the recovery code via crypto.recovery_unlock before calling.
    raise NotImplementedError


# ---- device approval -----------------------------------------------------

def start_join(sync_dir: str, device_name: str) -> str:
    """On the new PC: post a join request into the vault and stash our private key.
    Returns the fingerprint to compare with the approving PC."""
    file = _read_file(sync_dir)
    request, priv, sec = crypto.request_join(device_name)
    file.setdefault("requests", []).append(request)
    _write_file(sync_dir, file)
    _local().joinpath("pending.json").write_text(json.dumps(
        {"req_id": request["req_id"], "priv": crypto._b(priv), "secret": crypto._b(sec),
         "name": device_name, "sync_dir": sync_dir}))
    return crypto.fingerprint(crypto._ub(request["pub"]))


def pending_requests(session: Session) -> List[Dict]:
    out = []
    for r in session.file.get("requests", []):
        out.append({"req_id": r["req_id"], "name": r["name"],
                    "fingerprint": crypto.fingerprint(crypto._ub(r["pub"]))})
    return out


def approve(session: Session, req_id: str) -> None:
    """On an unlocked PC, after the user confirms the fingerprint matches."""
    req = next(r for r in session.file.get("requests", []) if r["req_id"] == req_id)
    crypto.approve_join(session.file, session.master, req)
    _write_file(session.sync_dir, session.file)


def finish_join(password: str) -> Session:
    """On the new PC once it's been approved: read the master key and set this PC up."""
    pend = json.loads(_local().joinpath("pending.json").read_text())
    file = _read_file(pend["sync_dir"])
    master, local = crypto.finish_join(file, crypto._ub(pend["priv"]), password, crypto._ub(pend["secret"]))
    secret.save(crypto._ub(pend["secret"]))
    _keyblob_path().write_text(json.dumps(local))
    _set_config({"sync_dir": pend["sync_dir"], "device_name": pend["name"]})
    _local().joinpath("pending.json").unlink(missing_ok=True)
    global _SESSION_PW
    _SESSION_PW = password
    return Session(master, file, pend["sync_dir"])


def remove_device(session: Session, device_id: str) -> None:
    new_master = crypto.remove_device(session.file, session.master, device_id)
    session.master = new_master
    _write_file(session.sync_dir, session.file)


def rotate_recovery(session: Session) -> str:
    code = crypto.new_recovery_key(session.file, session.master)
    _write_file(session.sync_dir, session.file)
    return code


def devices(session: Session) -> List[Dict]:
    cfg = get_config()
    mine = cfg.get("device_name")
    return [{"id": m["id"], "name": m["name"], "this": m["name"] == mine} for m in session.file["members"]]
