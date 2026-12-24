"""The lock for Vault.

Nothing here touches a disk, a screen or Google Drive. It turns a vault's
contents into one scrambled blob and back, and only when the right keys are given.

How it works:
  - One random master key actually encrypts your logins (AES-256-GCM).
  - Every device has its own key pair. The vault file holds each device's PUBLIC
    key and a copy of the master key sealed to it. A device's PRIVATE key lives
    only on that device, locked at rest by your password mixed with that device's
    own secret (its security chip, or Windows' own protection where there's no chip).
  - The recovery key is its own key pair too: the private half is rebuilt from the
    128-bit key you print once; the public half lives in the file.
  - The list of devices and the recovery public key are signed with the master key,
    so nobody who can only edit the Drive file can slip their own key in.

Opening on a device needs BOTH your password and that device's secret. Google Drive
only ever holds the signed, sealed blob below.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from typing import Dict, List, Optional, Tuple

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption)

FORMAT = 2
ARGON_TIME, ARGON_MEM, ARGON_LANES = 3, 64 * 1024, 4   # slow hash: 64 MB, 3 passes


# ---- tiny helpers --------------------------------------------------------

def _b(x: bytes) -> str: return base64.b64encode(x).decode()
def _ub(s: str) -> bytes: return base64.b64decode(s.encode())
def _argon(pw: bytes, salt: bytes) -> bytes:
    return hash_secret_raw(pw, salt, ARGON_TIME, ARGON_MEM, ARGON_LANES, 32, Type.ID)
def _pub_bytes(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
def _priv_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


# ---- sealed box: encrypt a message to someone's public key --------------

def seal_to(recipient_pub: bytes, msg: bytes) -> Dict[str, str]:
    eph = X25519PrivateKey.generate()
    eph_pub = _pub_bytes(eph.public_key())
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_pub))
    key = HKDF(hashes.SHA256(), 32, None, b"vault-seal").derive(shared + eph_pub + recipient_pub)
    nonce = os.urandom(12)
    return {"eph": _b(eph_pub), "nonce": _b(nonce), "ct": _b(AESGCM(key).encrypt(nonce, msg, None))}


def unseal(recipient_priv: X25519PrivateKey, blob: Dict[str, str]) -> bytes:
    eph_pub = _ub(blob["eph"])
    recipient_pub = _pub_bytes(recipient_priv.public_key())
    shared = recipient_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    key = HKDF(hashes.SHA256(), 32, None, b"vault-seal").derive(shared + eph_pub + recipient_pub)
    return AESGCM(key).decrypt(_ub(blob["nonce"]), _ub(blob["ct"]), None)


# ---- codes people see ----------------------------------------------------

_WORDS = ("harbor lantern copper ritual maple rocket violet cobalt silver timber "
          "pepper garden willow anchor marble ember meadow cedar falcon pencil "
          "ladder orchid velvet bronze walnut jigsaw lemon pirate quartz tunnel "
          "cactus signal hollow ribbon domino pigeon kettle magnet beacon saddle").split()
_B32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no look-alike letters


def _b32(n: int, chars: int) -> str:
    out = ""
    for _ in range(chars):
        out = _B32[n & 31] + out
        n >>= 5
    return out


def gen_recovery_key() -> str:
    """A real 128-bit key, shown as groups of five, e.g. 'K7PQ2-9WERT-...'. Printed once."""
    s = _b32(int.from_bytes(secrets.token_bytes(16), "big"), 26)   # 26 chars ~ 130 bits
    return "-".join(s[i:i + 5] for i in range(0, 26, 5))


def _norm(code: str) -> bytes:
    return "".join(ch for ch in code.upper() if ch in _B32).encode()


def fingerprint(pub: bytes) -> str:
    """A code both PCs show from the same public key, so the user checks they match
    before approving. ~70 bits, so a swapped key can't be made to show the same code."""
    n = int.from_bytes(hashlib.sha256(b"vault-fp" + pub).digest()[:9], "big")
    s = _b32(n, 14)                                    # 14 chars ~ 70 bits
    return "-".join(s[i:i + 4] for i in range(0, 14, 4)).rstrip("-")


# ---- device private key at rest (stays on the device) -------------------

def _device_local(priv: X25519PrivateKey, password: str, device_secret: bytes) -> Dict:
    salt = os.urandom(16)
    key = HKDF(hashes.SHA256(), 32, None, b"vault-at-rest").derive(_argon(password.encode(), salt) + device_secret)
    nonce = os.urandom(12)
    return {"salt": _b(salt), "nonce": _b(nonce), "ct": _b(AESGCM(key).encrypt(nonce, _priv_bytes(priv), None))}


def _open_local(local: Dict, password: str, device_secret: bytes) -> X25519PrivateKey:
    key = HKDF(hashes.SHA256(), 32, None, b"vault-at-rest").derive(
        _argon(password.encode(), _ub(local["salt"])) + device_secret)
    raw = AESGCM(key).decrypt(_ub(local["nonce"]), _ub(local["ct"]), None)
    return X25519PrivateKey.from_private_bytes(raw)


def _recovery_priv(code: str, salt: bytes) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(_argon(_norm(code), salt))


# ---- the roster is signed with the master key ---------------------------

def _canon_roster(file: Dict) -> bytes:
    """The parts an outsider must not be able to change: who the devices are and the
    recovery public key, plus the generation so an old roster can't be replayed."""
    members = sorted([[m["id"], m["name"], m["pub"]] for m in file["members"]])
    rec = [file["recovery"]["salt"], file["recovery"]["pub"]]
    return json.dumps([file["format"], file["gen"], members, rec], separators=(",", ":")).encode()


def _roster_key(master: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, None, b"vault-roster").derive(master)


def _sign_roster(file: Dict, master: bytes) -> None:
    file["roster_mac"] = _b(hmac.new(_roster_key(master), _canon_roster(file), hashlib.sha256).digest())


def _verify_roster(file: Dict, master: bytes) -> None:
    want = hmac.new(_roster_key(master), _canon_roster(file), hashlib.sha256).digest()
    if not hmac.compare_digest(want, _ub(file.get("roster_mac", ""))):
        raise ValueError("The vault's device list has been tampered with.")


def _reseal_all(file: Dict, master: bytes) -> None:
    for m in file["members"]:
        m["sealed"] = seal_to(_ub(m["pub"]), master)
    file["recovery"]["sealed"] = seal_to(_ub(file["recovery"]["pub"]), master)


# ---- building and opening ------------------------------------------------

def new_vault(password: str, device_name: str) -> Tuple[Dict, Dict, bytes, str]:
    """Create a brand-new vault.
    Returns (file to sync, this device's local blob, this device's secret, recovery key)."""
    master = os.urandom(32)
    dev = X25519PrivateKey.generate()
    device_secret = os.urandom(32)
    recovery = gen_recovery_key()
    rsalt = os.urandom(16)
    rpriv = _recovery_priv(recovery, rsalt)

    file = {"format": FORMAT, "gen": 0,
            "members": [{"id": secrets.token_hex(8), "name": device_name, "pub": _b(_pub_bytes(dev.public_key()))}],
            "recovery": {"salt": _b(rsalt), "pub": _b(_pub_bytes(rpriv.public_key()))},
            "requests": [], "vault": _seal_vault(master, [])}
    _reseal_all(file, master)
    _sign_roster(file, master)
    return file, _device_local(dev, password, device_secret), device_secret, recovery


def device_unlock(file: Dict, local: Dict, password: str, device_secret: bytes) -> bytes:
    """Open the vault with this device. Needs both the password and the device secret."""
    dev = _open_local(local, password, device_secret)       # raises if password/secret wrong
    mypub = _b(_pub_bytes(dev.public_key()))
    for m in file["members"]:
        if m["pub"] == mypub:
            master = unseal(dev, m["sealed"])
            _verify_roster(file, master)                    # the device list must be genuine
            return master
    raise ValueError("This device isn't approved for this vault any more.")


def recovery_unlock(file: Dict, code: str) -> bytes:
    rpriv = _recovery_priv(code, _ub(file["recovery"]["salt"]))
    if _b(_pub_bytes(rpriv.public_key())) != file["recovery"]["pub"]:
        raise ValueError("That recovery key is wrong.")
    master = unseal(rpriv, file["recovery"]["sealed"])
    _verify_roster(file, master)
    return master


def new_recovery_key(file: Dict, master: bytes) -> str:
    """Retire the old recovery key for good and make a new one (rotates the master key)."""
    _verify_roster(file, master)
    rsalt = os.urandom(16)
    recovery = gen_recovery_key()
    rpriv = _recovery_priv(recovery, rsalt)
    file["recovery"] = {"salt": _b(rsalt), "pub": _b(_pub_bytes(rpriv.public_key()))}
    _rotate(file, master)
    return recovery


# ---- the logins inside ---------------------------------------------------

def _seal_vault(master: bytes, logins: List[Dict]) -> Dict[str, str]:
    nonce = os.urandom(12)
    return {"nonce": _b(nonce), "ct": _b(AESGCM(master).encrypt(nonce, json.dumps({"logins": logins}).encode(), None))}


def read_logins(file: Dict, master: bytes) -> List[Dict]:
    return json.loads(AESGCM(master).decrypt(_ub(file["vault"]["nonce"]), _ub(file["vault"]["ct"]), None))["logins"]


def write_logins(file: Dict, master: bytes, logins: List[Dict]) -> None:
    file["vault"] = _seal_vault(master, logins)


def visible(logins: List[Dict]) -> List[Dict]:
    """Logins to show: tombstones (deleted markers) are kept in storage but hidden here."""
    return [x for x in logins if not x.get("deleted")]


# ---- approving another device (public-key, confirmed by a code) ----------

def request_join(device_name: str) -> Tuple[Dict, bytes, bytes]:
    """On the new PC: make a key pair and a Drive-safe join request.
    Returns (request for the file, this device's PRIVATE key, this device's secret).
    The private key never goes in the request, so it can't reach Drive."""
    dev = X25519PrivateKey.generate()
    request = {"req_id": secrets.token_hex(8), "name": device_name, "pub": _b(_pub_bytes(dev.public_key()))}
    return request, _priv_bytes(dev), os.urandom(32)


def approve_join(file: Dict, master: bytes, request: Dict) -> None:
    """On an already-unlocked PC, after the user has checked the fingerprint matches."""
    _verify_roster(file, master)
    pub = _ub(request["pub"])
    file["members"].append({"id": secrets.token_hex(8), "name": request["name"],
                            "pub": _b(pub), "sealed": seal_to(pub, master)})
    file["requests"] = [r for r in file.get("requests", []) if r.get("req_id") != request.get("req_id")]
    _sign_roster(file, master)


def finish_join(file: Dict, device_private: bytes, password: str, device_secret: bytes) -> Tuple[bytes, Dict]:
    """Back on the new PC once approved: read the master key with the private key held
    locally, and write this device's own at-rest blob. Returns (master, local blob)."""
    dev = X25519PrivateKey.from_private_bytes(device_private)
    mypub = _b(_pub_bytes(dev.public_key()))
    for m in file["members"]:
        if m["pub"] == mypub:
            master = unseal(dev, m["sealed"])
            _verify_roster(file, master)
            return master, _device_local(dev, password, device_secret)
    raise ValueError("This device hasn't been approved yet.")


def remove_device(file: Dict, master: bytes, device_id: str) -> bytes:
    """Drop a device AND rotate the master key, re-encrypting so an old copy of the file
    plus the removed device can't read anything saved from now on. Returns the new master."""
    _verify_roster(file, master)
    file["members"] = [m for m in file["members"] if m["id"] != device_id]
    return _rotate(file, master)


def _rotate(file: Dict, old_master: bytes) -> bytes:
    new_master = os.urandom(32)
    write_logins(file, new_master, read_logins(file, old_master))   # re-encrypt the logins
    file["gen"] = int(file.get("gen", 0)) + 1
    _reseal_all(file, new_master)                                   # re-seal to all public keys
    _sign_roster(file, new_master)
    return new_master


# ---- merging two copies so a two-PC clash never loses anything ----------

def merge_logins(a: List[Dict], b: List[Dict]) -> List[Dict]:
    """Union by id; newest edit wins. Tombstones are KEPT, so a late-arriving old copy
    can't bring a deleted login back."""
    out: Dict[str, Dict] = {}
    for item in list(a) + list(b):
        k = item.get("id")
        if k is None:
            continue
        if k not in out or item.get("updated_at", "") > out[k].get("updated_at", ""):
            out[k] = item
    return list(out.values())


def reconcile(current_file: Dict, current_master: bytes,
              remote_file: Dict, remote_master: bytes) -> Tuple[Dict, bytes]:
    """Combine my copy with the remote copy, losing no logins and keeping the newer
    rotation (a device removal or recovery-key change). Returns (file to write, master)."""
    _verify_roster(current_file, current_master)
    _verify_roster(remote_file, remote_master)
    if int(remote_file.get("gen", 0)) > int(current_file.get("gen", 0)):
        base, master = remote_file, remote_master       # remote rotated: its device list wins
    else:
        base, master = current_file, current_master
    merged = merge_logins(read_logins(current_file, current_master),
                          read_logins(remote_file, remote_master))
    out = json.loads(json.dumps(base))                  # deep copy
    write_logins(out, master, merged)
    return out, master


# ---- the bytes on disk / in Drive ---------------------------------------

def dump(file: Dict) -> bytes:
    return json.dumps(file, separators=(",", ":")).encode()

def load(blob: bytes) -> Dict:
    return json.loads(blob.decode())
