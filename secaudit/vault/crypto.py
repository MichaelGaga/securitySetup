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

So opening the vault on a device needs BOTH your password and that device's secret.
Google Drive only ever holds the sealed blob below.

Because the file holds only public keys, any unlocked device can hand a fresh master
key to the others WITHOUT their secrets being present. That's what lets us truly
rotate the master key when a device is removed or the recovery key is replaced, so an
old copy of the file can't be used to read what you save afterwards.
"""

from __future__ import annotations

import base64
import hashlib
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
    ct = AESGCM(key).encrypt(nonce, msg, None)
    return {"eph": _b(eph_pub), "nonce": _b(nonce), "ct": _b(ct)}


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

_B32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # Crockford-ish, no look-alikes


def gen_recovery_key() -> str:
    """A real 128-bit key, shown as groups of five, e.g. 'K7PQ2-9WERT-...'. Printed once."""
    n = int.from_bytes(secrets.token_bytes(16), "big")   # 128 bits
    chars = ""
    for _ in range(26):                                  # 26 base32 chars hold 130 bits
        chars = _B32[n & 31] + chars
        n >>= 5
    return "-".join(chars[i:i + 5] for i in range(0, 26, 5))


def _norm_recovery(code: str) -> bytes:
    return "".join(ch for ch in code.upper() if ch in _B32).encode()


def fingerprint(pub: bytes) -> str:
    """A short word code both PCs show from the same public key, so the user can
    check they match before approving. It only confirms the key, it protects nothing."""
    h = hashlib.sha256(b"vault-fp" + pub).digest()
    words = "-".join(_WORDS[h[i] % len(_WORDS)] for i in range(3))
    return f"{words}-{int.from_bytes(h[3:5], 'big') % 1000:03d}"


# ---- the vault file ------------------------------------------------------

def _device_local(priv: X25519PrivateKey, password: str, device_secret: bytes) -> Dict:
    """The device's own private key, locked at rest by password + the device secret.
    This blob stays on the device; it never goes to Drive."""
    salt = os.urandom(16)
    key = HKDF(hashes.SHA256(), 32, None, b"vault-at-rest").derive(_argon(password.encode(), salt) + device_secret)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, _priv_bytes(priv), None)
    return {"salt": _b(salt), "nonce": _b(nonce), "ct": _b(ct)}


def _open_local(local: Dict, password: str, device_secret: bytes) -> X25519PrivateKey:
    key = HKDF(hashes.SHA256(), 32, None, b"vault-at-rest").derive(
        _argon(password.encode(), _ub(local["salt"])) + device_secret)
    raw = AESGCM(key).decrypt(_ub(local["nonce"]), _ub(local["ct"]), None)
    return X25519PrivateKey.from_private_bytes(raw)


def _recovery_priv(code: str, salt: bytes) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(_argon(_norm_recovery(code), salt))


def _reseal_all(file: Dict, master: bytes) -> None:
    """Seal the (new) master key to every member's and the recovery public key."""
    for m in file["members"]:
        m["sealed"] = seal_to(_ub(m["pub"]), master)
    file["recovery"]["sealed"] = seal_to(_ub(file["recovery"]["pub"]), master)


def new_vault(password: str, device_name: str) -> Tuple[Dict, Dict, bytes, str]:
    """Create a brand-new vault.

    Returns (file to sync, this device's local blob, this device's secret, recovery key).
    """
    master = os.urandom(32)
    dev = X25519PrivateKey.generate()
    device_secret = os.urandom(32)
    recovery = gen_recovery_key()
    rsalt = os.urandom(16)
    rpriv = _recovery_priv(recovery, rsalt)

    file = {"format": FORMAT,
            "members": [{"id": secrets.token_hex(8), "name": device_name, "pub": _b(_pub_bytes(dev.public_key()))}],
            "recovery": {"salt": _b(rsalt), "pub": _b(_pub_bytes(rpriv.public_key()))},
            "requests": [],
            "vault": _seal_vault(master, [])}
    _reseal_all(file, master)
    return file, _device_local(dev, password, device_secret), device_secret, recovery


# ---- unlocking -----------------------------------------------------------

def device_unlock(file: Dict, local: Dict, password: str, device_secret: bytes) -> bytes:
    """Open the vault with this device. Needs both the password and the device secret."""
    dev = _open_local(local, password, device_secret)     # raises if password/secret wrong
    mypub = _b(_pub_bytes(dev.public_key()))
    for m in file["members"]:
        if m["pub"] == mypub:
            return unseal(dev, m["sealed"])
    raise ValueError("This device isn't approved for this vault any more.")


def recovery_unlock(file: Dict, code: str) -> bytes:
    rpriv = _recovery_priv(code, _ub(file["recovery"]["salt"]))
    if _b(_pub_bytes(rpriv.public_key())) != file["recovery"]["pub"]:
        raise ValueError("That recovery key is wrong.")
    return unseal(rpriv, file["recovery"]["sealed"])


# ---- the logins inside ---------------------------------------------------

def _seal_vault(master: bytes, logins: List[Dict]) -> Dict[str, str]:
    nonce = os.urandom(12)
    ct = AESGCM(master).encrypt(nonce, json.dumps({"logins": logins}).encode(), None)
    return {"nonce": _b(nonce), "ct": _b(ct)}


def read_logins(file: Dict, master: bytes) -> List[Dict]:
    return json.loads(AESGCM(master).decrypt(_ub(file["vault"]["nonce"]), _ub(file["vault"]["ct"]), None))["logins"]


def write_logins(file: Dict, master: bytes, logins: List[Dict]) -> None:
    file["vault"] = _seal_vault(master, logins)


# ---- approving another device (public-key, confirmed by a short code) ----

def request_join(device_name: str) -> Tuple[Dict, Dict, bytes]:
    """On the new PC: make a key pair and a join request to drop in the vault.
    Returns (request, this device's local blob placeholder, device secret).
    The caller sets the password into the local blob once approved."""
    dev = X25519PrivateKey.generate()
    device_secret = os.urandom(32)
    request = {"req_id": secrets.token_hex(8), "name": device_name,
               "pub": _b(_pub_bytes(dev.public_key())), "_priv": _b(_priv_bytes(dev))}  # _priv kept on device only
    return request, {"_dev": dev}, device_secret


def approve_join(file: Dict, master: bytes, request: Dict) -> None:
    """On an already-unlocked PC, after the user has checked the fingerprint matches:
    add the new device as a member with the master key sealed to its public key."""
    pub = _ub(request["pub"])
    file["members"].append({"id": secrets.token_hex(8), "name": request["name"],
                            "pub": _b(pub), "sealed": seal_to(pub, master)})
    file["requests"] = [r for r in file.get("requests", []) if r.get("req_id") != request.get("req_id")]


def finish_join(file: Dict, request: Dict, password: str, device_secret: bytes) -> Tuple[bytes, Dict]:
    """Back on the new PC once it's been approved: read the master key and write this
    device's own at-rest blob. Returns (master, local blob to store)."""
    dev = X25519PrivateKey.from_private_bytes(_ub(request["_priv"]))
    mypub = _b(_pub_bytes(dev.public_key()))
    for m in file["members"]:
        if m["pub"] == mypub:
            master = unseal(dev, m["sealed"])
            return master, _device_local(dev, password, device_secret)
    raise ValueError("This device hasn't been approved yet.")


# ---- removing a device / changing the recovery key: rotate the master ----

def remove_device(file: Dict, master: bytes, device_id: str) -> bytes:
    """Drop a device AND rotate the master key, re-encrypting the vault so an old copy
    of the file plus the removed device can't read anything saved from now on.
    Returns the new master key. (Logins the removed device already saw should still be changed.)"""
    file["members"] = [m for m in file["members"] if m["id"] != device_id]
    return _rotate(file, master)


def new_recovery_key(file: Dict, master: bytes) -> str:
    """Retire the old recovery key for good and make a new one (rotates the master key)."""
    rsalt = os.urandom(16)
    recovery = gen_recovery_key()
    rpriv = _recovery_priv(recovery, rsalt)
    file["recovery"] = {"salt": _b(rsalt), "pub": _b(_pub_bytes(rpriv.public_key()))}
    _rotate(file, master)
    return recovery


def _rotate(file: Dict, old_master: bytes) -> bytes:
    new_master = os.urandom(32)
    write_logins(file, new_master, read_logins(file, old_master))   # re-encrypt the logins
    _reseal_all(file, new_master)                                   # re-seal to all public keys
    return new_master


# ---- merging two copies so a two-PC clash never loses logins -------------

def merge_logins(a: List[Dict], b: List[Dict]) -> List[Dict]:
    """Union by id; for an id in both, keep whichever was edited last. Honours tombstones."""
    out: Dict[str, Dict] = {}
    for item in list(a) + list(b):
        k = item.get("id")
        if k is None:
            continue
        if k not in out or item.get("updated_at", "") > out[k].get("updated_at", ""):
            out[k] = item
    return [v for v in out.values() if not v.get("deleted")]


# ---- the bytes on disk / in Drive ---------------------------------------

def dump(file: Dict) -> bytes:
    return json.dumps(file, separators=(",", ":")).encode()

def load(blob: bytes) -> Dict:
    return json.loads(blob.decode())
