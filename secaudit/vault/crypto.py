"""The lock for Vault.

Nothing here touches a disk, a screen or Google Drive. It turns a vault's contents
into one scrambled blob and back, and only when the right keys are given.

How it works:
  - One random master key encrypts your logins (AES-256-GCM).
  - Every device has TWO key pairs: a sealing key (so the master key can be handed to
    it) and a signing key (so it can authorise changes). The file holds both PUBLIC
    keys; the PRIVATE halves live only on that device, locked at rest by your password
    mixed with that device's own secret.
  - The device list is SIGNED by a device, and each device remembers the list it last
    trusted. A file that is signed by an unknown device, or is older than the one it
    last saw, is refused. So someone who can only rewrite the Drive file can't make a
    new master key, seal it to your devices and take the vault over.
  - The recovery key is its own pair, rebuilt from the 128-bit key you print once.

Opening on a device needs BOTH your password and that device's secret. Google Drive
only ever holds the signed, sealed blob.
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
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption)

FORMAT = 3
ARGON_TIME, ARGON_MEM, ARGON_LANES = 3, 64 * 1024, 4


# ---- tiny helpers --------------------------------------------------------

def _b(x: bytes) -> str: return base64.b64encode(x).decode()
def _ub(s: str) -> bytes: return base64.b64decode(s.encode())
def _argon(pw: bytes, salt: bytes) -> bytes:
    return hash_secret_raw(pw, salt, ARGON_TIME, ARGON_MEM, ARGON_LANES, 32, Type.ID)
def _xpub(k: X25519PublicKey) -> bytes: return k.public_bytes(Encoding.Raw, PublicFormat.Raw)
def _xpriv(k: X25519PrivateKey) -> bytes: return k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
def _spub(k: Ed25519PublicKey) -> bytes: return k.public_bytes(Encoding.Raw, PublicFormat.Raw)
def _spriv(k: Ed25519PrivateKey) -> bytes: return k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


# ---- sealed box: encrypt a message to a sealing public key --------------

def seal_to(recipient_pub: bytes, msg: bytes) -> Dict[str, str]:
    eph = X25519PrivateKey.generate()
    eph_pub = _xpub(eph.public_key())
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_pub))
    key = HKDF(hashes.SHA256(), 32, None, b"vault-seal").derive(shared + eph_pub + recipient_pub)
    nonce = os.urandom(12)
    return {"eph": _b(eph_pub), "nonce": _b(nonce), "ct": _b(AESGCM(key).encrypt(nonce, msg, None))}


def unseal(recipient_priv: X25519PrivateKey, blob: Dict[str, str]) -> bytes:
    eph_pub = _ub(blob["eph"])
    recipient_pub = _xpub(recipient_priv.public_key())
    shared = recipient_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    key = HKDF(hashes.SHA256(), 32, None, b"vault-seal").derive(shared + eph_pub + recipient_pub)
    return AESGCM(key).decrypt(_ub(blob["nonce"]), _ub(blob["ct"]), None)


# ---- codes people see ----------------------------------------------------

_B32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _b32(n: int, chars: int) -> str:
    out = ""
    for _ in range(chars):
        out = _B32[n & 31] + out
        n >>= 5
    return out


def gen_recovery_key() -> str:
    s = _b32(int.from_bytes(secrets.token_bytes(16), "big"), 26)
    return "-".join(s[i:i + 5] for i in range(0, 26, 5))


def _norm(code: str) -> bytes:
    return "".join(ch for ch in code.upper() if ch in _B32).encode()


def fingerprint(pub: bytes, spub: bytes) -> str:
    """A code both PCs show from the new device's BOTH public keys (sealing and signing),
    so the user checks they match before approving. ~70 bits, so a swapped key can't be
    made to show the same code."""
    n = int.from_bytes(hashlib.sha256(b"vault-fp" + pub + spub).digest()[:9], "big")
    s = _b32(n, 14)
    return "-".join(s[i:i + 4] for i in range(0, 14, 4)).rstrip("-")


def vault_fingerprint(file: Dict) -> str:
    """A short code over the SIGNED device list and its signature. Shown on both the
    approving PC and the joining (or recovering) PC so the person confirms they're looking
    at the same vault before the new PC trusts it. This closes the first-trust gap: on
    join and recovery the file is accepted with verify(file, None), so a wholly forged
    but self-consistent file would otherwise pass. If a file was swapped, this code won't
    match the one on the PC that did the approving."""
    body = _canon(file) + _ub(file.get("roster_sig", {}).get("sig", "") or _b(b""))
    n = int.from_bytes(hashlib.sha256(b"vault-vfp" + body).digest()[:9], "big")
    s = _b32(n, 14)
    return "-".join(s[i:i + 4] for i in range(0, 14, 4)).rstrip("-")


# ---- a device's private keys, locked at rest on the device --------------

def _device_local(xpriv: X25519PrivateKey, spriv: Ed25519PrivateKey, password: str, device_secret: bytes) -> Dict:
    salt = os.urandom(16)
    key = HKDF(hashes.SHA256(), 32, None, b"vault-at-rest").derive(_argon(password.encode(), salt) + device_secret)
    nonce = os.urandom(12)
    payload = _xpriv(xpriv) + _spriv(spriv)
    return {"salt": _b(salt), "nonce": _b(nonce), "ct": _b(AESGCM(key).encrypt(nonce, payload, None))}


def _open_local(local: Dict, password: str, device_secret: bytes) -> Tuple[X25519PrivateKey, Ed25519PrivateKey]:
    key = HKDF(hashes.SHA256(), 32, None, b"vault-at-rest").derive(
        _argon(password.encode(), _ub(local["salt"])) + device_secret)
    raw = AESGCM(key).decrypt(_ub(local["nonce"]), _ub(local["ct"]), None)
    return X25519PrivateKey.from_private_bytes(raw[:32]), Ed25519PrivateKey.from_private_bytes(raw[32:64])


def _recovery_keys(code: str, salt: bytes) -> Tuple[X25519PrivateKey, Ed25519PrivateKey]:
    seed = _argon(_norm(code), salt)
    sseed = HKDF(hashes.SHA256(), 32, None, b"vault-recovery-sign").derive(seed)
    return X25519PrivateKey.from_private_bytes(seed), Ed25519PrivateKey.from_private_bytes(sseed)


# ---- the signed device list (roster) ------------------------------------

def _canon(file: Dict) -> bytes:
    """The parts that must not change without a trusted device's signature. Includes a
    commitment to the master key, so the key sealed to the devices can't be swapped out
    without breaking the signature."""
    members = sorted([[m["id"], m["name"], m["pub"], m["spub"]] for m in file["members"]])
    rec = [file["recovery"]["salt"], file["recovery"]["pub"], file["recovery"]["spub"]]
    return json.dumps([file["format"], file["gen"], file.get("mk_commit"), members, rec],
                      separators=(",", ":")).encode()


def _commit(master: bytes) -> str:
    return _b(hashlib.sha256(b"vault-mk" + master).digest())


def _check_master(file: Dict, master: bytes) -> None:
    """After unsealing, make sure the master key is the one the signed list commits to.
    Stops a swapped file that keeps the signature but re-seals a new master to the devices."""
    if not hmac.compare_digest(_commit(master), file.get("mk_commit", "")):
        raise ValueError("This vault's contents don't match its signed device list (tampered).")


def _sign_roster(file: Dict, signer_id: str, sign_priv: Ed25519PrivateKey) -> None:
    file["roster_sig"] = {"signer": signer_id, "sig": _b(sign_priv.sign(_canon(file)))}


def trust_from(file: Dict) -> Dict:
    """The trust a device stores locally after it accepts a file: who may sign, and how far
    the device list has advanced."""
    return {"members": {m["id"]: m["spub"] for m in file["members"]},
            "recovery": file["recovery"]["spub"], "gen": int(file["gen"])}


def verify(file: Dict, trusted: Optional[Dict]) -> None:
    """Refuse a file that a trusted device didn't sign, or that is older than the last one
    this device saw. `trusted` is None only when first establishing trust (join/recovery)."""
    sig = file.get("roster_sig")
    if not sig:
        raise ValueError("This vault file isn't signed.")
    if trusted is not None:
        allowed = dict(trusted.get("members", {}))
        allowed["recovery"] = trusted.get("recovery")
        spub = allowed.get(sig["signer"])
        if not spub:
            raise ValueError("This vault file was signed by a device you don't trust.")
        try:
            Ed25519PublicKey.from_public_bytes(_ub(spub)).verify(_ub(sig["sig"]), _canon(file))
        except InvalidSignature:
            raise ValueError("This vault file's signature doesn't check out.")
        if int(file["gen"]) < int(trusted.get("gen", 0)):
            raise ValueError("This is an older copy of the vault (possible rollback).")
    else:
        # bootstrapping: the signature must at least verify against a key named in the file itself
        infile = {m["id"]: m["spub"] for m in file["members"]}
        infile["recovery"] = file["recovery"]["spub"]
        spub = infile.get(sig["signer"])
        Ed25519PublicKey.from_public_bytes(_ub(spub)).verify(_ub(sig["sig"]), _canon(file))


def _reseal_all(file: Dict, master: bytes) -> None:
    for m in file["members"]:
        m["sealed"] = seal_to(_ub(m["pub"]), master)
    file["recovery"]["sealed"] = seal_to(_ub(file["recovery"]["pub"]), master)


# ---- building and opening ------------------------------------------------

def new_vault(password: str, device_name: str) -> Tuple[Dict, Dict, bytes, str]:
    """Create a brand-new vault.
    Returns (file to sync, this device's local blob, this device's secret, recovery key)."""
    master = os.urandom(32)
    xpriv, spriv = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    device_secret = os.urandom(32)
    recovery = gen_recovery_key()
    rsalt = os.urandom(16)
    rx, rs = _recovery_keys(recovery, rsalt)
    did = secrets.token_hex(8)

    file = {"format": FORMAT, "gen": 0,
            "members": [{"id": did, "name": device_name,
                         "pub": _b(_xpub(xpriv.public_key())), "spub": _b(_spub(spriv.public_key()))}],
            "recovery": {"salt": _b(rsalt), "pub": _b(_xpub(rx.public_key())), "spub": _b(_spub(rs.public_key()))},
            "requests": [], "vault": _seal_vault(master, [])}
    _reseal_all(file, master)
    file["mk_commit"] = _commit(master)
    _sign_roster(file, did, spriv)
    return file, _device_local(xpriv, spriv, password, device_secret), device_secret, recovery


class Keys:
    """What a device holds in memory while unlocked."""
    def __init__(self, master: bytes, my_id: str, xpriv: X25519PrivateKey, spriv: Ed25519PrivateKey):
        self.master, self.my_id, self.xpriv, self.spriv = master, my_id, xpriv, spriv


def device_unlock(file: Dict, local: Dict, password: str, device_secret: bytes,
                  trusted: Optional[Dict] = None) -> Keys:
    """Open the vault with this device. Needs both the password and the device secret.
    Pass the device's stored `trusted` so a tampered file is refused."""
    xpriv, spriv = _open_local(local, password, device_secret)   # raises if password/secret wrong
    mypub = _b(_xpub(xpriv.public_key()))
    for m in file["members"]:
        if m["pub"] == mypub:
            verify(file, trusted)
            master = unseal(xpriv, m["sealed"])
            _check_master(file, master)
            return Keys(master, m["id"], xpriv, spriv)
    raise ValueError("This device isn't approved for this vault any more.")


def recovery_unlock(file: Dict, code: str) -> Tuple[bytes, Ed25519PrivateKey]:
    rx, rs = _recovery_keys(code, _ub(file["recovery"]["salt"]))
    if _b(_xpub(rx.public_key())) != file["recovery"]["pub"]:
        raise ValueError("That recovery key is wrong.")
    verify(file, None)                     # recovery is a trust root the user physically holds
    master = unseal(rx, file["recovery"]["sealed"])
    _check_master(file, master)
    return master, rs


# ---- the logins inside ---------------------------------------------------

def _seal_vault(master: bytes, logins: List[Dict]) -> Dict[str, str]:
    nonce = os.urandom(12)
    return {"nonce": _b(nonce), "ct": _b(AESGCM(master).encrypt(nonce, json.dumps({"logins": logins}).encode(), None))}

def read_logins(file: Dict, master: bytes) -> List[Dict]:
    return json.loads(AESGCM(master).decrypt(_ub(file["vault"]["nonce"]), _ub(file["vault"]["ct"]), None))["logins"]

def write_logins(file: Dict, master: bytes, logins: List[Dict]) -> None:
    file["vault"] = _seal_vault(master, logins)

def visible(logins: List[Dict]) -> List[Dict]:
    return [x for x in logins if not x.get("deleted")]


# ---- approving another device -------------------------------------------

def request_join(device_name: str) -> Tuple[Dict, bytes, bytes, bytes]:
    """On the new PC: make both key pairs and a Drive-safe request.
    Returns (request, sealing-private, signing-private, device-secret). The privates
    never go in the request, so they can't reach Drive."""
    xpriv, spriv = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    request = {"req_id": secrets.token_hex(8), "name": device_name,
               "pub": _b(_xpub(xpriv.public_key())), "spub": _b(_spub(spriv.public_key()))}
    return request, _xpriv(xpriv), _spriv(spriv), os.urandom(32)


def approve_join(file: Dict, keys: Keys, request: Dict) -> None:
    """On an already-unlocked PC, after the user has checked the fingerprint matches."""
    file["members"].append({"id": secrets.token_hex(8), "name": request["name"],
                            "pub": request["pub"], "spub": request["spub"],
                            "sealed": seal_to(_ub(request["pub"]), keys.master)})
    file["requests"] = [r for r in file.get("requests", []) if r.get("req_id") != request.get("req_id")]
    file["gen"] = int(file["gen"]) + 1
    _sign_roster(file, keys.my_id, keys.spriv)


def finish_join(file: Dict, x_priv: bytes, s_priv: bytes, password: str, device_secret: bytes) -> Tuple[Keys, Dict]:
    """On the new PC once approved. Returns (Keys, local blob to store)."""
    xpriv = X25519PrivateKey.from_private_bytes(x_priv)
    spriv = Ed25519PrivateKey.from_private_bytes(s_priv)
    mypub = _b(_xpub(xpriv.public_key()))
    for m in file["members"]:
        if m["pub"] == mypub:
            verify(file, None)             # trust is bootstrapped from the human-confirmed approval
            master = unseal(xpriv, m["sealed"])
            _check_master(file, master)
            keys = Keys(master, m["id"], xpriv, spriv)
            return keys, _device_local(xpriv, spriv, password, device_secret)
    raise ValueError("This device hasn't been approved yet.")


def recover_enroll(file: Dict, code: str, device_name: str, password: str,
                   device_secret: bytes) -> Tuple[Keys, Dict]:
    """All devices lost: open with the recovery key and set THIS PC up as a fresh device.
    The recovery key signs the new roster (it's a trust root the person physically holds).
    Returns (Keys, local blob to store). Caller should first show the device list from the
    file and have the person confirm they recognise it (see store.recovery_preview)."""
    master, rs = recovery_unlock(file, code)
    xpriv, spriv = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    did = secrets.token_hex(8)
    file["members"].append({"id": did, "name": device_name,
                            "pub": _b(_xpub(xpriv.public_key())), "spub": _b(_spub(spriv.public_key())),
                            "sealed": seal_to(_xpub(xpriv.public_key()), master)})
    file["gen"] = int(file["gen"]) + 1
    _sign_roster(file, "recovery", rs)
    return Keys(master, did, xpriv, spriv), _device_local(xpriv, spriv, password, device_secret)


def remove_device(file: Dict, keys: Keys, device_id: str) -> None:
    """Drop a device AND rotate the master key, re-encrypting so an old copy plus the
    removed device can't read later saves."""
    file["members"] = [m for m in file["members"] if m["id"] != device_id]
    _rotate(file, keys)


def new_recovery_key(file: Dict, keys: Keys) -> str:
    rsalt = os.urandom(16)
    recovery = gen_recovery_key()
    rx, rs = _recovery_keys(recovery, rsalt)
    file["recovery"] = {"salt": _b(rsalt), "pub": _b(_xpub(rx.public_key())), "spub": _b(_spub(rs.public_key()))}
    _rotate(file, keys)
    return recovery


def _rotate(file: Dict, keys: Keys) -> None:
    new_master = os.urandom(32)
    write_logins(file, new_master, read_logins(file, keys.master))
    file["gen"] = int(file["gen"]) + 1
    _reseal_all(file, new_master)
    file["mk_commit"] = _commit(new_master)
    keys.master = new_master
    _sign_roster(file, keys.my_id, keys.spriv)


# ---- merging two copies --------------------------------------------------

def merge_logins(a: List[Dict], b: List[Dict]) -> List[Dict]:
    out: Dict[str, Dict] = {}
    for item in list(a) + list(b):
        k = item.get("id")
        if k is None:
            continue
        if k not in out or item.get("updated_at", "") > out[k].get("updated_at", ""):
            out[k] = item
    return list(out.values())


def merge_requests(file_a: Dict, file_b: Dict, members: List[Dict]) -> List[Dict]:
    """Keep join requests from BOTH copies (so a request posted on one PC isn't wiped when
    the other PC saves), dropping any whose device is already a member (already approved)."""
    member_pubs = {m["pub"] for m in members}
    seen, out = set(), []
    for f in (file_a, file_b):
        for r in (f.get("requests") or []):
            rid = r.get("req_id")
            if rid in seen or r.get("pub") in member_pubs:
                continue
            seen.add(rid)
            out.append(r)
    return out


def reconcile(current_file: Dict, keys: Keys, remote_file: Dict, remote_master: bytes,
              trusted: Optional[Dict]) -> Dict:
    """Combine my copy with a remote copy, losing no logins and keeping the newer, TRUSTED
    rotation. The remote is only preferred if it verifies against trust. Returns the file to
    write; keys.master is updated if the remote's rotation wins."""
    verify(remote_file, trusted)
    merged = merge_logins(read_logins(current_file, keys.master),     # read both before any change
                          read_logins(remote_file, remote_master))
    if int(remote_file.get("gen", 0)) > int(current_file.get("gen", 0)):
        base, master = remote_file, remote_master                     # remote rotated: its list wins
        keys.master = remote_master
    else:
        base, master = current_file, keys.master
    out = json.loads(json.dumps(base))
    write_logins(out, master, merged)
    out["requests"] = merge_requests(current_file, remote_file, out["members"])
    return out


# ---- the bytes on disk / in Drive ---------------------------------------

def dump(file: Dict) -> bytes:
    return json.dumps(file, separators=(",", ":")).encode()

def load(blob: bytes) -> Dict:
    return json.loads(blob.decode())
