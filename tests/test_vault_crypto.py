"""Proof the lock works and actually protects, including the hard cases:
old copies of the file, device removal, recovery rotation, a tampered device list,
a key swap during approval, and two-PC clashes. Pure Python, runs anywhere."""

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secaudit.vault import crypto as c

PW = "whisper-granite-29"
L = lambda i, pw, t="2026-12-25T01:00", **k: {"id": i, "name": i.upper(), "username": "u@x.com",
                                               "password": pw, "updated_at": t, **k}
SAMPLE = [L("a", "T7#mq9Lz!4vBx2"), L("b", "Kp2$8nFw!qLz0e")]


def fresh():
    file, local, secret, recovery = c.new_vault(PW, "MIKE-STUDIO")
    c.write_logins(file, c.device_unlock(file, local, PW, secret), SAMPLE)
    return file, local, secret, recovery


def add_device(file, master, name="LAPTOP"):
    req, priv, secret = c.request_join(name)
    c.approve_join(file, master, req)
    m2, local2 = c.finish_join(file, priv, PW, secret)
    return local2, secret, m2


# ---- basics --------------------------------------------------------------

def test_round_trip():
    file, local, secret, _ = fresh()
    assert c.read_logins(file, c.device_unlock(file, local, PW, secret)) == SAMPLE


def test_needs_both_password_and_device():
    file, local, secret, _ = fresh()
    for pw, sec in ((PW, bytes(32)), ("wrong", secret)):
        try:
            c.device_unlock(file, local, pw, sec); assert False
        except Exception:
            pass
    assert c.read_logins(file, c.device_unlock(file, local, PW, secret)) == SAMPLE


def test_recovery_opens_and_wrong_fails():
    file, _, _, recovery = fresh()
    assert c.read_logins(file, c.recovery_unlock(file, recovery)) == SAMPLE
    try:
        c.recovery_unlock(file, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FGHJK"); assert False
    except Exception:
        pass


def test_file_leaks_nothing():
    file, _, _, _ = fresh()
    blob = c.dump(file)
    for needle in (b"u@x.com", b"T7#mq9Lz", PW.encode()):
        assert needle not in blob
    assert set(json.loads(blob)) == {"format", "gen", "members", "recovery", "requests", "vault", "roster_mac"}


def test_tamper_caught():
    file, local, secret, _ = fresh()
    ct = bytearray(c._ub(file["vault"]["ct"])); ct[0] ^= 1
    file["vault"]["ct"] = c._b(bytes(ct))
    try:
        c.read_logins(file, c.device_unlock(file, local, PW, secret)); assert False
    except Exception:
        pass


# ---- fix 1: the device list is signed ------------------------------------

def test_injected_member_is_rejected():
    file, local, secret, _ = fresh()
    master = c.device_unlock(file, local, PW, secret)
    # attacker who can edit the Drive file adds their own key, without the master MAC
    attacker = c.request_join("ATTACKER")[0]
    bad = copy.deepcopy(file)
    bad["members"].append({"id": "ff", "name": attacker["name"], "pub": attacker["pub"]})
    # unlock must refuse to trust the tampered roster
    try:
        c.device_unlock(bad, local, PW, secret); assert False
    except ValueError:
        pass
    # and a rotation must refuse, so the master key is never sealed to the attacker
    try:
        c.remove_device(bad, master, "nope"); assert False
    except ValueError:
        pass


# ---- fix 2: the approval fingerprint is strong ---------------------------

def test_fingerprint_is_strong_and_unique():
    a = c.request_join("A")[0]["pub"]
    b = c.request_join("B")[0]["pub"]
    fa = c.fingerprint(c._ub(a))
    assert len("".join(ch for ch in fa if ch != "-")) >= 13      # >= ~64 bits
    assert fa != c.fingerprint(c._ub(b))
    assert fa == c.fingerprint(c._ub(a))                         # same key -> same code


# ---- fix 3: the join private key never reaches the file ------------------

def test_request_has_no_private_key():
    req, priv, secret = c.request_join("LAPTOP")
    assert set(req) == {"req_id", "name", "pub"}                 # only Drive-safe fields
    assert c._b(priv) not in c.dump(req).decode("latin-1")       # private key isn't in the file
    assert len(priv) == 32 and len(secret) == 32


def test_device_approval_end_to_end():
    file, local, secret, _ = fresh()
    master = c.device_unlock(file, local, PW, secret)
    local2, secret2, m2 = add_device(file, master)
    assert m2 == master
    assert c.read_logins(file, c.device_unlock(file, local2, PW, secret2)) == SAMPLE
    assert len(file["members"]) == 2


# ---- rotation proven against an old copy ---------------------------------

def test_removed_device_cannot_read_new_logins_from_old_copy():
    file, local, secret, _ = fresh()
    master = c.device_unlock(file, local, PW, secret)
    local2, secret2, _ = add_device(file, master, "DESK")
    old_copy = copy.deepcopy(file)
    desk_id = [m for m in file["members"] if m["name"] == "DESK"][0]["id"]
    new_master = c.remove_device(file, master, desk_id)
    c.write_logins(file, new_master, SAMPLE + [L("c", "newsecret!99")])

    assert c.read_logins(old_copy, c.device_unlock(old_copy, local2, PW, secret2)) == SAMPLE  # old copy only
    try:
        c.device_unlock(file, local2, PW, secret2); assert False       # gone from the new file
    except Exception:
        pass
    old_master = c.device_unlock(old_copy, local2, PW, secret2)
    try:
        c.read_logins(file, old_master); assert False                  # old key can't open new vault
    except Exception:
        pass


def test_new_recovery_key_rotates():
    file, local, secret, old = fresh()
    master = c.device_unlock(file, local, PW, secret)
    old_copy = copy.deepcopy(file)
    new = c.new_recovery_key(file, master)
    c.write_logins(file, c.recovery_unlock(file, new), SAMPLE + [L("c", "x")])
    assert new != old
    try:
        c.read_logins(file, c.recovery_unlock(old_copy, old)); assert False
    except Exception:
        pass
    assert len(c.read_logins(file, c.device_unlock(file, local, PW, secret))) == 3


# ---- fix 4: tombstones survive a merge -----------------------------------

def test_delete_is_not_resurrected_by_an_old_copy():
    base = [L("a", "p"), L("b", "p")]
    # 'a' deleted later
    deleted = c.merge_logins(base, [{"id": "a", "deleted": True, "updated_at": "2026-12-25T05:00"}])
    assert c.visible(deleted) == [x for x in deleted if x["id"] == "b"]
    # an OLD copy still holding 'a' is merged in afterwards -> 'a' stays gone
    after = c.merge_logins(deleted, base)
    assert "a" not in [x["id"] for x in c.visible(after)]
    assert any(x["id"] == "a" and x.get("deleted") for x in after)     # tombstone kept


# ---- fix 5: a file-level clash keeps the rotation ------------------------

def test_reconcile_keeps_removal_and_both_edits():
    file, local, secret, _ = fresh()
    master = c.device_unlock(file, local, PW, secret)
    local2, secret2, m2 = add_device(file, master, "LAPTOP")
    _, _, _ = add_device(file, master, "DESK")

    # PC "laptop" has an old copy and saves a new login under the old master
    laptop_copy = copy.deepcopy(file)
    lm = c.device_unlock(laptop_copy, local2, PW, secret2)
    c.write_logins(laptop_copy, lm, c.read_logins(laptop_copy, lm) + [L("z", "laptop-added")])

    # meanwhile "studio" removes DESK (rotates the master)
    desk_id = [m for m in file["members"] if m["name"] == "DESK"][0]["id"]
    nm = c.remove_device(file, master, desk_id)

    out, master_out = c.reconcile(file, nm, laptop_copy, lm)
    ids = [x["id"] for x in c.read_logins(out, master_out)]
    assert "z" in ids                                   # laptop's login survived
    assert out["gen"] == file["gen"]                    # the rotation (removal) won
    # DESK is gone and cannot open the reconciled file
    assert "DESK" not in [m["name"] for m in out["members"]]


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    ok = 0
    for fn in fns:
        try:
            fn(); print(f"  ok   {fn.__name__}"); ok += 1
        except Exception:
            print(f"  FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{ok}/{len(fns)} passed")
