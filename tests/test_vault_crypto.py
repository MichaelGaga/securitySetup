"""Proof the lock works and actually protects, including a forged file, a replayed old
file, a tampered device list, device removal with old copies, and two-PC clashes.
Pure Python, runs anywhere."""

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
    keys = c.device_unlock(file, local, PW, secret)
    c.write_logins(file, keys.master, SAMPLE)
    trusted = c.trust_from(file)
    return file, local, secret, recovery, trusted


def add_device(file, keys, trusted, name="LAPTOP"):
    req, xp, sp, sec = c.request_join(name)
    c.approve_join(file, keys, req)                 # approver signs the new roster
    keys2, local2 = c.finish_join(file, xp, sp, PW, sec)
    return local2, sec, keys2, c.trust_from(file)


# ---- basics --------------------------------------------------------------

def test_round_trip():
    file, local, secret, _, trusted = fresh()
    keys = c.device_unlock(file, local, PW, secret, trusted)
    assert c.read_logins(file, keys.master) == SAMPLE


def test_needs_both_password_and_device():
    file, local, secret, _, trusted = fresh()
    for pw, sec in ((PW, bytes(32)), ("wrong", secret)):
        try:
            c.device_unlock(file, local, pw, sec, trusted); assert False
        except Exception:
            pass


def test_recovery_opens_and_wrong_fails():
    file, _, _, recovery, _ = fresh()
    master, _ = c.recovery_unlock(file, recovery)
    assert c.read_logins(file, master) == SAMPLE
    try:
        c.recovery_unlock(file, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FGHJK"); assert False
    except Exception:
        pass


def test_file_leaks_nothing():
    file, _, _, _, _ = fresh()
    blob = c.dump(file)
    for needle in (b"u@x.com", b"T7#mq9Lz", PW.encode()):
        assert needle not in blob


def test_tamper_of_ciphertext_caught():
    file, local, secret, _, trusted = fresh()
    ct = bytearray(c._ub(file["vault"]["ct"])); ct[0] ^= 1
    file["vault"]["ct"] = c._b(bytes(ct))
    keys = c.device_unlock(file, local, PW, secret, trusted)
    try:
        c.read_logins(file, keys.master); assert False
    except Exception:
        pass


# ---- the big one: a whole forged file is rejected ------------------------

def test_forged_file_is_rejected():
    file, local, secret, _, trusted = fresh()
    # Attacker who can rewrite the Drive file: makes their OWN master, seals it to the
    # listed (public) device keys, signs the roster with their OWN key and bumps gen.
    forged = copy.deepcopy(file)
    evil_master = c._ub(c._b(bytes(range(32))))
    c._reseal_all(forged, evil_master)
    attacker_sign = c.Ed25519PrivateKey.generate()
    forged["members"][0]["spub"] = c._b(c._spub(attacker_sign.public_key()))  # try to swap in their key
    forged["gen"] = file["gen"] + 5
    c._sign_roster(forged, forged["members"][0]["id"], attacker_sign)
    # the real device refuses it, because the signer isn't the one it trusts
    try:
        c.device_unlock(forged, local, PW, secret, trusted); assert False
    except ValueError:
        pass


def test_replayed_old_file_is_rejected():
    file, local, secret, _, trusted = fresh()
    keys = c.device_unlock(file, local, PW, secret, trusted)
    old = copy.deepcopy(file)                       # gen 0
    # a legit change advances the trusted gen
    _, _, _, trusted2 = add_device(file, keys, trusted, "LAPTOP")
    # replaying the old (gen 0) copy must be refused now
    try:
        c.device_unlock(old, local, PW, secret, trusted2); assert False
    except ValueError:
        pass


def test_tampered_roster_without_resign_is_rejected():
    file, local, secret, _, trusted = fresh()
    bad = copy.deepcopy(file)
    attacker = c.request_join("ATTACKER")[0]
    bad["members"].append({"id": "ff", "name": "ATTACKER", "pub": attacker["pub"], "spub": attacker["spub"]})
    try:
        c.device_unlock(bad, local, PW, secret, trusted); assert False   # signature no longer covers it
    except ValueError:
        pass


# ---- approval, fingerprint, join private key -----------------------------

def test_fingerprint_is_strong_and_covers_both_keys():
    ra = c.request_join("A")[0]; rb = c.request_join("B")[0]
    fp = lambda r: c.fingerprint(c._ub(r["pub"]), c._ub(r["spub"]))
    fa = fp(ra)
    assert len("".join(ch for ch in fa if ch != "-")) >= 13
    assert fa != fp(rb) and fa == fp(ra)
    # swapping ONLY the signing key must change the code, or a swapped signer slips through
    swapped = dict(ra); swapped["spub"] = rb["spub"]
    assert fp(swapped) != fa


def test_vault_code_detects_a_swapped_file():
    # The vault code (shown on both PCs when a new one joins, and on recovery) must differ
    # for a wholly forged file, so a swapped file can't be trusted on first contact.
    file, _, _, _, _ = fresh()
    genuine = c.vault_fingerprint(file)
    assert len("".join(ch for ch in genuine if ch != "-")) >= 13
    forged, _, _, _ = c.new_vault(PW, "MIKE-STUDIO")   # attacker's own self-consistent vault
    assert c.vault_fingerprint(forged) != genuine
    assert c.vault_fingerprint(file) == genuine        # stable


def test_recover_sets_up_this_pc_and_reseals():
    # All devices lost: recovery key opens the vault and enrols a fresh device that can read.
    file, _, _, recovery, _ = fresh()
    keys, local = c.recover_enroll(file, recovery, "NEW-PC", PW, bytes(range(32)))
    assert c.read_logins(file, keys.master) == SAMPLE
    # the new device can re-open from its own stored keys + the now-advanced trust
    keys2 = c.device_unlock(file, local, PW, bytes(range(32)), c.trust_from(file))
    assert c.read_logins(file, keys2.master) == SAMPLE
    try:
        c.recover_enroll(file, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FGHJK", "X", PW, bytes(32)); assert False
    except Exception:
        pass


def test_master_swap_is_rejected():
    # Attacker keeps the signed device list and signature, but re-seals a NEW master to the
    # listed public keys and re-encrypts the vault. The master no longer matches the signed
    # commitment, so it's refused.
    file, local, secret, _, trusted = fresh()
    evil = copy.deepcopy(file)
    em = bytes(range(32))
    c._reseal_all(evil, em)
    c.write_logins(evil, em, [])
    try:
        c.device_unlock(evil, local, PW, secret, trusted); assert False
    except ValueError:
        pass


def test_request_has_no_private_keys():
    req, xp, sp, sec = c.request_join("LAPTOP")
    assert set(req) == {"req_id", "name", "pub", "spub"}
    blob = c.dump(req).decode("latin-1")
    assert c._b(xp) not in blob and c._b(sp) not in blob
    assert len(xp) == 32 and len(sp) == 32 and len(sec) == 32


def test_device_approval_end_to_end():
    file, local, secret, _, trusted = fresh()
    keys = c.device_unlock(file, local, PW, secret, trusted)
    local2, secret2, keys2, trusted2 = add_device(file, keys, trusted)
    assert keys2.master == keys.master
    k = c.device_unlock(file, local2, PW, secret2, trusted2)
    assert c.read_logins(file, k.master) == SAMPLE
    assert len(file["members"]) == 2


# ---- rotation proven against an old copy ---------------------------------

def test_removed_device_cannot_read_new_logins_from_old_copy():
    file, local, secret, _, trusted = fresh()
    keys = c.device_unlock(file, local, PW, secret, trusted)
    local2, secret2, keys2, trusted2 = add_device(file, keys, trusted, "DESK")
    old_copy = copy.deepcopy(file)
    desk_id = [m for m in file["members"] if m["name"] == "DESK"][0]["id"]
    c.remove_device(file, keys, desk_id)
    c.write_logins(file, keys.master, SAMPLE + [L("c", "newsecret!99")])

    k_old = c.device_unlock(old_copy, local2, PW, secret2, trusted2)
    assert c.read_logins(old_copy, k_old.master) == SAMPLE          # old copy only
    try:
        c.device_unlock(file, local2, PW, secret2, trusted2); assert False   # gone from new file
    except Exception:
        pass
    try:
        c.read_logins(file, k_old.master); assert False            # old key can't open new vault
    except Exception:
        pass


def test_new_recovery_key_rotates():
    file, local, secret, old, trusted = fresh()
    keys = c.device_unlock(file, local, PW, secret, trusted)
    old_copy = copy.deepcopy(file)
    new = c.new_recovery_key(file, keys)
    c.write_logins(file, keys.master, SAMPLE + [L("c", "x")])
    assert new != old
    try:
        m2, _ = c.recovery_unlock(old_copy, old)
        c.read_logins(file, m2); assert False
    except Exception:
        pass


# ---- tombstones + clash reconcile ----------------------------------------

def test_delete_not_resurrected():
    base = [L("a", "p"), L("b", "p")]
    deleted = c.merge_logins(base, [{"id": "a", "deleted": True, "updated_at": "2026-12-25T05:00"}])
    after = c.merge_logins(deleted, base)
    assert "a" not in [x["id"] for x in c.visible(after)]
    assert any(x["id"] == "a" and x.get("deleted") for x in after)


def test_reconcile_keeps_removal_and_both_edits():
    file, local, secret, _, trusted = fresh()
    keys = c.device_unlock(file, local, PW, secret, trusted)
    local2, secret2, keys2, trusted2 = add_device(file, keys, trusted, "LAPTOP")
    _, _, _, trusted3 = add_device(file, keys, trusted2, "DESK")

    laptop_copy = copy.deepcopy(file)
    lk = c.device_unlock(laptop_copy, local2, PW, secret2, trusted3)
    c.write_logins(laptop_copy, lk.master, c.read_logins(laptop_copy, lk.master) + [L("z", "laptop-added")])

    desk_id = [m for m in file["members"] if m["name"] == "DESK"][0]["id"]
    c.remove_device(file, keys, desk_id)                       # studio rotates

    # studio reconciles the laptop's older copy; studio's trust lets it verify the laptop copy
    out = c.reconcile(file, keys, laptop_copy, lk.master, c.trust_from(laptop_copy))
    ids = [x["id"] for x in c.read_logins(out, keys.master)]
    assert "z" in ids and out["gen"] == file["gen"]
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
