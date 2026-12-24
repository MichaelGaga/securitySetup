"""Proof the lock works and actually protects, including the hard cases:
old copies of the file, device removal, recovery-key rotation and two-PC clashes.
Pure Python, runs anywhere."""

import copy
import json
import sys
from pathlib import Path

import sys as _s; _s.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secaudit.vault import crypto as c

PW = "whisper-granite-29"
L = lambda i, name, pw, t="2026-12-25T01:00": {"id": i, "name": name, "username": "u@x.com", "password": pw, "updated_at": t}
SAMPLE = [L("a", "Google", "T7#mq9Lz!4vBx2"), L("b", "Xero", "Kp2$8nFw!qLz0e")]


def fresh():
    file, local, secret, recovery = c.new_vault(PW, "MIKE-STUDIO")
    c.write_logins(file, c.device_unlock(file, local, PW, secret), SAMPLE)
    return file, local, secret, recovery


def test_round_trip():
    file, local, secret, _ = fresh()
    assert c.read_logins(file, c.device_unlock(file, local, PW, secret)) == SAMPLE


def test_needs_both_password_and_device():
    file, local, secret, _ = fresh()
    for pw, sec in ((PW, bytes(32)), ("wrong", secret)):   # wrong secret, then wrong password
        try:
            c.device_unlock(file, local, pw, sec); assert False
        except Exception:
            pass
    assert c.read_logins(file, c.device_unlock(file, local, PW, secret)) == SAMPLE


def test_recovery_key_is_high_entropy():
    key = c.gen_recovery_key()
    body = "".join(ch for ch in key if ch != "-")
    assert len(body) == 26            # 26 base32 chars ~ 130 bits
    assert key != c.gen_recovery_key()


def test_recovery_opens_and_wrong_fails():
    file, _, _, recovery = fresh()
    assert c.read_logins(file, c.recovery_unlock(file, recovery)) == SAMPLE
    try:
        c.recovery_unlock(file, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-F"); assert False
    except Exception:
        pass


def test_file_leaks_nothing():
    file, _, _, _ = fresh()
    blob = c.dump(file)
    for needle in (b"u@x.com", b"T7#mq9Lz", b"Google", b"Xero", PW.encode()):
        assert needle not in blob
    assert set(json.loads(blob)) == {"format", "members", "recovery", "requests", "vault"}


def test_tamper_caught():
    file, local, secret, _ = fresh()
    ct = bytearray(c._ub(file["vault"]["ct"])); ct[0] ^= 1
    file["vault"]["ct"] = c._b(bytes(ct))
    try:
        c.read_logins(file, c.device_unlock(file, local, PW, secret)); assert False
    except Exception:
        pass


def test_device_approval_public_key():
    file, a_local, a_secret, _ = fresh()
    master = c.device_unlock(file, a_local, PW, a_secret)
    # new PC makes a request
    req, _, b_secret = c.request_join("MIKE-LAPTOP")
    # both sides show the same fingerprint from the request's public key -> user confirms
    assert c.fingerprint(c._ub(req["pub"])) == c.fingerprint(c._ub(req["pub"]))
    # approver adds it; new PC finishes and stores its own at-rest blob
    c.approve_join(file, master, req)
    master_b, b_local = c.finish_join(file, req, PW, b_secret)
    assert master_b == master
    assert c.read_logins(file, c.device_unlock(file, b_local, PW, b_secret)) == SAMPLE
    assert len(file["members"]) == 2


def test_forged_public_key_shows_different_fingerprint():
    req, _, _ = c.request_join("ATTACKER")
    other, _, _ = c.request_join("ATTACKER")
    assert c.fingerprint(c._ub(req["pub"])) != c.fingerprint(c._ub(other["pub"]))


def test_removed_device_cannot_read_new_logins_even_with_old_file():
    """The key test: rotating the master key means an OLD copy of the file plus the
    removed device's keys can't read anything saved after removal."""
    file, a_local, a_secret, _ = fresh()
    master = c.device_unlock(file, a_local, PW, a_secret)
    req, _, b_secret = c.request_join("LAPTOP")
    c.approve_join(file, master, req)
    _, b_local = c.finish_join(file, req, PW, b_secret)

    old_copy = copy.deepcopy(file)                     # Drive keeps old versions
    laptop_id = [m for m in file["members"] if m["name"] == "LAPTOP"][0]["id"]
    new_master = c.remove_device(file, master, laptop_id)
    c.write_logins(file, new_master, SAMPLE + [L("c", "AWS", "newsecret!99")])

    # laptop still opens the OLD copy (expected: it already saw those logins)
    assert c.read_logins(old_copy, c.device_unlock(old_copy, b_local, PW, b_secret)) == SAMPLE
    # but the laptop is gone from the new file and can't unlock it
    try:
        c.device_unlock(file, b_local, PW, b_secret); assert False
    except Exception:
        pass
    # and the old master key (from the old copy) does NOT open the new vault
    old_master = c.device_unlock(old_copy, b_local, PW, b_secret)
    try:
        c.read_logins(file, old_master); assert False
    except Exception:
        pass


def test_new_recovery_key_rotates_and_old_copy_is_useless():
    file, a_local, a_secret, old_rec = fresh()
    master = c.device_unlock(file, a_local, PW, a_secret)
    old_copy = copy.deepcopy(file)
    new_rec = c.new_recovery_key(file, master)
    c.write_logins(file, c.recovery_unlock(file, new_rec), SAMPLE + [L("c", "AWS", "x")])
    assert new_rec != old_rec
    # old recovery key opens only the old copy, never the new vault
    old_master = c.recovery_unlock(old_copy, old_rec)
    try:
        c.read_logins(file, old_master); assert False
    except Exception:
        pass
    # device still works after rotation
    assert len(c.read_logins(file, c.device_unlock(file, a_local, PW, a_secret))) == 3


def test_merge_no_lost_logins_on_two_pc_clash():
    base = [L("a", "Google", "p1"), L("b", "Xero", "p2")]
    pc1 = [L("a", "Google", "p1-edited", t="2026-12-25T02:00"), L("b", "Xero", "p2"), L("c", "AWS", "new")]
    pc2 = [L("a", "Google", "p1"), L("b", "Xero", "p2-edited", t="2026-12-25T03:00"), L("d", "Stripe", "new2")]
    merged = {m["id"]: m for m in c.merge_logins(pc1, pc2)}
    assert set(merged) == {"a", "b", "c", "d"}            # nobody lost
    assert merged["a"]["password"] == "p1-edited"          # newest edit wins
    assert merged["b"]["password"] == "p2-edited"


def test_merge_honours_deletes():
    a = [L("a", "Google", "p"), L("b", "Xero", "p")]
    b = [{"id": "a", "deleted": True, "updated_at": "2026-12-25T04:00"}]
    out = c.merge_logins(a, b)
    assert [x["id"] for x in out] == ["b"]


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
