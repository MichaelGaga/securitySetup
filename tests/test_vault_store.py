"""Two-PC tests for the vault store, covering the data-safety fixes: a new vault must not
overwrite an existing one, a join request survives the other PC saving, approve/rotate pull
first so they don't drop logins, the pending join is stored wrapped (not plain), and lock
forgets the session password. Each 'PC' is its own local key folder sharing one sync folder.
"""

import json
import os
import tempfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secaudit.vault import crypto, secret, store

PW = "whisper-granite-29"


def L(i, pw, t="2026-12-25T01:00:00.000000"):
    return {"id": i, "name": i, "username": "u@x.com", "password": pw, "updated_at": t}


def pc(work, name):
    """Switch to a given PC: its own local key folder, shared sync folder."""
    os.environ["SECAUDIT_VAULT_DIR"] = str(Path(work) / ("local-" + name))
    store._SESSION_PW = None


def fresh_work():
    work = tempfile.mkdtemp(prefix="vault-store-")
    sync = str(Path(work) / "drive")
    os.makedirs(sync, exist_ok=True)
    return work, sync


def test_new_vault_refuses_to_overwrite_an_existing_one():
    work, sync = fresh_work()
    pc(work, "A")
    store.create_vault(PW, "A-PC", sync)
    pc(work, "B")
    try:
        store.create_vault(PW, "B-PC", sync)
        assert False, "a second new vault overwrote the first"
    except ValueError:
        pass
    # A can still open its vault
    pc(work, "A")
    assert sorted(x["name"] for x in store.unlock(PW).logins()) == []


def test_join_request_survives_a_save_and_approves_without_losing_logins():
    work, sync = fresh_work()
    # PC A makes the vault and saves a login
    pc(work, "A")
    a = store.unlock(PW) if False else None
    store.create_vault(PW, "A-PC", sync)
    store._SESSION_PW = PW
    a = store.unlock(PW)
    a.save_logins([L("x", "p1")])

    # PC B asks to join
    pc(work, "B")
    fp_b = store.start_join(sync, "B-PC")
    assert store.is_joining()

    # the pending join is stored through secret.save (tagged), not left as loose JSON
    raw = (secret._dir() / "pending.enc").read_bytes()
    assert raw[:1] in (b"P", b"D", b"T"), "pending isn't stored the protected way"
    if secret.IS_WIN:
        assert b"sync_dir" not in raw, "pending join is readable at rest on Windows"

    # back on PC A (session still open): A saves again — must NOT wipe B's request
    pc(work, "A")
    store._SESSION_PW = PW
    a.save_logins([L("y", "p2")])

    # A sees B's request (pull reads the latest file), fingerprint matches
    reqs = store.pending_requests(a)
    assert [r["name"] for r in reqs] == ["B-PC"], f"A didn't see B's request: {reqs}"
    assert reqs[0]["fingerprint"] == fp_b
    code = store.approve(a, reqs[0]["req_id"])
    assert sorted(x["name"] for x in a.logins()) == ["x", "y"], "approve dropped a login"

    # PC B finishes with the vault code and reads both logins
    pc(work, "B")
    b = store.finish_join(PW, code)
    assert sorted(x["name"] for x in b.logins()) == ["x", "y"]
    assert not store.is_joining(), "pending wasn't cleared after finishing"

    # a wrong vault code is refused
    pc(work, "C")
    store.start_join(sync, "C-PC")
    try:
        store.finish_join(PW, "WRONG-CODE-0000"); assert False
    except ValueError:
        pass


def test_rotate_recovery_pulls_first_and_keeps_a_remote_save():
    work, sync = fresh_work()
    pc(work, "A")
    store.create_vault(PW, "A-PC", sync)
    store._SESSION_PW = PW
    a = store.unlock(PW)
    a.save_logins([L("x", "p1")])
    # a second save lands in the file directly (as another PC would), bypassing a's memory
    file = store._read_file(sync)
    crypto.write_logins(file, a.keys.master, crypto.merge_logins(crypto.read_logins(file, a.keys.master), [L("y", "p2")]))
    store._write_file(sync, file)
    # A rotates its recovery key; it must pull the 'y' save first, not drop it
    store.rotate_recovery(a)
    assert sorted(x["name"] for x in a.logins()) == ["x", "y"], "rotate dropped a remote save"


def test_lock_forgets_the_session_password():
    work, sync = fresh_work()
    pc(work, "A")
    store.create_vault(PW, "A-PC", sync)
    store.unlock(PW)
    assert store._SESSION_PW == PW
    store.lock()
    assert store._SESSION_PW is None


def test_merge_requests_unions_and_drops_approved():
    a = {"requests": [{"req_id": "1", "pub": "PA"}, {"req_id": "2", "pub": "PB"}]}
    b = {"requests": [{"req_id": "2", "pub": "PB"}, {"req_id": "3", "pub": "PC"}]}
    members = [{"pub": "PB"}]                      # device 2 already approved
    out = crypto.merge_requests(a, b, members)
    ids = sorted(r["req_id"] for r in out)
    assert ids == ["1", "3"], ids             # 2 dropped (now a member), 1 and 3 kept once each
