"""`python -m secaudit.vault.selftest`: proves the vault's storage on the PC it runs on.

Creates a real vault in a temp folder, stores this PC's secret the way it ships (the
security chip or Windows' protection on Windows), writes and reads the file back from
disk, unlocks it again as if the app had restarted, and checks a device removal rotates
the key. Prints VAULT SELFTEST OK and exits 0 on success. Never touches your real vault.
"""

import json
import os
import sys
import tempfile
import traceback


def main() -> int:
    lines = []
    try:
        work = tempfile.mkdtemp(prefix="vault-selftest-")
        os.environ["SECAUDIT_VAULT_DIR"] = os.path.join(work, "local")
        sync = os.path.join(work, "drive")
        os.makedirs(sync, exist_ok=True)

        from . import crypto, secret, store

        kind, detail = secret.chip_status()
        assert kind in ("chip", "windows", "plain"), f"chip_status word is odd: {kind!r}"
        if secret.IS_WIN:
            assert kind in ("chip", "windows"), "Windows should never report a plain-file key"
        lines.append(f"Secret storage: {kind} — {detail}")

        PW = "whisper-granite-29"
        recovery = store.create_vault(PW, "CI-PC", sync)
        lines.append(f"Created vault · recovery key {len(recovery.replace('-', ''))} chars")

        s = store.unlock(PW)
        s.save_logins([
            {"id": "a", "name": "Google", "username": "u@x.com", "password": "T7#mq9Lz!4vBx2", "updated_at": "2026-12-25T01:00"},
            {"id": "b", "name": "Xero", "username": "a@x.com", "password": "Kp2$8nFw!qLz0e", "updated_at": "2026-12-25T01:00"},
        ])
        lines.append(f"Saved {len(s.logins())} logins")

        # on Windows the device secret on disk must NOT be the raw secret (chip/Windows-wrapped)
        raw = (secret._dir() / "device.secret").read_bytes()
        sec = secret.load()
        assert len(sec) == 32
        if secret.IS_WIN:
            assert sec not in raw, "device secret isn't protected at rest"
            lines.append(f"Device secret at rest: {len(raw)} bytes wrapped by '{secret.method_of()}', not the raw 32")
        else:
            lines.append("Device secret at rest: plain dev file (Windows wraps it with the chip or DPAPI)")

        # the scrambled file must hold no readable login
        blob = (store._vault_path(sync)).read_bytes()
        for needle in (b"u@x.com", b"T7#mq9Lz", PW.encode()):
            assert needle not in blob, "vault file leaks a secret"
        lines.append(f"Vault file: {len(blob)} bytes, nothing readable in it")

        # restart: forget the session, re-open purely from disk
        store._SESSION_PW = None
        s2 = store.unlock(PW)
        assert sorted(x["name"] for x in s2.logins()) == ["Google", "Xero"], "logins didn't survive a restart"
        lines.append("Re-opened from disk after a restart: logins intact")

        # a forged copy of the file is refused
        import copy as _copy
        forged = _copy.deepcopy(s2.file)
        evil = crypto.Ed25519PrivateKey.generate()
        forged["members"][0]["spub"] = crypto._b(crypto._spub(evil.public_key()))
        forged["gen"] = int(forged["gen"]) + 9
        crypto._sign_roster(forged, forged["members"][0]["id"], evil)
        try:
            crypto.device_unlock(forged, store._keyblob(), PW, secret.load(), store._get_trusted())
            raise AssertionError("a forged file was accepted")
        except ValueError:
            lines.append("Forged copy of the vault file: refused")

        # removing a device rotates the key
        before = int(s2.file["gen"])
        req, xp, sp, dsec = crypto.request_join("OLD-LAPTOP")
        crypto.approve_join(s2.file, s2.keys, req)
        store._write_file(sync, s2.file)
        did = next(m["id"] for m in s2.file["members"] if m["name"] == "OLD-LAPTOP")
        store.remove_device(s2, did)
        assert int(s2.file["gen"]) > before, "removal didn't rotate the key"
        assert "OLD-LAPTOP" not in [m["name"] for m in s2.file["members"]]
        lines.append(f"Device removal rotated the key (gen {before} -> {s2.file['gen']})")

        # recovery: a brand-new PC (no device keys) opens the vault with the recovery key.
        # It first shows the device list to recognise, then enrols itself.
        os.environ["SECAUDIT_VAULT_DIR"] = os.path.join(work, "local2")
        store._SESSION_PW = None
        names = store.recovery_preview(sync, recovery)
        assert "CI-PC" in names, "recovery didn't list the known device"
        s3 = store.recover(recovery, "new-pass-123456", "RECOVERED-PC", sync)
        assert sorted(x["name"] for x in s3.logins()) == ["Google", "Xero"], "recovery lost the logins"
        lines.append(f"Recovery key set a fresh PC up and read {len(s3.logins())} logins back")

        lines.insert(0, "VAULT SELFTEST OK")
        code = 0
    except Exception:
        lines.insert(0, "VAULT SELFTEST FAILED")
        lines.append(traceback.format_exc())
        code = 1

    text = "\n".join(lines)
    print(text)
    out = os.environ.get("SECAUDIT_SELFTEST_DIR")
    if out:
        try:
            os.makedirs(out, exist_ok=True)
            with open(os.path.join(out, "vault-selftest.txt"), "w", encoding="utf-8") as f:
                f.write(text + "\n")
        except OSError:
            pass
    return code


if __name__ == "__main__":
    sys.exit(main())
