"""The link between the Vault screens (JavaScript) and Python.

Every slot returns a JSON string the screens parse. The vault itself (the lock, the sync
file, this PC's keys) is all in store.py and crypto.py; this file only turns button presses
into those calls and never does any crypto of its own. Passwords stay in memory while the
vault is open and are never written to disk in the clear.
"""

import json
import secrets
import string
from datetime import datetime, timezone
from typing import Optional

from PySide6.QtCore import QObject, QTimer, Signal, Slot
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import QFileDialog, QWidget

from .. import __version__
from . import secret, store

AUTO_LOCK_MS = 5 * 60 * 1000          # lock after 5 minutes of no activity (as the mockup showed)


def _ok(**kw):
    return json.dumps({"ok": True, **kw})


def _err(msg):
    return json.dumps({"ok": False, "error": str(msg)})


def _now():
    # UTC, to the microsecond, so two edits in the same minute still order correctly
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")


class Bridge(QObject):
    locked = Signal()                 # tells the screens to drop back to the unlock page

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.window = parent
        self.session: Optional[store.Session] = None
        self._idle = QTimer(self)
        self._idle.setSingleShot(True)
        self._idle.timeout.connect(self._auto_lock)

    def _touch(self) -> None:
        if self.session is not None:
            self._idle.start(AUTO_LOCK_MS)

    def _wipe(self) -> None:
        """Forget everything that could open the vault from this point."""
        self.session = None
        store.lock()
        self._idle.stop()
        QGuiApplication.clipboard().clear()    # a copied password shouldn't outlive the session

    def _auto_lock(self) -> None:
        self._wipe()
        self.locked.emit()

    # ---- what screen to show --------------------------------------------
    @Slot(result=str)
    def state(self) -> str:
        try:
            if self.session is not None:
                screen = "vault"
            elif store.is_set_up():
                screen = "unlock"
            else:
                screen = "welcome"
            cfg = store.get_config()
            return json.dumps({
                "screen": screen,
                "version": __version__,
                "chip": secret.chip_status()[0],   # just the word: 'chip' | 'windows' | 'plain'
                "device_name": cfg.get("device_name", ""),
                "sync_dir": cfg.get("sync_dir", ""),
                "joining": store.is_joining(),
            })
        except Exception as e:  # noqa: BLE001
            return _err(e)

    # ---- make / open a vault --------------------------------------------
    @Slot(str, result=str)
    def createVault(self, payload: str) -> str:
        try:
            p = json.loads(payload)
            recovery = store.create_vault(p["password"], p["device_name"].strip(), p["sync_dir"])
            self.session = store.unlock(p["password"])
            self._touch()
            return _ok(recovery=recovery)
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(str, result=str)
    def unlock(self, password: str) -> str:
        try:
            self.session = store.unlock(password)
            self._touch()
            return _ok()
        except store.NeedsRecovery as e:
            return json.dumps({"ok": False, "needsRecovery": True, "error": str(e)})
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(result=str)
    def lock(self) -> str:
        self._wipe()
        return _ok()

    # ---- the logins ------------------------------------------------------
    @Slot(result=str)
    def logins(self) -> str:
        try:
            self._touch()
            items = sorted(self.session.logins(), key=lambda x: (x.get("name") or "").lower())
            return json.dumps({"ok": True, "logins": items})
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(str, result=str)
    def saveLogin(self, payload: str) -> str:
        try:
            self._touch()
            item = json.loads(payload)
            item["id"] = item.get("id") or secrets.token_hex(8)
            item["updated_at"] = _now()
            current = {x["id"]: x for x in self.session._all()}
            current[item["id"]] = {**current.get(item["id"], {}), **item, "deleted": False}
            self.session.save_logins(list(current.values()))
            return _ok(id=item["id"])
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(str, result=str)
    def deleteLogin(self, login_id: str) -> str:
        try:
            self._touch()
            current = {x["id"]: x for x in self.session._all()}
            if login_id in current:
                current[login_id] = {**current[login_id], "deleted": True, "updated_at": _now()}
            self.session.save_logins(list(current.values()))
            return _ok()
        except Exception as e:  # noqa: BLE001
            return _err(e)

    # ---- generator / clipboard ------------------------------------------
    @Slot(str, result=str)
    def generate(self, payload: str) -> str:
        try:
            self._touch()
            o = json.loads(payload)
            length = max(6, min(64, int(o.get("length", 20))))
            pools, must = [], []
            if o.get("lower", True):
                pools.append(string.ascii_lowercase)
            if o.get("upper", True):
                pools.append(string.ascii_uppercase)
            if o.get("digits", True):
                pools.append(string.digits)
            if o.get("symbols", True):
                pools.append("!@#$%^&*()-_=+[]{}")
            if not pools:
                pools = [string.ascii_letters + string.digits]
            alphabet = "".join(pools)
            while True:
                pw = [secrets.choice(p) for p in pools]                       # at least one of each chosen kind
                pw += [secrets.choice(alphabet) for _ in range(length - len(pw))]
                secrets.SystemRandom().shuffle(pw)
                return _ok(password="".join(pw))
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(str, result=str)
    def copy(self, text: str) -> str:
        QGuiApplication.clipboard().setText(text)
        return _ok()

    # ---- devices / recovery ---------------------------------------------
    @Slot(result=str)
    def devices(self) -> str:
        try:
            self._touch()
            return json.dumps({"ok": True, "devices": store.devices(self.session)})
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(str, result=str)
    def removeDevice(self, device_id: str) -> str:
        try:
            self._touch()
            store.remove_device(self.session, device_id)
            return _ok()
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(result=str)
    def rotateRecovery(self) -> str:
        try:
            self._touch()
            return _ok(recovery=store.rotate_recovery(self.session))
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(result=str)
    def pending(self) -> str:
        try:
            self._touch()
            return json.dumps({"ok": True, "requests": store.pending_requests(self.session)})
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(str, result=str)
    def approve(self, req_id: str) -> str:
        try:
            self._touch()
            return _ok(vaultCode=store.approve(self.session, req_id))
        except Exception as e:  # noqa: BLE001
            return _err(e)

    # ---- this PC joining an existing vault ------------------------------
    @Slot(str, result=str)
    def startJoin(self, payload: str) -> str:
        try:
            self._touch()
            p = json.loads(payload)
            fp = store.start_join(p["sync_dir"], p["device_name"].strip())
            return _ok(fingerprint=fp)
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(str, result=str)
    def finishJoin(self, payload: str) -> str:
        try:
            p = json.loads(payload)
            self.session = store.finish_join(p["password"], p["vault_code"])
            self._touch()
            return _ok()
        except Exception as e:  # noqa: BLE001
            return _err(e)

    # ---- recovering when every device is lost ---------------------------
    @Slot(str, result=str)
    def recoveryPreview(self, payload: str) -> str:
        try:
            p = json.loads(payload)
            names = store.recovery_preview(p["sync_dir"], p["key"])
            return json.dumps({"ok": True, "devices": names})
        except Exception as e:  # noqa: BLE001
            return _err(e)

    @Slot(str, result=str)
    def recover(self, payload: str) -> str:
        try:
            p = json.loads(payload)
            self.session = store.recover(p["key"], p["password"], p["device_name"].strip(), p["sync_dir"])
            self._touch()
            return _ok()
        except Exception as e:  # noqa: BLE001
            return _err(e)

    # ---- folders ---------------------------------------------------------
    @Slot(result=str)
    def chooseFolder(self) -> str:
        path = QFileDialog.getExistingDirectory(self.window, "Choose your Google Drive folder")
        return json.dumps({"ok": True, "path": path or ""})

    @Slot(result=str)
    def openSyncFolder(self) -> str:
        d = store.get_config().get("sync_dir")
        if d:
            QDesktopServices.openUrl("file:///" + d.replace("\\", "/"))
        return _ok()
