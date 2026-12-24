"""The update bar's link between the screens and updater.py. Separate from the audit side (bridge.py):
nothing here scans, and nothing is installed until Update now is pressed."""

import json
import sys
import threading
from typing import Callable

from PySide6.QtCore import QObject, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QApplication, QWidget

from . import __version__, updater


class UpdateLink(QObject):
    changed = Signal(str)            # what the bar shows: {"text", "go", "later"}, or {} to hide it
    pressGo = Signal()               # only the build's own test uses this
    _checked = Signal(object, bool)
    _progress = Signal(int)
    _ready = Signal(object)
    _failed = Signal(str)

    def __init__(self, window: QWidget, is_busy: Callable[[], bool]):
        super().__init__(window)
        self.window_, self.is_busy = window, is_busy
        self.release, self.checking, self.updating = None, False, False
        for sig, fn in ((self._checked, self._on_checked), (self._ready, self._on_ready), (self._failed, self._on_failed),
                        (self._progress, lambda pct: self.say(f"Downloading Security Audit {self.release.version}\u2026  {pct}%"))):
            sig.connect(fn, Qt.QueuedConnection)

    def say(self, text: str = "", go: str = "", later: str = "") -> None:
        self.changed.emit(json.dumps({"text": text, "go": go, "later": later} if text else {}))

    def offer(self) -> None:
        self.say(f"Security Audit {self.release.version} is ready. You have {__version__}.", "Update now", "Later")

    @Slot()
    def opened(self) -> None:
        """The screens are up: look once, quietly."""
        if getattr(sys, "frozen", False) and "--selftest" not in sys.argv:
            QTimer.singleShot(2000, lambda: self._check(True))

    @Slot()
    def check(self) -> None:
        self._check(False)

    def _check(self, quiet: bool) -> None:
        if self.checking or self.updating:
            return
        self.checking = True
        if not quiet:
            self.say("Looking for a newer Security Audit\u2026")
        threading.Thread(target=lambda: self._checked.emit(updater.check(), quiet), daemon=True).start()

    def _on_checked(self, rel, quiet: bool) -> None:
        self.checking = False
        self.release = rel
        if rel and updater.is_newer(rel.version):
            self.offer()
            if "--press-update" in sys.argv:
                self.pressGo.emit()
        elif not quiet:
            self.say(f"You have the newest Security Audit ({__version__})." if rel else
                     "Couldn't reach GitHub just now. Check your internet and try again.", "", "Close")

    @Slot()
    def updateNow(self) -> None:
        rel = self.release
        if rel is None or self.updating:
            return
        if self.is_busy():
            self.say("Let the check that's running finish first, then press Update now.", "Update now", "Later")
            return
        if not updater.can_update():
            QDesktopServices.openUrl(QUrl(rel.page))
            return
        self.updating = True
        self.say(f"Downloading Security Audit {rel.version}\u2026  0%")

        def work():
            try:
                self._ready.emit(updater.prepare(rel, self._progress.emit))
            except Exception as exc:  # noqa: BLE001 - shown in the bar
                self._failed.emit(str(exc))
        threading.Thread(target=work, daemon=True).start()

    def _on_ready(self, script) -> None:
        self.updating = False
        if self.is_busy():                   # a scan was started while it downloaded
            self.say("Let the check that's running finish first, then press Update now.", "Update now", "Later")
            return
        self.say("Installing the update. Security Audit will open again in a moment\u2026")
        QTimer.singleShot(700, lambda: self._finish(script))

    def _finish(self, script) -> None:
        try:
            updater.launch(script)
        except OSError as exc:
            self._on_failed(str(exc))
            return
        self.window_.close()
        QApplication.instance().quit()

    def _on_failed(self, why: str) -> None:
        self.updating = False
        self.say(f"The update didn't finish. {why}", "Try again", "Later")
