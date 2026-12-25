"""Starts the Vault window, or with --shots draws every screen to PNGs (for a preview)."""

import os
import sys
import time
from pathlib import Path


def _shots(out_dir: str) -> int:
    """Draw each screen with built-in demo data and save a PNG. Never touches a real vault."""
    from PySide6.QtCore import QEventLoop, QTimer
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from ..paths import resource
    from .window import Window

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication(sys.argv)
    app.setWindowIcon(QIcon(str(resource("icon.png"))))
    win = Window()
    win.resize(1360, 900)
    win.show()

    def wait(cond, secs):
        end = time.time() + secs
        while time.time() < end and not cond():
            app.processEvents(QEventLoop.AllEvents, 100)
            time.sleep(0.02)
        return cond()

    ready = {}
    t = QTimer()
    t.timeout.connect(lambda: win.view.page().runJavaScript(
        "window.shot ? 'ok' : ''", 0, lambda r: ready.__setitem__("r", r)))
    t.start(250)
    if not wait(lambda: ready.get("r") == "ok", 40):
        print("SHOTS FAILED: screens did not load")
        return 1
    t.stop()

    screens = ["welcome", "create", "recovery", "unlock", "passwords", "detail",
               "generator", "devices", "sync", "security", "join", "recover"]
    blank = []
    for name in screens:
        win.view.page().runJavaScript(f"window.shot('{name}')")
        wait(lambda: False, 1.2)
        pix = win.view.grab()
        pix.save(str(out / f"{name}.png"))
        from PySide6.QtCore import Qt as _Qt
        small = pix.toImage().scaled(96, 60, _Qt.IgnoreAspectRatio, _Qt.SmoothTransformation)
        seen = {int(small.pixel(x, y)) for x in range(small.width()) for y in range(small.height())}
        if len(seen) < 12:                      # a truly blank (all-white) grab has 1-2
            blank.append(name)
    if blank:
        print(f"SHOTS FAILED: these screens came out blank: {', '.join(blank)}")
        win.close()
        return 1
    print(f"SHOTS OK: {len(screens)} screens -> {out}")
    win.close()
    return 0


def _check() -> int:
    """Feed each protection state to the Security screen and confirm it says the right thing.
    Catches the bug where the state was sent as a pair and every case fell through to the
    'plain file' wording."""
    from PySide6.QtCore import QEventLoop, QTimer
    from PySide6.QtWidgets import QApplication

    from .window import Window

    app = QApplication.instance() or QApplication(sys.argv)
    win = Window()
    win.resize(1360, 900)
    win.show()

    def wait(cond, secs):
        end = time.time() + secs
        while time.time() < end and not cond():
            app.processEvents(QEventLoop.AllEvents, 100)
            time.sleep(0.02)
        return cond()

    ready = {}
    t = QTimer()
    t.timeout.connect(lambda: win.view.page().runJavaScript("window.shot ? 'ok' : ''", 0, lambda r: ready.__setitem__("r", r)))
    t.start(250)
    if not wait(lambda: ready.get("r") == "ok", 40):
        print("CHIP CHECK FAILED: screens didn't load")
        return 1
    t.stop()

    # value fed as S.chip -> (phrase it MUST contain, phrase it must NOT contain)
    cases = [
        ("chip",      "chip (TPM)",      "plain file"),
        ("windows",   "Windows is protecting", "plain file"),
        ("plain",     "plain file",      None),
        ("__pair__",  "couldn't check",  "plain file"),   # the old bug: an unexpected value
    ]
    bad = []
    for value, must, mustnot in cases:
        js = ("window.shot('security');"
              + ("S.chip=['windows','x'];" if value == "__pair__" else f"S.chip='{value}';")
              + "renderPage();"
              + "document.querySelector('#main').innerText")
        got = {}
        win.view.page().runJavaScript(js, 0, lambda r: got.__setitem__("t", r or ""))
        wait(lambda: "t" in got, 10)
        text = got.get("t", "")
        if must not in text or (mustnot and mustnot in text):
            bad.append(f"{value}: got {text[:120]!r}")
    win.close()
    if bad:
        print("CHIP CHECK FAILED:\n  " + "\n  ".join(bad))
        return 1
    print("CHIP CHECK OK: chip, windows, plain and an unknown value all read correctly")
    return 0


def main() -> int:
    if "--check" in sys.argv:
        return _check()
    if "--shots" in sys.argv:
        i = sys.argv.index("--shots")
        target = sys.argv[i + 1] if i + 1 < len(sys.argv) else os.environ.get("VAULT_SHOTS_DIR", "vault-screens")
        return _shots(target)

    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from ..paths import resource
    from .window import VAULT_NAME, Window

    app = QApplication(sys.argv)
    app.setApplicationName(VAULT_NAME)
    app.setWindowIcon(QIcon(str(resource("icon.png"))))
    win = Window()
    win.show()
    return app.exec()
