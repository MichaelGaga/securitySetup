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
    for name in screens:
        win.view.page().runJavaScript(f"window.shot('{name}')")
        wait(lambda: False, 1.2)
        win.view.grab().save(str(out / f"{name}.png"))
    print(f"SHOTS OK: {len(screens)} screens -> {out}")
    win.close()
    return 0


def main() -> int:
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
