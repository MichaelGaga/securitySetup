"""Starts the app, or with --selftest checks the packaged app on the PC it's on."""

import json
import os
import sys
import tempfile
import time
import traceback
from pathlib import Path


def _selftest_dir() -> Path:
    override = os.environ.get("SECAUDIT_SELFTEST_DIR")
    if override:
        p = Path(override)
    else:
        p = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent
    p.mkdir(parents=True, exist_ok=True)
    return p


def selftest() -> int:
    """`--selftest`: runs a real scan of this PC and its network, makes a report and draws
    every screen, then exits. Never raises: a windowed exe would show an error box and hang.
    The result goes to selftest.txt (and stdout when there is one)."""
    out = _selftest_dir()
    lines, code = [], 1
    try:
        os.environ["SECAUDIT_DATA"] = tempfile.mkdtemp(prefix="secaudit-selftest-")
        from PySide6.QtCore import QEventLoop, QTimer
        from PySide6.QtWidgets import QApplication

        from . import scanner, view
        from .bridge import print_pdf
        from . import report
        from .paths import resource
        from .store import Store
        from .window import Window

        for f in ("icon.png", "ui/index.html", "ui/app.js", "ui/app.css", "fonts/Inter-Regular.otf", "fonts/SourceSerif4-Regular.woff2"):
            assert resource(f).exists(), f"{f} missing"

        store = Store()
        client = {"name": "Self-test", "email_domain": "github.com", "emails": ["test@example.com"]}
        store.save_client({**store.client("Self-test"), **client})
        store.settings["client"] = "Self-test"
        store.save_settings()

        t0 = time.time()
        steps = []
        scan = scanner.run(client, lambda text, frac: steps.append(f"{time.time() - t0:5.1f}s {int(frac * 100):3d}% {text}"))
        lines.append(f"Scan took {time.time() - t0:.0f}s")
        lines += ["  " + s for s in steps[::4]]
        store.save_scan(scan)
        (out / "selftest-scan.json").write_text(json.dumps(scan, indent=1, default=str), encoding="utf-8")

        m = view.build(store)
        facts = scan["facts"]
        from . import ps
        if ps.IS_WINDOWS and not facts["os"].get("caption"):
            raise AssertionError("couldn't read this PC's settings: " + ps.last_error)
        pc = m["devices"][0]
        lines.append(f"PC: {pc['name']} · {pc['os']} ({pc['os_note']}) · antivirus {pc['av']} · firewall {pc['fw']} · disk {pc['enc']}")
        missing = [k for k in ("os", "hardware", "defender", "firewall", "local_users", "admins", "listening", "net") if not facts.get(k)]
        lines.append(f"Facts read: {len([k for k in facts if facts.get(k)])} · empty: {', '.join(missing) or 'none'}")
        lines.append(f"Network {m['network'].get('range')} · {len(m['devices'])} devices · public address {'found' if m['network'].get('public_ip') else 'not found'}"
                     f" · {len(m['network']['open_from_internet'])} open from internet")
        for d in m["devices"][:12]:
            told = [r for r in d.get("net") or [] if r.get("tone") != "muted"]
            lines.append(f"  {d['name']} · {d['kind']} · {d.get('ip')} · maker {d.get('vendor') or 'unknown'} · "
                         f"{len(d.get('services') or [])} services · " + "; ".join(f"{r['label']}: {r['value']}" for r in told[:6]))
        lines.append("Listening ports: " + ", ".join(str(x.get("port")) for x in (facts.get("listening") or [])[:20]))
        lines.append("Wi-Fi/net: " + json.dumps(facts.get("net"))[:400])
        lines.append("Email records: " + "; ".join(f"{r['label']}: {r['value']}" for r in m["network"].get("dns_rows", [])))
        lines.append("Breach check: " + "; ".join(f"{a['name']}: {a['breach_text']}" for a in m["accounts"] if a["kind"] == "email"))
        pu = facts.get("pending_updates")
        lines.append(f"Pending updates: {'not read' if not pu else len(pu.get('updates') or [])}")
        lines.append(f"Score {m['score']['score']} ({m['score']['grade']}) · {m['score']['open']} findings: {m['score']['counts']}")
        lines += [f"  [{f['sev']}] {f['title']} — {f['where']}" for f in m["findings"]]

        app = QApplication.instance() or QApplication(sys.argv)

        def wait(cond, secs):
            end = time.time() + secs
            while time.time() < end and not cond():
                app.processEvents(QEventLoop.AllEvents, 100)
                time.sleep(0.02)
            return cond()

        pdf = out / "selftest-report.pdf"
        result = {}
        print_pdf(report.render(m, "full"), pdf, lambda ok, p: result.setdefault("ok", ok), app)
        assert wait(lambda: "ok" in result, 60), "report PDF timed out"
        assert result["ok"] and pdf.exists() and pdf.stat().st_size > 10000, "report PDF not made"
        lines.append(f"Report PDF: {pdf.stat().st_size // 1024} KB")

        win = Window(store)
        win.resize(1520, 960)
        win.show()
        state = {}

        def probe():
            win.view.page().runJavaScript("document.querySelector('#scoreCard') ? 'ok' : ''", 0, lambda r: state.__setitem__("ui", r))
        timer = QTimer()
        timer.timeout.connect(probe)
        timer.start(300)
        assert wait(lambda: state.get("ui") == "ok", 60), "screens didn't draw"
        timer.stop()
        shots = out / "selftest-screens"
        shots.mkdir(exist_ok=True)
        for p in ("overview", "devices", "network", "accounts", "findings", "reports"):
            win.view.page().runJavaScript(f"guideOn=false;go('{p}')")
            wait(lambda: False, 2.5)  # let the animations finish
            win.view.grab().save(str(shots / f"{p}.png"))
        lines.append("Screens drew: OK")
        win.close()
        lines.insert(0, "SELFTEST OK")
        code = 0
    except Exception:  # noqa: BLE001
        lines.insert(0, "SELFTEST FAILED")
        lines.append(traceback.format_exc())
    text = "\n".join(lines)
    if sys.stdout:
        try:
            print(text)
        except Exception:  # noqa: BLE001
            pass
    try:
        (out / "selftest.txt").write_text(text + "\n", encoding="utf-8")
    except OSError:
        pass
    return code


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from . import APP_NAME
    from .paths import resource
    from .store import Store
    from .window import Window

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setWindowIcon(QIcon(str(resource("icon.png"))))
    win = Window(Store())
    win.show()
    return app.exec()
