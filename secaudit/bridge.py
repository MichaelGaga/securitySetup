"""The link between the screens (JavaScript) and Python.

Scans and internet checks run on a background thread. Their results come back through
queued signals, so every change to files and to the screens happens on the main thread.
"""

import json
import threading
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from PySide6.QtCore import QMarginsF, QObject, Qt, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices, QPageLayout, QPageSize
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWidgets import QFileDialog, QWidget

from . import report, scanner, view
from .collect import pentest
from .dates import file_stamp
from .paths import pentest_enabled, resource
from .store import Store


class Bridge(QObject):
    modelChanged = Signal(str)
    progress = Signal(str, float)
    finished = Signal(str)
    toast = Signal(str)
    _done = Signal(object)          # (kind, result or exception) from the worker thread

    def __init__(self, store: Store, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.store = store
        self.window = parent
        self.busy = False
        self._pdf_pages = []
        self._done.connect(self._on_done, Qt.QueuedConnection)
        self._progress_in = _Relay()
        self._progress_in.sig.connect(self.progress, Qt.QueuedConnection)

    # ---------------------------------------------------------------- model
    def model(self) -> Dict[str, Any]:
        return view.build(self.store)

    def push(self) -> None:
        self.modelChanged.emit(json.dumps(self.model(), default=str))

    @Slot(result=str)
    def getModel(self) -> str:
        return json.dumps(self.model(), default=str)

    # ------------------------------------------------------- background jobs
    def _background(self, kind: str, job: Callable[[], Any]) -> None:
        if self.busy:
            self.toast.emit("Already checking. It'll finish in a moment.")
            return
        self.busy = True

        def work():
            try:
                self._done.emit((kind, job()))
            except Exception as exc:  # noqa: BLE001 - shown to the user, never crashes the app
                traceback.print_exc()
                self._done.emit((kind, exc))
        threading.Thread(target=work, daemon=True).start()

    def _say(self, text: str, frac: float) -> None:
        self._progress_in.sig.emit(text, float(frac))

    @Slot()
    def runScan(self) -> None:
        client = self.store.client()
        if not client.get("name"):
            self.toast.emit("Name who you're auditing first.")
            return
        self._say("Starting the scan", 0.01)
        self._background("scan", lambda: scanner.run(client, self._say))

    @Slot()
    def pentestConsent(self) -> None:
        self.store.settings["pentest_consent"] = datetime.now().isoformat(timespec="seconds")
        self.store.save_settings()
        self.push()

    @Slot()
    def runPentest(self) -> None:
        if not pentest_enabled():
            self.toast.emit("The Pentest Pack isn't installed on this PC.")
            return
        if not self.store.settings.get("pentest_consent"):
            self.toast.emit("Confirm you have permission to test this network first.")
            return
        scans = self.store.scans()
        if not scans:
            self.toast.emit("Run a scan first, so there are devices to test.")
            return
        devices = (scans[0].get("lan") or {}).get("devices") or []
        if not devices:
            self.toast.emit("The last scan found no other devices to test.")
            return
        self._say("Starting the active tests", 0.02)
        self._background("pentest", lambda: pentest.run(devices, self._say))

    @Slot()
    def checkOutside(self) -> None:
        if not self.store.scans():
            self.toast.emit("Run a scan first.")
            return
        self._say("Checking what the internet can see", 0.3)
        self._background("outside", scanner.internet_check)

    @Slot()
    def checkBreaches(self) -> None:
        emails = self.store.client().get("emails") or []
        if not emails:
            self.toast.emit("Add some email addresses first.")
            return
        self._say(f"Checking {len(emails)} email address{'es' if len(emails) != 1 else ''} for data breaches", 0.3)
        self._background("breaches", lambda: scanner.check_breaches(emails))

    def _on_done(self, payload) -> None:
        kind, result = payload
        self.busy = False
        self.progress.emit("", -1.0)
        if isinstance(result, Exception):
            self.finished.emit("")
            self.toast.emit(f"That didn't finish: {result}")
            return
        if kind == "scan":
            self.store.save_scan(result)
            m = self.model()
            self.push()
            self.finished.emit(f"Scan finished. Score {m['score']['score']}, {m['score']['open']} things to fix.")
        elif kind == "outside":
            newest = self.store.scans()[0]
            newest["internet"] = result
            p = Path(newest.pop("_file"))
            p.write_text(json.dumps(newest, indent=1, default=str), encoding="utf-8")
            self.push()
            n = len(result.get("ports") or []) if result.get("ports") is not None else None
            self.finished.emit("Couldn't reach the outside check. Try again in a minute." if n is None and not result.get("public_ip")
                               else f"Outside check done. {n or 0} open port{'s' if n != 1 else ''} seen from the internet.")
        elif kind == "pentest":
            newest = self.store.scans()[0]
            newest["pentest"] = result
            p = Path(newest.pop("_file"))
            p.write_text(json.dumps(newest, indent=1, default=str), encoding="utf-8")
            self.push()
            m = self.model()
            pt = m.get("pentest") or {}
            self.finished.emit(f"Active tests done on {pt.get('tested', 0)} device"
                               f"{'s' if pt.get('tested') != 1 else ''}. {pt.get('issues', 0)} thing"
                               f"{'s' if pt.get('issues') != 1 else ''} to look at.")
        elif kind == "breaches":
            c = self.store.client()
            c["breaches"] = result
            c["breaches_checked"] = datetime.now().isoformat(timespec="seconds")
            self.store.save_client(c)
            self.push()
            hit = sum(1 for r in result if r.get("breaches"))
            failed = sum(1 for r in result if not r.get("checked", True))
            msg = f"Breach check done. {hit} of {len(result)} address{'es' if len(result) != 1 else ''} found in a breach."
            if failed:
                msg += f" {failed} couldn't be checked."
            self.finished.emit(msg)

    # ----------------------------------------------------- client and marks
    @Slot(str)
    def saveClient(self, data: str) -> None:
        d = json.loads(data)
        name = (d.get("name") or "").strip()
        if not name:
            return
        c = self.store.client(name)
        c.update(name=name, email_domain=d.get("email_domain", "").strip().lower().lstrip("@"),
                 emails=sorted({x.strip().lower() for x in d.get("emails") or [] if "@" in x}))
        self.store.save_client(c)
        self.store.settings["client"] = name
        if d.get("business"):
            self.store.settings["business_name"] = d["business"]
        self.store.save_settings()
        self.push()

    @Slot(str)
    def switchClient(self, name: str) -> None:
        self.store.settings["client"] = name
        self.store.save_settings()
        self.push()

    @Slot(str, bool)
    def markFixed(self, fid: str, fixed: bool) -> None:
        c = self.store.client()
        marks = c.setdefault("fixed", {})
        if fixed:
            marks[fid] = datetime.now().isoformat(timespec="seconds")
        else:
            marks.pop(fid, None)
        self.store.save_client(c)
        self.push()
        if fixed:
            self.toast.emit("Marked as fixed. Run the scan again later to confirm it.")

    @Slot(str, bool)
    def setInReport(self, fid: str, include: bool) -> None:
        c = self.store.client()
        left = set(c.get("left_out") or [])
        (left.discard if include else left.add)(fid)
        c["left_out"] = sorted(left)
        self.store.save_client(c)
        self.push()

    @Slot(str, bool)
    def setChecklist(self, key: str, on: bool) -> None:
        c = self.store.client()
        c.setdefault("checklist", {})[key] = bool(on)
        self.store.save_client(c)
        self.push()

    @Slot(str)
    def guide(self, step: str) -> None:
        s = self.store.settings
        if step == "done":
            s["guide_done"] = True
        elif step == "restart":
            s["guide_done"], s["guide_step"] = False, ""
        else:
            s["guide_step"] = step
        self.store.save_settings()

    # -------------------------------------------------------------- files
    @Slot(str)
    def openFolder(self, which: str) -> None:
        folder = self.store.reports_dir() if which == "reports" else self.store.root
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    @Slot()
    def openVault(self) -> None:
        """Launch the separate Vault app. Security Audit itself stays read-only; the vault
        is its own program next to this one, or run_vault.py when running from source."""
        import subprocess
        import sys
        from pathlib import Path
        if getattr(sys, "frozen", False):
            target = Path(sys.executable).resolve().parent / ("Vault.exe" if sys.platform == "win32" else "Vault")
            if not target.exists():
                self.toast.emit("Vault isn't installed next to Security Audit.")
                return
            subprocess.Popen([str(target)], close_fds=True)
        else:
            root = Path(__file__).resolve().parents[1]
            subprocess.Popen([sys.executable, str(root / "run_vault.py")], close_fds=True)

    @Slot()
    def importScan(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self.window, "Import scan results", str(self.store.root), "Scan results (*.json)")
        if not path:
            return
        if self.store.import_scan(path):
            self.push()
            self.toast.emit("Imported. That PC now shows under Devices.")
        else:
            self.toast.emit("That file isn't a Security Audit results file.")

    @Slot(str)
    def exportPdf(self, kind: str) -> None:
        m = self.model()
        if not m.get("has_scan"):
            self.toast.emit("Run a scan first.")
            return
        target = self.store.reports_dir() / report.file_name(m, kind, file_stamp(datetime.now()))
        self.toast.emit("Making the PDF...")

        def done(ok: bool, path: Path) -> None:
            if ok:
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))
                self.toast.emit(f"Saved {path.name} in the Reports folder.")
                if self.store.settings.get("guide_step") != "pdf":
                    self.guide("pdf")
                    self.push()
            else:
                self.toast.emit("The PDF couldn't be saved. Is it open in another program?")
        print_pdf(report.render(m, kind), target, done, self)


class _Relay(QObject):
    sig = Signal(str, float)


def print_pdf(html: str, target: Path, done: Callable[[bool, Path], None], owner: QObject) -> None:
    """Renders report HTML off screen and saves it as an A4 PDF."""
    page = QWebEnginePage(owner)
    keep = getattr(owner, "_pdf_pages", [])
    keep.append(page)

    def loaded(ok: bool) -> None:
        if not ok:
            finish(False)
            return
        layout = QPageLayout(QPageSize(QPageSize.A4), QPageLayout.Portrait, QMarginsF(15, 15, 15, 17), QPageLayout.Millimeter)
        page.pdfPrintingFinished.connect(lambda path, success: finish(success))
        page.printToPdf(str(target), layout)

    def finish(ok: bool) -> None:
        try:
            keep.remove(page)
        except ValueError:
            pass
        page.deleteLater()
        done(ok, target)

    page.loadFinished.connect(loaded)
    page.setHtml(html, QUrl.fromLocalFile(str(resource("ui")) + "/"))
