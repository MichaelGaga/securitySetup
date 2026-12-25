"""The main window: a web view showing the screens in assets/ui, linked to Python."""

from PySide6.QtCore import QUrl
from PySide6.QtGui import QIcon
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import QWebEngineSettings
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QMainWindow

from . import APP_NAME
from .bridge import Bridge
from .paths import is_vault_test, resource
from .store import Store
from .update_link import UpdateLink


class Window(QMainWindow):
    def __init__(self, store: Store):
        super().__init__()
        self.setWindowTitle(APP_NAME + (" \u2014 Vault Test" if is_vault_test() else ""))
        self.setWindowIcon(QIcon(str(resource("icon.png"))))
        self.resize(1520, 960)
        self.setMinimumSize(1100, 700)
        self.view = QWebEngineView(self)
        s = self.view.settings()
        s.setAttribute(QWebEngineSettings.LocalContentCanAccessFileUrls, True)
        s.setAttribute(QWebEngineSettings.LocalContentCanAccessRemoteUrls, False)
        self.bridge = Bridge(store, self)
        self.channel = QWebChannel(self.view.page())
        self.channel.registerObject("bridge", self.bridge)
        self.updates = UpdateLink(self, lambda: self.bridge.busy)   # kept apart from the scanning side
        self.channel.registerObject("updates", self.updates)
        self.view.page().setWebChannel(self.channel)
        self.view.setContextMenuPolicy(self.view.contextMenuPolicy().NoContextMenu)
        self.setCentralWidget(self.view)
        self.view.load(QUrl.fromLocalFile(str(resource("ui/index.html"))))
