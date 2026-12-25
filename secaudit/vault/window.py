"""The Vault window: a web view showing the screens in assets/vault-ui, linked to Python."""

from PySide6.QtCore import QUrl
from PySide6.QtGui import QIcon
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import QWebEngineSettings
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QMainWindow

from ..paths import resource
from .bridge import Bridge

VAULT_NAME = "Vault"


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(VAULT_NAME)
        self.setWindowIcon(QIcon(str(resource("icon.png"))))
        self.resize(1360, 900)
        self.setMinimumSize(1040, 680)
        self.view = QWebEngineView(self)
        s = self.view.settings()
        s.setAttribute(QWebEngineSettings.LocalContentCanAccessFileUrls, True)
        s.setAttribute(QWebEngineSettings.LocalContentCanAccessRemoteUrls, False)
        self.bridge = Bridge(self)
        self.channel = QWebChannel(self.view.page())
        self.channel.registerObject("bridge", self.bridge)
        self.view.page().setWebChannel(self.channel)
        self.view.setContextMenuPolicy(self.view.contextMenuPolicy().NoContextMenu)
        self.setCentralWidget(self.view)
        self.view.load(QUrl.fromLocalFile(str(resource("vault-ui/index.html"))))
