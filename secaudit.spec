# PyInstaller recipe for the exes. Run "Build EXE.bat" rather than this directly.
# Builds two programs into one folder: "Security Audit" (read-only auditing) and "Vault"
# (the password manager). Vault opens from Security Audit but is its own exe, so the
# audit side stays read-only.
datas = [("assets/icon.png", "assets"), ("assets/icon.ico", "assets"), ("assets/oui.json.gz", "assets"),
         ("assets/fonts", "assets/fonts"), ("assets/ui", "assets/ui"), ("assets/vault-ui", "assets/vault-ui")]

excludes = ["tkinter", "pytest"] + [f"PySide6.{m}" for m in (
    "Qt3DAnimation", "Qt3DCore", "Qt3DExtras", "Qt3DInput", "Qt3DLogic", "Qt3DRender",
    "QtBluetooth", "QtCharts", "QtDataVisualization", "QtGraphs", "QtMultimedia",
    "QtMultimediaWidgets", "QtNfc", "QtSensors", "QtSerialPort", "QtSql", "QtTest",
    "QtTextToSpeech", "QtDesigner", "QtHelp", "QtLocation", "QtRemoteObjects",
    "QtScxml", "QtSpatialAudio", "QtStateMachine", "QtUiTools", "QtHttpServer", "QtQuick3D")]

a = Analysis(["run.py"], datas=datas, excludes=excludes)
b = Analysis(["run_vault.py"], datas=datas, excludes=excludes,
             hiddenimports=["secaudit.vault.crypto", "secaudit.vault.store", "secaudit.vault.secret",
                            "secaudit.vault.bridge", "secaudit.vault.window"])

MERGE((a, "run", "Security Audit"), (b, "run_vault", "Vault"))   # Vault shares Security Audit's copied libraries

pyz_a = PYZ(a.pure)
pyz_b = PYZ(b.pure)

exe_a = EXE(pyz_a, a.scripts, [], exclude_binaries=True, name="Security Audit", icon="assets/icon.ico", console=False)
exe_b = EXE(pyz_b, b.scripts, [], exclude_binaries=True, name="Vault", icon="assets/icon.ico", console=False)

coll = COLLECT(exe_a, a.binaries, a.datas,
               exe_b, b.binaries, b.datas,
               name="Security Audit")
