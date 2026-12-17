# PyInstaller recipe for the exe. Run "Build EXE.bat" rather than this directly.
datas = [("assets/icon.png", "assets"), ("assets/icon.ico", "assets"), ("assets/oui.json.gz", "assets"), ("assets/fonts", "assets/fonts"), ("assets/ui", "assets/ui")]

a = Analysis(
    ["run.py"],
    datas=datas,
    excludes=["tkinter", "pytest"] + [f"PySide6.{m}" for m in (
        "Qt3DAnimation", "Qt3DCore", "Qt3DExtras", "Qt3DInput", "Qt3DLogic", "Qt3DRender",
        "QtBluetooth", "QtCharts", "QtDataVisualization", "QtGraphs", "QtMultimedia",
        "QtMultimediaWidgets", "QtNfc", "QtSensors", "QtSerialPort", "QtSql", "QtTest",
        "QtTextToSpeech", "QtDesigner", "QtHelp", "QtLocation", "QtRemoteObjects",
        "QtScxml", "QtSpatialAudio", "QtStateMachine", "QtUiTools", "QtHttpServer", "QtQuick3D")],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="Security Audit",
    icon="assets/icon.ico",
    console=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="Security Audit")
