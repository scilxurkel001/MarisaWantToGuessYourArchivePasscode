# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec: single windowed EXE, no bundled hashcat/assets tools.

External tool folders (hashcat/, assets/) are intentionally NOT packaged;
place them next to the produced EXE (or on PATH) at runtime instead.
"""

from PyInstaller.utils.hooks import collect_submodules

hiddenimports = (
    collect_submodules("py7zr")
    + collect_submodules("pyzipper")
    + ["rarfile", "backports.zstd", "lz4.frame"]
)

a = Analysis(
    ["app.py"],
    pathex=["src"],
    binaries=[],
    datas=[],  # no assets/, hashcat/, sample archives, or other data files
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "ruff", "tkinter", "PySide6.QtWebEngineCore", "PySide6.QtQml",
              "PySide6.QtQuick", "PySide6.Qt3DCore", "PySide6.QtCharts", "PySide6.QtDataVisualization"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="MarisaWantToGuessYourArchivePasscode",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
