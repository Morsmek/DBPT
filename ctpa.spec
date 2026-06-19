# PyInstaller spec for CTPA v3.0 -- builds a single-file CTPA executable.
# Bundles ctpa_v3.html as data and all CTPA modules as hidden imports.
#
# Build:  pyinstaller ctpa.spec
# Output: dist/CTPA.exe  (Windows)  /  dist/CTPA  (Linux/macOS)

block_cipher = None

a = Analysis(
    ['ctpa_app.py'],
    pathex=[],
    binaries=[],
    datas=[('ctpa_v3.html', '.')],            # bundle the UI next to the app
    hiddenimports=['ctpa_server', 'ctpa_search', 'ctpa_enrich', 'ctpa_engine',
                   'ctpa_portfolio'],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='CTPA',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    runtime_tmpdir=None,
    console=True,            # keep a console so the user sees the URL + can Ctrl-C
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
