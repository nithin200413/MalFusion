# Builds dist\MalFusionGuard.exe.   python -m pip install -r requirements.txt   first.
param([string]$Python = "python")
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$scanner = Resolve-Path "..\malware_detection_platform\apps\scanner"
# Without a working Tcl/Tk, PyInstaller only warns and the .exe cannot open its window.
& $Python -c "import tkinter; tkinter.Tcl()"
if ($LASTEXITCODE) { throw "This Python cannot find Tcl/Tk. Set TCL_LIBRARY and TK_LIBRARY to its tcl\tcl8.6 and tcl\tk8.6 folders." }
& $Python -m PyInstaller --noconfirm --clean --onefile --windowed --name MalFusionGuard --icon logo.ico --add-data "logo.ico;." --add-data "logo.png;." `
    --paths $scanner --hidden-import geoip --hidden-import remote_tools --collect-data customtkinter --add-data "$scanner\geo\countries.bin.gz;geo" guard_app.py
exit $LASTEXITCODE
