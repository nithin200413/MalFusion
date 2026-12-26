# Builds dist\MalFusionGuard.exe.   python -m pip install -r requirements.txt   first.
# -Thumbprint: sign it with the code-signing certificate that has this thumbprint in your Windows certificate store.
# -NoInfo: do not write the new version, size and SHA-256 into the website's guard_info.json.
param([string]$Python = "python", [string]$Thumbprint = "", [switch]$NoInfo)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$scanner = Resolve-Path "..\malware_detection_platform\apps\scanner"
# Without a working Tcl/Tk, PyInstaller only warns and the .exe cannot open its window.
& $Python -c "import tkinter; tkinter.Tcl()"
if ($LASTEXITCODE) { throw "This Python cannot find Tcl/Tk. Set TCL_LIBRARY and TK_LIBRARY to its tcl\tcl8.6 and tcl\tk8.6 folders." }
& $Python -m PyInstaller --noconfirm --clean --onefile --windowed --name MalFusionGuard --icon logo.ico --add-data "logo.ico;." --add-data "logo.png;." --add-data "orbitron.ttf;." `
    --paths $scanner --hidden-import geoip --hidden-import remote_tools --hidden-import pystray._win32 --collect-data customtkinter `
    --add-data "$scanner\geo\countries.bin.gz;geo" guard_app.py
if ($LASTEXITCODE) { throw "PyInstaller failed." }
$exe = Join-Path $PSScriptRoot "dist\MalFusionGuard.exe"
if ($Thumbprint) {
    $certificate = Get-Item "Cert:\CurrentUser\My\$Thumbprint"
    $signed = Set-AuthenticodeSignature $exe -Certificate $certificate -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com"
    if ($signed.Status -ne "Valid") { throw "Signing failed: $($signed.StatusMessage)" }
}
# The same check that Guard makes before it installs an update.
$check = Start-Process $exe -ArgumentList "--selfcheck" -PassThru
if (-not $check.WaitForExit(90000)) { taskkill /F /T /PID $check.Id | Out-Null; throw "The program did not start properly." }
if ($check.ExitCode) { throw "The program did not start properly (code $($check.ExitCode))." }
if (-not $NoInfo) {
    & $Python write_info.py $exe
    if ($LASTEXITCODE) { throw "guard_info.json was not written." }
}
