"""Install Guard for the current Windows user, start it with Windows, and keep a single copy running.

Nothing here needs administrator rights. "Installing" copies the program to the user's own Programs folder and adds a
Start menu entry and an entry under Installed apps, so that it can be removed there.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path

from guard_core import DATA_DIR, NO_WINDOW, SYSTEM32
from guard_os import winreg

VERSION = "2.0.6"
NAME = "MalFusion Guard"
FOLDER = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Programs" / NAME
PROGRAM = FOLDER / "MalFusionGuard.exe"
SHORTCUT = Path(os.environ.get("APPDATA", Path.home())) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / f"{NAME}.lnk"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
APPS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\MalFusionGuard"
HKCU = winreg.HKEY_CURRENT_USER


def number(version: str) -> tuple[int, ...]:
    """'2.10.0' -> (2, 10, 0); () when it is not a version."""
    parts = str(version).strip().split(".")
    return tuple(map(int, parts)) if 1 < len(parts) < 5 and all(p.isascii() and p.isdigit() and len(p) < 6 for p in parts) else ()


def newer(version: str) -> bool:
    return number(version) > number(VERSION)


def is_program() -> bool:
    """False when Guard runs from its source code."""
    return bool(getattr(sys, "frozen", False))


def is_installed_copy() -> bool:
    return is_program() and os.path.normcase(os.path.abspath(sys.executable)) == os.path.normcase(PROGRAM)


def _read(key: str, name: str):
    try:
        with winreg.OpenKey(HKCU, key) as opened:
            return winreg.QueryValueEx(opened, name)[0]
    except OSError:
        return None


def _delete(key: str, name: str):
    try:
        with winreg.OpenKey(HKCU, key, 0, winreg.KEY_SET_VALUE) as opened:
            winreg.DeleteValue(opened, name)
    except OSError:
        pass


def installed_version() -> str:
    return str(_read(APPS_KEY, "DisplayVersion") or "") if PROGRAM.is_file() else ""


# ------------------------------------------------------------------ start with Windows
def starts_with_windows() -> bool:
    switched_off = _read(APPROVED_KEY, NAME)  # by the user in Task Manager or Settings
    off = isinstance(switched_off, bytes) and bool(switched_off) and bool(switched_off[0] & 1)
    return bool(_read(RUN_KEY, NAME)) and not off


def start_with_windows(on: bool, program: Path | None = None):
    if not on:
        _delete(RUN_KEY, NAME)
        return
    program = program or Path(sys.executable)
    with winreg.CreateKey(HKCU, RUN_KEY) as key:
        winreg.SetValueEx(key, NAME, 0, winreg.REG_SZ, f'"{program}" --tray')
    _delete(APPROVED_KEY, NAME)


# ------------------------------------------------------------------ one running copy
class SingleCopy:
    """The first copy keeps running. Later ones ask it to show its window or to close."""

    def __init__(self, name: str = "MalFusionGuard"):
        api = self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.CreateMutexW.restype = api.CreateEventW.restype = wintypes.HANDLE
        api.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        api.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        for function in (api.SetEvent, api.CloseHandle, api.ResetEvent):
            function.argtypes = [wintypes.HANDLE]
        api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self.name, self.mutex = name, None
        self.events = {what: api.CreateEventW(None, False, False, f"Local\\{name}-{what}") for what in ("show", "quit")}

    def claim(self) -> bool:
        """True when no other copy runs."""
        if self.mutex:
            return True
        handle = self.api.CreateMutexW(None, False, f"Local\\{self.name}")
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            self.api.CloseHandle(handle)
            return False
        self.mutex = handle
        for event in self.events.values():
            self.api.ResetEvent(event)
        return True

    def release(self):
        if self.mutex:
            self.api.CloseHandle(self.mutex)
            self.mutex = None

    def tell(self, what: str):
        self.api.SetEvent(self.events[what])

    def replace(self, wait: float = 15.0) -> bool:
        """Ask the running copy to close and take its place."""
        deadline = time.monotonic() + wait
        while not self.claim():
            if time.monotonic() > deadline:
                return False
            self.tell("quit")
            time.sleep(0.3)
        return True

    def listen(self, callback):
        def wait(what, event):
            while self.api.WaitForSingleObject(event, 0xFFFFFFFF) == 0:
                callback(what)
        for what, event in self.events.items():
            threading.Thread(target=wait, args=(what, event), daemon=True).start()


# ------------------------------------------------------------------ install and remove
def _powershell(script: str, wait: bool = True, **values):
    """Paths travel as environment variables, so an unusual user name cannot change the command."""
    env = {**os.environ, **{k: str(v) for k, v in values.items()}}
    env.pop("PSModulePath", None)
    command = [str(SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script]
    if wait:
        return subprocess.run(command, env=env, capture_output=True, timeout=60, creationflags=NO_WINDOW)
    return subprocess.Popen(command, env=env, creationflags=NO_WINDOW, cwd=str(SYSTEM32))


def clean_environment() -> dict:
    """Without this, a new copy would use the unpacked files of this one, which disappear when this one ends."""
    return {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}


def launch(program: Path, *arguments: str):
    subprocess.Popen([str(program), *arguments], env=clean_environment(), cwd=str(program.parent))


def install():
    """Copy this program into place. Any running copy must be closed first."""
    FOLDER.mkdir(parents=True, exist_ok=True)
    fresh = PROGRAM.with_suffix(".new")
    shutil.copyfile(sys.executable, fresh)
    for attempt in range(20):  # the old copy needs a moment to let go of its file
        try:
            fresh.replace(PROGRAM)
            break
        except PermissionError:
            if attempt == 19:
                fresh.unlink(missing_ok=True)
                raise
            time.sleep(0.5)
    _powershell("$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:GUARD_LINK); $s.TargetPath = $env:GUARD_EXE; "
                "$s.WorkingDirectory = Split-Path $env:GUARD_EXE; $s.Save()", GUARD_LINK=SHORTCUT, GUARD_EXE=PROGRAM)
    with winreg.CreateKey(HKCU, APPS_KEY) as key:
        for name, value in (("DisplayName", NAME), ("DisplayVersion", VERSION), ("Publisher", "MalFusion"),
                            ("DisplayIcon", str(PROGRAM)), ("InstallLocation", str(FOLDER)),
                            ("UninstallString", f'"{PROGRAM}" --uninstall')):
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        for name, value in (("NoModify", 1), ("NoRepair", 1), ("EstimatedSize", PROGRAM.stat().st_size // 1024)):
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, value)


def uninstall(forget: bool):
    """Remove everything install() made; with `forget` also the settings and the sign-in on this PC."""
    start_with_windows(False)
    SHORTCUT.unlink(missing_ok=True)
    try:
        winreg.DeleteKey(HKCU, APPS_KEY)
    except OSError:
        pass
    if forget:
        shutil.rmtree(DATA_DIR, ignore_errors=True)
    # This program cannot delete itself while it runs. Only its own file and then the empty folder are removed.
    _powershell("foreach ($i in 1..30) { Remove-Item -LiteralPath $env:GUARD_EXE -Force -ErrorAction SilentlyContinue; "
                "if (-not (Test-Path -LiteralPath $env:GUARD_EXE)) { break }; Start-Sleep 1 }; "
                "[IO.Directory]::Delete($env:GUARD_DIR)", wait=False, GUARD_EXE=PROGRAM, GUARD_DIR=FOLDER)
