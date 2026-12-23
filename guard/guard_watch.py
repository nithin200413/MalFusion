"""Three more things Guard looks at: new downloads, programs that start with Windows, and a bank page that is
open while a remote-access program is connected.

No window code here. Nothing in this module sends anything anywhere: guard_app.py uploads a download for
scanning only when the user has switched that on.
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid
import winreg
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path

import psutil

import remote_tools
from guard_core import NO_WINDOW, SYSTEM32, USER_FOLDERS, Event

POWERSHELL = str(SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def known_folder(folder_id: str) -> str:
    """Asks Windows, because people move folders such as Downloads to another drive."""
    try:
        guid = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID(folder_id).bytes_le)
        found = ctypes.c_wchar_p()
        if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(found)):
            return ""
        path = found.value or ""
        ctypes.windll.ole32.CoTaskMemFree(found)
        return path
    except (AttributeError, OSError):
        return ""


def downloads_folder() -> str:
    return known_folder("374DE290-123F-4565-9164-39C4925E467B")


# ------------------------------------------------------------------ downloads
Stamp = tuple[int, int]  # size, modification time: tells whether it is still the same file


def stamp(path: str) -> Stamp | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (info.st_size, info.st_mtime_ns) if stat.S_ISREG(info.st_mode) else None


class DownloadWatch:
    """poll() returns programs and apps that newly arrived in the folder and are completely written.

    Files that were there before watching began are never reported."""

    def __init__(self, types: tuple[str, ...], folder: str = ""):
        self.types, self.folder = types, folder
        self.known: dict[str, Stamp] | None = None
        self.pending: dict[str, Stamp] = {}

    def reset(self):
        self.known, self.pending = None, {}

    def _files(self) -> dict[str, Stamp]:
        folder = self.folder or downloads_folder()
        try:
            names = [n for n in os.listdir(folder) if n.lower().endswith(self.types)]
        except OSError:
            return {}
        files = {os.path.join(folder, n): stamp(os.path.join(folder, n)) for n in names}
        return {path: s for path, s in files.items() if s}

    def poll(self) -> list[str]:
        files = self._files()
        if self.known is None:
            self.known = files
            return []
        ready = []
        for path, now in files.items():
            if self.known.get(path) == now:
                continue
            if self.pending.get(path) == now and now[0]:  # unchanged since the last look: finished
                try:
                    with open(path, "rb"):
                        pass
                except OSError:
                    continue  # still locked by the browser
                self.known[path] = now
                ready.append(path)
            self.pending[path] = now
        self.pending = {p: s for p, s in self.pending.items() if p in files and self.known.get(p) != s}
        self.known = {p: s for p, s in self.known.items() if p in files}
        return ready


class _FileOperation(ctypes.Structure):
    _fields_ = [("hwnd", wintypes.HWND), ("func", wintypes.UINT), ("source", ctypes.c_void_p),
                ("target", ctypes.c_void_p), ("flags", ctypes.c_ushort), ("aborted", wintypes.BOOL),
                ("mappings", ctypes.c_void_p), ("title", wintypes.LPCWSTR)]


def recycle(path: str, expected: Stamp) -> bool:
    """Move the scanned file to the Recycle Bin. Refuses when another file has taken its place."""
    if not os.path.isabs(path) or stamp(path) != expected:
        return False
    source = ctypes.create_unicode_buffer(path + "\0")  # the call wants a list ending in two zeros
    # undo + no questions + silent + no error window, but do ask before a permanent delete (no Recycle Bin there)
    operation = _FileOperation(None, 3, ctypes.cast(source, ctypes.c_void_p), None, 0x40 | 0x10 | 0x04 | 0x400 | 0x4000)
    failed = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(operation))
    return not failed and not operation.aborted and not os.path.exists(path)


# ------------------------------------------------------------------ programs that start with Windows
RUN = r"Software\Microsoft\Windows\CurrentVersion"
APPROVED = RUN + r"\Explorer\StartupApproved"
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
                "regsvr32.exe"}
# Shortcuts, sign-in tasks and automatic services need PowerShell. File names travel in an environment variable.
_SCRIPT = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$out = @()
$shell = New-Object -ComObject WScript.Shell
foreach ($file in ($env:GUARD_LINKS -split '\|')) { if ($file) {
  $link = $shell.CreateShortcut($file)
  $out += @{ kind = 'link'; name = $file; exe = $link.TargetPath; args = $link.Arguments } } }
if ($env:GUARD_ALL -eq '1') {
  foreach ($task in Get-ScheduledTask) {
    if ($task.TaskPath -like '\Microsoft\*' -or $task.State -eq 'Disabled') { continue }
    $auto = $task.Triggers | Where-Object { $_.CimClass.CimClassName -in 'MSFT_TaskLogonTrigger', 'MSFT_TaskBootTrigger' }
    if (-not $auto) { continue }
    foreach ($action in $task.Actions) { if ($action.Execute) {
      $out += @{ kind = 'task'; name = $task.TaskName; exe = $action.Execute; args = $action.Arguments } } } }
  foreach ($service in Get-CimInstance Win32_Service -Filter "StartMode='Auto'") {
    $out += @{ kind = 'service'; name = $service.DisplayName; exe = $service.PathName; args = $null } } }
ConvertTo-Json -Compress -InputObject @($out)
"""


@dataclass
class StartupItem:
    name: str
    source: str
    command: str
    path: str = ""
    enabled: bool = True
    publisher: str = ""
    tool: str = ""
    level: str = "ok"  # same words as guard_core.Event
    reasons: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str, str]:
        return self.source, self.name, self.command


def program_of(command: str) -> str:
    """The program file in a command line. Unquoted paths with spaces are tried the way Windows does."""
    command = os.path.expandvars(command.strip())
    if command.startswith("\\??\\"):
        command = command[4:]
    if re.match(r"\\?SystemRoot\\", command, re.I):
        command = str(SYSTEM32.parent) + "\\" + command.split("\\", 2 if command.startswith("\\") else 1)[-1]
    if command.startswith('"'):
        candidates = [command[1:].split('"')[0]]
    else:
        words = command.split(" ")
        candidates = [" ".join(words[:i + 1]) for i in range(len(words))]
    for text in candidates:
        for name in (text, text + ".exe"):
            if os.path.isabs(name) and os.path.isfile(name):
                return os.path.normpath(name)
    first = candidates[0]
    return shutil.which(first) or first


def _disabled(root, kind: str) -> set[str]:
    """Names switched off in Task Manager or Settings."""
    names = set()
    try:
        with winreg.OpenKey(root, f"{APPROVED}\\{kind}") as key:
            for i in range(winreg.QueryInfoKey(key)[1]):
                name, value, _type = winreg.EnumValue(key, i)
                if isinstance(value, bytes) and value and value[0] & 1:
                    names.add(name.lower())
    except OSError:
        pass
    return names


def quick_items() -> list[StartupItem]:
    """Registry entries and the two Startup folders: fast enough to look at often. Shortcuts are not resolved."""
    items: dict[tuple, StartupItem] = {}
    for root, who in ((winreg.HKEY_CURRENT_USER, "you"), (winreg.HKEY_LOCAL_MACHINE, "all users")):
        for name in ("Run", "RunOnce"):
            for view, off in ((winreg.KEY_WOW64_64KEY, "Run"), (winreg.KEY_WOW64_32KEY, "Run32")):
                disabled = _disabled(root, off) if name == "Run" else set()
                try:
                    with winreg.OpenKey(root, f"{RUN}\\{name}", 0, winreg.KEY_READ | view) as key:
                        for i in range(winreg.QueryInfoKey(key)[1]):
                            entry, value, _type = winreg.EnumValue(key, i)
                            if isinstance(value, str) and value.strip():
                                item = StartupItem(entry or "(default)", f"Registry ({who})", value,
                                                   enabled=entry.lower() not in disabled)
                                items.setdefault(item.key, item)
                except OSError:
                    continue
    for root, folder_id in ((winreg.HKEY_CURRENT_USER, "B97D20BB-F46A-4C97-BA10-5E3608430854"),
                            (winreg.HKEY_LOCAL_MACHINE, "82A5EA35-D9CD-47C5-9629-E15D2F714E6E")):
        folder, disabled = known_folder(folder_id), _disabled(root, "StartupFolder")
        try:
            names = os.listdir(folder) if folder else []
        except OSError:
            names = []
        for name in names:
            if name.lower() != "desktop.ini":
                item = StartupItem(name, "Startup folder", os.path.join(folder, name), enabled=name.lower() not in disabled)
                items.setdefault(item.key, item)
    return list(items.values())


def _ask_windows(links: list[str], everything: bool) -> list[dict]:
    env = {**os.environ, "GUARD_LINKS": "|".join(links)[:30000], "GUARD_ALL": "1" if everything else "0"}
    env.pop("PSModulePath", None)
    try:
        out = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-EncodedCommand",
                              base64.b64encode(_SCRIPT.encode("utf-16-le")).decode()], env=env, capture_output=True,
                             timeout=90, creationflags=NO_WINDOW).stdout
        rows = json.loads(out.decode("utf-8-sig", "replace") or "[]")
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def assess(item: StartupItem, signed: bool | None, publisher: str) -> StartupItem:
    item.publisher = publisher if signed else ""
    item.tool = remote_tools.match(os.path.basename(item.path), item.name)
    program = os.path.basename(item.path).lower()
    if item.path and not os.path.isfile(item.path):
        item.level = "notice"
        item.reasons.append("The program file is missing, so nothing starts. The entry may be a leftover.")
        return item
    if signed is False:
        item.level = "warning"
        item.reasons.append("The program has no valid digital signature.")
        if USER_FOLDERS.search(item.path):
            item.reasons.append("It runs from a folder any program can write to, where malware often hides.")
    elif signed is None:
        item.level = "notice"
        item.reasons.append("Its digital signature could not be checked.")
    if program in SCRIPT_HOSTS:
        item.level = "warning"
        item.reasons.append(f"It starts through {program}, which can run hidden commands. Look at the full command.")
    if item.tool:
        item.level = "warning"
        item.reasons.append(f"{item.tool} is a remote-access program and starts together with Windows.")
    return item


def complete(items: list[StartupItem], signatures, everything: bool) -> list[StartupItem]:
    """Resolve shortcuts, add tasks and services when `everything`, check signatures and judge."""
    links = {i.command: i for i in items if i.source == "Startup folder" and i.command.lower().endswith(".lnk")}
    items = list(items)
    if links or everything:
        windows = os.path.normcase(str(SYSTEM32.parent)) + "\\"
        for row in _ask_windows(list(links), everything):
            name, exe, args = (str(row.get(k) or "") for k in ("name", "exe", "args"))
            if row.get("kind") == "link" and name in links:
                links[name].path = program_of(f'"{exe}"') if exe else ""
                links[name].command = f"{exe} {args}".strip() or name
            elif row.get("kind") == "task" and exe:
                quoted = exe if exe.startswith('"') else f'"{exe}"'
                items.append(StartupItem(name, "Scheduled task", f"{exe} {args}".strip(), program_of(quoted)))
            elif row.get("kind") == "service" and exe:
                path = program_of(exe)
                if not os.path.normcase(path).startswith(windows):  # Windows' own services would drown the rest
                    items.append(StartupItem(name, "Service", exe, path))
    for item in items:
        item.path = item.path or program_of(item.command)
    signatures.load_many([i.path for i in items])
    return [assess(i, *signatures.details(i.path)) for i in items]


class StartupWatch:
    """poll() returns an Event for every suspicious entry added since watching began."""

    def __init__(self, signatures):
        self.signatures, self.known = signatures, None

    def reset(self):
        self.known = None

    def poll(self) -> list[Event]:
        items = {i.key: i for i in quick_items()}
        if self.known is None:
            self.known = set(items)
            return []
        new = [item for key, item in items.items() if key not in self.known]
        self.known = set(items)
        events = []
        new = [item for item in new if not (item.name == "MalFusion Guard" and item.path.lower() == sys.executable.lower())]
        for item in complete(new, self.signatures, False) if new else []:
            if item.enabled and item.level == "warning":
                events.append(Event("", 0, item.name, item.path, 0, level="warning", kind="startup", tool=item.tool,
                                    reasons=["It was just added and will start every time you sign in to Windows.",
                                             *item.reasons]))
        return events


# ------------------------------------------------------------------ a bank page during remote access
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe"}
BANK_TITLES = re.compile(
    r"\b(net ?banking|internet ?banking|online ?banking|online ?sbi|yono|state bank of india|(hdfc|icici|axis|kotak( mahindra)?|"
    r"canara|indusind|idfc first|yes|federal|rbl|union|indian|central|punjab national|idbi|uco|karnataka|south indian|"
    r"au small finance) bank|bank of (baroda|india|maharashtra)|paypal|paytm|phonepe|bhim upi|"
    r"citibank|hsbc|standard chartered|dbs bank)\b", re.I)


def browser_windows(pattern: re.Pattern | None = None) -> list[tuple[int, str, str, int]]:
    """(window, title, program, process number) of visible browser windows; the title is that of the open tab."""
    user32, found = ctypes.windll.user32, []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def visit(window, _extra):
        length = user32.GetWindowTextLengthW(window)
        if length and user32.IsWindowVisible(window):
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
            try:
                name = psutil.Process(pid.value).name()
                if name.lower() in BROWSERS:
                    text = ctypes.create_unicode_buffer(length + 1)
                    user32.GetWindowTextW(window, text, length + 1)
                    if pattern is None or pattern.search(text.value):
                        found.append((window, text.value, name, pid.value))
            except (psutil.Error, OSError):
                pass
        return True
    user32.EnumWindows(visit, 0)
    return found


def browser_titles() -> list[str]:
    return [title for _, title, _, _ in browser_windows()]


# ------------------------------------------------------------------ a website shows this screen (Google Meet and others)
# Chrome, Edge and other Chromium browsers show a small bar with this title for as long as the screen is shared.
# Normal windows end in the browser's name, so a web page cannot imitate it with its title.
SHARING = re.compile(r"^(?:https?://)?(?P<site>\S+) is sharing (?P<what>your screen|a window)\.?$")
SHARE_MARK = "share "  # in the list of allowed programs: "share meet.google.com"


class ShareWatch:
    """poll() returns an Event when a website starts to share the screen. Being in the meeting is not reported."""

    def __init__(self, store):
        self.store, self.active = store, set()

    def reset(self):
        self.active = set()

    def poll(self) -> list[Event]:
        events, current = [], set()
        for _, title, program, pid in browser_windows(SHARING):
            match = SHARING.search(title)
            site = match["site"]
            if site not in self.active and site not in current:
                what = "your whole screen" if match["what"] == "your screen" else "one of your windows"
                allowed = SHARE_MARK + site.lower() in self.store.data["allowed_programs"]
                events.append(Event("", 0, program, "", pid, level="ok" if allowed else "warning", kind="share", tool=site,
                                    reasons=[f"Others in the call or on this website can see {what}.",
                                             "They can read passwords, OTPs and messages that appear on it."]))
            current.add(site)
        self.active = current
        return events


def stop_sharing(site: str, wait: float = 3.0) -> bool:
    """Closing the browser's sharing bar ends the sharing; the meeting itself goes on. True when it really ended."""
    def bars():
        return [w for w, title, _, _ in browser_windows(SHARING) if SHARING.search(title)["site"] == site]
    for window in bars():
        ctypes.windll.user32.PostMessageW(wintypes.HWND(window), 0x0010, 0, 0)  # WM_CLOSE
    deadline = time.monotonic() + wait
    while bars():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


class BankWatch:
    """Warns once per bank visit when a remote-access program is connected.

    Titles are read only while such a program is connected. They are compared here and thrown away."""

    QUIET = 600  # seconds without a bank page after which the next visit is a new one

    def __init__(self):
        self.last_seen: dict[str, float] = {}

    def reset(self):
        self.last_seen.clear()

    def poll(self, connected: list[Event], now: float | None = None) -> list[Event]:
        if not connected or not any(BANK_TITLES.search(title) for title in browser_titles()):
            return []
        now, events = time.monotonic() if now is None else now, []
        for source in connected:
            key = source.path.lower() or source.tool
            if now - self.last_seen.get(key, -self.QUIET) >= self.QUIET:
                events.append(Event(source.ip, source.port, source.program, source.path, source.pid, source.country,
                                    level="danger", kind="screen", tool=source.tool, reasons=[
                                        f"A bank or payment page is open while {source.tool} is connected.",
                                        "The other person may see your balance, password and OTP, or make a payment."]))
            self.last_seen[key] = now
        return events
