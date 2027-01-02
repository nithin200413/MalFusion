"""MalFusion Guard logic: which connections deserve a question, and how an address is blocked.

No window code here, so everything can be tested. Privacy: country lookups are offline, and this
module only downloads public block lists. When the user signs in, guard_cloud.py sends the warnings
(not the other connections) to their MalFusion account.
"""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import psutil

from guard_os import windll

if getattr(sys, "frozen", False):  # inside the .exe the files sit in PyInstaller's folder
    GEO_TABLE = Path(sys._MEIPASS) / "geo" / "countries.bin.gz"
else:
    _SCANNER = Path(__file__).resolve().parent.parent / "malware_detection_platform" / "apps" / "scanner"
    sys.path.insert(0, str(_SCANNER))
    GEO_TABLE = _SCANNER / "geo" / "countries.bin.gz"
import geoip  # noqa: E402
import remote_tools  # noqa: E402

DATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "MalFusionGuard"
SITE = "https://malfusionguard.vercel.app"  # for a local test site: "http://127.0.0.1:8000"
RULE_PREFIX = "MalFusion Guard "
PROGRAM_MARK = "program "  # rule names: "MalFusion Guard 1.2.3.4" or "MalFusion Guard program C:\\x.exe"
RDP_PORT = 3389
SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
BLOCKLISTS = (
    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
)
# Folders any program can write to without administrator rights: where malware usually runs from.
USER_FOLDERS = re.compile(r"\\(temp|tmp|downloads|appdata|public|programdata|desktop)\\", re.I)


def is_public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def normalise(address: str) -> str:
    """'::ffff:1.2.3.4' -> '1.2.3.4'; also drops an IPv6 zone. Raises ValueError on anything else."""
    ip = ipaddress.ip_address(address.split("%")[0])
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def windows_country() -> str:
    """The country chosen in Windows' region settings, e.g. 'IN'."""
    try:
        buffer = ctypes.create_unicode_buffer(16)
        windll.kernel32.GetUserDefaultGeoName(buffer, 16)
        return buffer.value.upper() if len(buffer.value) == 2 else ""
    except (AttributeError, OSError):
        return ""


# ------------------------------------------------------------------ saved choices
class Store:
    def __init__(self, path: Path = DATA_DIR / "settings.json"):
        self.path = path
        self.data = {"home": "", "strict": False,
                     "allowed_ips": [], "allowed_programs": [],
                     "ask_links": True, "no_install": False, "asked_startup": False, "auto_update": True, "allowed_sites": [],
                     "light": False,  # light theme
                     "sound": True,  # with every new alert
                     "downloads": False, "banking": False}  # both need the user's consent, so off at first
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.data.update({k: v for k, v in saved.items() if k in self.data and type(v) is type(self.data[k])})
        except (OSError, ValueError, AttributeError):
            pass
        self.data["home"] = self.data["home"] or windows_country()

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(self.data, indent=1), encoding="utf-8")
        temp.replace(self.path)

    def allow(self, key: str, value: str):
        if value and value not in self.data[key]:
            self.data[key].append(value)
            self.save()


# ------------------------------------------------------------------ facts about a connection
STORE_APPS = Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles", r"C:\Program Files")) / "WindowsApps"


def signed_file(path: str) -> str:
    """The file that carries the signature. Microsoft Store apps are signed as a package, often not in each program;
    Windows protects their folder, so other programs cannot put or change files there."""
    try:
        package = Path(os.path.abspath(path)).relative_to(STORE_APPS).parts[0]
    except (ValueError, IndexError):
        return path
    signature = STORE_APPS / package / "AppxSignature.p7x"
    return str(signature) if signature.is_file() else path


class Signatures:
    """Authenticode status per program, cached until the file changes. PowerShell does the checking.

    A check that failed (PowerShell too slow, file in use) is not a result: it is tried again after UNSURE_SECONDS."""

    UNSURE_SECONDS = 20

    def __init__(self):
        self._cache = {}
        self._unsure = {}  # key -> when the check failed

    def _keep(self, key, found: tuple[bool | None, str]):
        if found[0] is None:
            self._unsure[key] = time.monotonic()
        else:
            self._cache[key] = found
            self._unsure.pop(key, None)

    def _open(self, key) -> bool:
        """Must this one be checked now?"""
        return key not in self._cache and time.monotonic() - self._unsure.get(key, -self.UNSURE_SECONDS) >= self.UNSURE_SECONDS

    def known(self, path: str) -> bool | None:
        """Like signed(), but never waits: None while the answer is not there yet."""
        return self._cache.get(self._key(path), (None, ""))[0]

    @staticmethod
    def _key(path: str):
        try:
            stat = os.stat(path)
        except OSError:
            return None
        return path.lower(), stat.st_mtime_ns, stat.st_size

    def signed(self, path: str) -> bool | None:
        """True = valid signature, False = none or broken, None = could not be checked."""
        return self.details(path)[0]

    def details(self, path: str) -> tuple[bool | None, str]:
        """(signed, publisher name)"""
        key = self._key(path)
        if key is None:
            return None, ""
        if self._open(key):
            self._keep(key, self._check([path])[0])
        return self._cache.get(key, (None, ""))

    def load_many(self, paths: list[str]):
        """Check many programs with one PowerShell: starting it takes longer than checking a file."""
        todo = {key: path for path in paths if (key := self._key(path)) and self._open(key)}
        keys = list(todo)
        for i in range(0, len(keys), 60):
            part = keys[i:i + 60]
            for key, found in zip(part, self._check([todo[k] for k in part])):
                self._keep(key, found)

    @staticmethod
    def _check(paths: list[str]) -> list[tuple[bool | None, str]]:
        # The paths travel in an environment variable, so a hostile file name cannot inject commands.
        # "|" cannot occur in a file name.
        unknown = [(None, "")] * len(paths)
        env = {**os.environ, "GUARD_FILES": "|".join(map(signed_file, paths))}
        env.pop("PSModulePath", None)  # a PowerShell 7 parent would otherwise break module loading
        try:
            out = subprocess.run(
                [str(SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"), "-NoProfile", "-NonInteractive",
                 "-Command", "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $env:GUARD_FILES -split '\\|' | "
                 "ForEach-Object { $s = Get-AuthenticodeSignature -LiteralPath $_; $n = if ($s.SignerCertificate) { "
                 "$s.SignerCertificate.GetNameInfo('SimpleName', $false) }; \"$($s.Status)|$n\" }"],
                env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=30 + 2 * len(paths),
                creationflags=NO_WINDOW).stdout
        except (OSError, subprocess.SubprocessError):
            return unknown
        rows = [line.strip().partition("|") for line in out.splitlines() if line.strip()]
        if len(rows) != len(paths):
            return unknown
        # "UnknownError" with a signer: signed, but by nobody that Windows trusts, for example with a self-made certificate.
        return [(None if status in ("", "UnknownError") and not name else status == "Valid", name if status == "Valid" else "")
                for status, _, name in rows]


class BlockList:
    """Known-bad addresses from public lists, refreshed daily and kept on disk for offline use."""

    def __init__(self, path: Path = DATA_DIR / "blocklist.txt"):
        self.path, self.addresses, self.networks = path, set(), []
        self.version = 0  # counts up with every new list

    def parse(self, text: str):
        addresses, networks = set(), []
        for line in text.splitlines():
            token = line.split("#")[0].strip()
            try:
                net = ipaddress.ip_network(token)
            except ValueError:
                continue
            if not net.is_global or net.prefixlen < 8:
                continue  # a damaged list must not flag the local network or half the internet
            if net.num_addresses == 1:
                addresses.add(str(net.network_address))
            else:
                networks.append(net)
        self.addresses, self.networks = addresses, networks
        self.version += 1

    def load(self):
        try:
            self.parse(self.path.read_text(encoding="utf-8"))
        except OSError:
            pass

    def refresh(self, max_age=86400) -> bool:
        try:
            if time.time() - self.path.stat().st_mtime < max_age:
                return True
        except OSError:
            pass
        parts = []
        for url in BLOCKLISTS:
            try:
                request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(request, timeout=20) as response:
                    parts.append(response.read(8 * 1024 * 1024).decode("utf-8", "replace"))
            except OSError:
                continue
        if not parts:
            return False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("\n".join(parts), encoding="utf-8")
        self.load()
        return True

    def __contains__(self, address: str) -> bool:
        if address in self.addresses:
            return True
        ip = ipaddress.ip_address(address)
        return any(ip in net for net in self.networks if net.version == ip.version)


# ------------------------------------------------------------------ decision
@dataclass
class Event:
    ip: str
    port: int
    program: str
    path: str
    pid: int
    country: str = ""
    foreign: bool = False
    level: str = "ok"  # ok | notice | warning | danger
    reasons: list[str] = field(default_factory=list)
    # address | remote (a remote-access program) | rdp (incoming Remote Desktop) | screen (bank page during remote
    # access) | link (a tracking link waits for a decision) | share (a website shows this screen to others) | download | startup
    kind: str = "address"
    tool: str = ""
    only_foreign: bool = False  # asked only because of "Ask about every foreign address"; nothing suspicious was found
    live: bool = False  # kind remote: someone is connecting now, not just "the program is running"
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    @property
    def ask(self) -> bool:
        return self.level in ("warning", "danger")


def judge(event: Event, home: str, strict: bool, listed: bool, signed: bool | None) -> Event:
    """Fill in country, level and reasons.

    danger  = the address is on a public list of malicious servers
    warning = foreign address AND (program without a valid signature, or strict mode)
    notice  = foreign address used by a signed program: listed in the window, no question
    """
    event.country = geoip.country(event.ip, GEO_TABLE)
    event.foreign = bool(home and event.country and event.country != home)
    if event.foreign:
        event.level = "notice"
        event.reasons.append(f"The address is registered in {event.country}, outside your country ({home}).")
        if signed is False:
            event.level = "warning"
            event.reasons.append("The program has no valid digital signature.")
            if USER_FOLDERS.search(event.path):
                event.reasons.append("It runs from a folder any program can write to, where malware often hides.")
        elif strict:
            event.level, event.only_foreign = "warning", True
            event.reasons.append("You asked to be warned about every foreign address.")
    if listed:
        event.level, event.only_foreign = "danger", False
        event.reasons.insert(0, "The address is on a public list of malicious servers.")
    return event


@dataclass
class Seen:
    last: float  # when this program was last connected to this address
    version: int  # of the list of malicious servers it was compared with
    listed: bool


class Monitor:
    """poll() returns an Event for every program/address pair that is new, was away for FORGET_SECONDS or is newly listed.

    It never waits. An event whose program must first be checked for a signature comes from settle() instead, which takes seconds."""

    FORGET_SECONDS = 600
    TRIES = 4  # for a signature check that fails

    def __init__(self, store: Store, blocklist: BlockList, signatures: Signatures):
        self.store, self.blocklist, self.signatures = store, blocklist, signatures
        self.seen: dict[tuple[str, str], Seen] = {}
        self.pending: list[tuple[Event, int]] = []  # (event, failed tries)
        self.lock = threading.Lock()

    def reset(self):
        with self.lock:
            self.seen.clear()
            self.pending.clear()

    def _new(self, key: tuple[str, str], ip: str) -> bool:
        now, version = time.monotonic(), self.blocklist.version
        with self.lock:
            known = self.seen.get(key)
            if known is None or now - known.last >= self.FORGET_SECONDS:
                self.seen[key] = Seen(now, version, ip in self.blocklist)
                return True
            known.last = now
            if known.version == version:
                return False
            before, known.version, known.listed = known.listed, version, ip in self.blocklist
            return known.listed and not before

    def _judge(self, event: Event, listed: bool, signed: bool | None) -> Event:
        judge(event, self.store.data["home"], self.store.data["strict"], listed, signed)
        if event.pid == os.getpid() and not listed:  # by process, not by name: a name can be copied
            event.level = "ok"
            event.reasons = ["This is MalFusion Guard itself."]
        elif self._allowed(event) and (event.ip in self.store.data["allowed_ips"] or not listed):
            event.level = "ok"
            event.reasons.append("You allowed this.")
        return event

    def _allowed(self, event: Event) -> bool:
        return event.ip in self.store.data["allowed_ips"] or event.path.lower() in self.store.data["allowed_programs"]

    def poll(self) -> list[Event]:
        events = []
        for conn in psutil.net_connections("inet"):
            if not conn.raddr or not conn.pid:
                continue
            try:
                ip = normalise(conn.raddr.ip)
            except ValueError:
                continue
            if not is_public(ip):
                continue
            try:
                process = psutil.Process(conn.pid)
                name = process.name()
            except psutil.Error:
                continue
            try:
                path = process.exe()
            except (psutil.Error, OSError):
                path = ""
            if not self._new(((path or name).lower(), ip), ip):
                continue
            event, listed = Event(ip, conn.raddr.port, name, path, conn.pid), ip in self.blocklist
            signed, country = self.signatures.known(path) if path else None, geoip.country(ip, GEO_TABLE)
            foreign = bool(self.store.data["home"] and country and country != self.store.data["home"])
            if path and signed is None and foreign and not listed and event.pid != os.getpid() and not self._allowed(event):
                with self.lock:
                    self.pending.append((event, 0))
            else:
                events.append(self._judge(event, listed, signed))
        return events

    def settle(self) -> list[Event]:
        """Judge the events that waited for a signature check."""
        with self.lock:
            waiting, self.pending = self.pending, []
        if not waiting:
            return []
        self.signatures.load_many(list(dict.fromkeys(event.path for event, _ in waiting)))
        events = []
        for event, tries in waiting:
            signed = self.signatures.known(event.path)
            if signed is None and tries + 1 < self.TRIES and os.path.isfile(event.path):
                with self.lock:
                    self.pending.append((event, tries + 1))
            else:
                events.append(self._judge(event, event.ip in self.blocklist, signed))
                if signed is None and event.level == "notice":
                    event.reasons.append("Its digital signature could not be checked.")
        return events


def first_start(name: str, path: str) -> float:
    """When the program that runs now was started; its oldest process counts. Infinity when it does not run."""
    times = []
    for pid in matching_pids(name, path):
        try:
            times.append(psutil.Process(pid).create_time())
        except psutil.Error:
            pass
    return min(times, default=float("inf"))


# ------------------------------------------------------------------ remote-access programs
def file_version_strings(path: str) -> list[str]:
    """Names in the file's version information: these survive renaming the file."""
    try:
        api = windll.version
        size = api.GetFileVersionInfoSizeW(path, None)
        if not size:
            return []
        buffer = ctypes.create_string_buffer(size)
        return remote_tools.version_strings(buffer.raw) if api.GetFileVersionInfoW(path, 0, size, buffer) else []
    except (AttributeError, OSError):
        return []


# Programs that write a line to their own log the moment somebody connects to this PC (not for outgoing sessions).
ULTRAVIEWER_ENDS = [Path(os.path.expandvars(rf"%{v}%\UltraViewer\ConnectionLog.log")) for v in ("ProgramFiles(x86)", "ProgramFiles")]
# product -> (pattern with the other side's id and perhaps name, log files)
SESSION_LOGS = {
    "AnyDesk": (re.compile(r"Accept request from (?P<id>\d+)"),
                (r"%APPDATA%\AnyDesk\ad.trace", r"%ProgramData%\AnyDesk\ad_svc.trace")),
    "UltraViewer": (re.compile(r"^[^|\r\n]+\|(?P<id>\d+)\|(?P<name>[^|\r\n]*)\|[^|\r\n]*\|[^|\r\n]+", re.M),
                    (r"%APPDATA%\UltraViewer\Connection_IN_Log.txt",)),
}


# RustDesk starts a second process with this argument when somebody connects, and only then.
SESSION_PROCESS = {"RustDesk": "--cm"}


class SessionLogs:
    """Notices new incoming sessions in those logs. What was written before the first look is ignored."""

    MAX_READ = 4 * 1024 * 1024

    def __init__(self, logs=None):
        self.logs = {tool: (pattern, [Path(os.path.expandvars(f)) for f in files])
                     for tool, (pattern, files) in (SESSION_LOGS if logs is None else logs).items()}
        self.offsets: dict[Path, int] = {}

    def reset(self):
        self.offsets.clear()

    def covers(self, tool: str) -> bool:
        """True when an incoming session of this program would be noticed, so that running alone needs no question."""
        files = [f for f in self.logs.get(tool, (None, []))[1] if f.parent.is_dir()]
        try:
            for file in files:
                if file.exists():
                    file.open("rb").close()
        except OSError:
            return False
        return bool(files)

    def open_session(self, tool: str, started: float) -> str:
        """Who was already connected before Guard looked for the first time, or ''. `started`: when the program was started."""
        files = [f for f in self.logs.get(tool, (None, []))[1] if f.is_file()]
        for file in files:
            try:
                with file.open("rb") as handle:
                    handle.seek(max(0, file.stat().st_size - self.MAX_READ))
                    text = handle.read().decode("latin-1")
                changed = file.stat().st_mtime
                finds = list(self.logs[tool][0].finditer(text))
                if not finds or changed < started:
                    continue
                if tool == "AnyDesk":
                    # "Session count: (1, 1)" after the request means open, 0 means closed. Times in this log are UTC.
                    when = re.search(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)[^\n]*$", text[:finds[-1].start()])
                    begun = datetime.fromisoformat(when[1]).replace(tzinfo=timezone.utc).timestamp() if when else 0
                    counts = re.findall(r"Session count: \(?(\d+)", text[finds[-1].end():])
                    if begun < started or not counts or counts[-1] == "0":
                        continue
                elif tool == "UltraViewer":
                    # Written when a session starts; the program's other log is written when one ends.
                    if any(end.stat().st_mtime >= changed for end in ULTRAVIEWER_ENDS if end.is_file()):
                        continue
                return self._who(tool, finds[-1])
            except (OSError, ValueError):
                continue
        return ""

    @staticmethod
    def _who(tool: str, match) -> str:
        who = match.groupdict()
        name = (who.get("name") or "").encode("latin-1").decode("utf-8", "replace").strip()[:60]
        return f"{name} ({tool} ID {who['id']})" if name else f"{tool} ID {who['id']}"

    def poll(self) -> dict[str, str]:
        """product -> who is connecting"""
        found = {}
        for tool, (pattern, files) in self.logs.items():
            for file in files:
                try:
                    size = file.stat().st_size
                except OSError:
                    size = 0
                start = self.offsets.setdefault(file, size)
                if size < start:  # the program started a new log
                    start = self.offsets[file] = 0
                if size == start:
                    continue
                try:
                    with file.open("rb") as handle:
                        handle.seek(max(start, size - self.MAX_READ))
                        start, data = handle.tell(), handle.read(self.MAX_READ)
                except OSError:
                    continue  # tried again at the next look
                # latin-1 keeps one character per byte, so positions in the text are positions in the file
                matches = list(pattern.finditer(text := data.decode("latin-1")))
                # A line that is only half written is read again next time.
                self.offsets[file] = start + max(text.rfind("\n") + 1, matches[-1].end() if matches else 0)
                if matches:
                    found[tool] = self._who(tool, matches[-1])
        return found


class RemoteWatch:
    """poll() returns an Event when someone connects with a remote-access program or by Remote Desktop.

    Programs whose incoming sessions cannot be seen are reported when they start instead, once per run."""

    def __init__(self, store: Store, logs: SessionLogs | None = None):
        self.store, self.logs = store, logs or SessionLogs()
        self.products: dict[str, tuple[str, bool]] = {}  # path -> (product or '', renamed)
        self.active: set[str] = set()
        self.first, self.session_pids = True, set()
        self.connected: list[Event] = []  # remote access that is on the internet right now, allowed or not
        self.lock = threading.Lock()

    def reset(self):
        with self.lock:
            self.active.clear()
            self.connected = []
            self.first, self.session_pids = True, set()
            self.logs.reset()

    @staticmethod
    def _session_process(tool: str, pid: int) -> bool:
        try:
            return tool in SESSION_PROCESS and SESSION_PROCESS[tool] in psutil.Process(pid).cmdline()[1:]
        except (psutil.Error, OSError):
            return False

    @staticmethod
    def _started(pid: int) -> float:
        try:
            return psutil.Process(pid).create_time()
        except (psutil.Error, OSError):
            return float("inf")

    def identify(self, name: str, path: str) -> tuple[str, bool]:
        key = (path or name).lower()
        if key not in self.products:
            by_name = remote_tools.match(name)
            by_version = remote_tools.match(*file_version_strings(path)) if path else ""
            self.products[key] = (by_version or by_name, bool(by_version and not by_name))
        return self.products[key]

    def poll(self) -> list[Event]:
        running, connections = {}, psutil.net_connections("inet")
        for process in psutil.process_iter(["pid", "name", "exe"]):
            name, path = process.info["name"] or "", process.info["exe"] or ""
            tool, renamed = self.identify(name, path)
            if tool:
                running.setdefault((path or name).lower(), (tool, renamed, name, path, []))[4].append(process.pid)
        with self.lock:
            sessions, already = self.logs.poll(), set()
            first, self.first = self.first, False
        now_pids = {pid for tool, _, _, _, pids in running.values() for pid in pids if self._session_process(tool, pid)}
        for tool, _, _, _, pids in running.values():
            if now_pids & set(pids) - self.session_pids:
                sessions.setdefault(tool, f"Someone using {tool}")
                already |= {tool} if first else set()
            elif first and tool in self.logs.logs and tool not in sessions:
                if who := self.logs.open_session(tool, min(map(self._started, pids))):
                    sessions[tool] = who
                    already.add(tool)
        self.session_pids = now_pids
        events, current, online = [], set(), []
        for key, (tool, renamed, name, path, pids) in running.items():
            current.add(key)
            event = Event("", 0, name, path, pids[0], level="warning", kind="remote", tool=tool)
            on_internet = any(c.pid in pids and c.raddr and is_public(c.raddr.ip.split("%")[0]) for c in connections)
            if on_internet:
                online.append(event)
            if key in self.active:
                continue
            event.reasons.append(f"{tool} can let another person see and control this screen.")
            if on_internet:
                event.reasons.append("It is connected to the internet now. That does not prove someone is watching.")
            if renamed:
                event.level = "danger"
                event.reasons.append(f"The file is really {tool} but was renamed to {name}, which can be a disguise.")
            elif self.logs.covers(tool) or tool in SESSION_PROCESS:
                event.level = "notice"
                event.reasons.append("Guard warns you when somebody connects.")
            if path and path.lower() in self.store.data["allowed_programs"]:
                event.level = "ok"
            events.append(event)
        for tool, who in sessions.items():
            parts = [(name, path, pids[0]) for t, _, name, path, pids in running.values() if t == tool]
            if not parts:
                continue
            on_internet = [(e.program, e.path, e.pid) for e in online if e.tool == tool]
            name, path, pid = (on_internet or parts)[0]
            allowed = any(p.lower() in self.store.data["allowed_programs"] for _, p, _ in parts if p)
            events.append(Event("", 0, name, path, pid, level="ok" if allowed else "danger", kind="remote", tool=tool,
                                live=True, reasons=[f"{who} is {'already connected' if tool in already else 'connecting'} to this PC.",
                                                    "They may see your screen and use your mouse and keyboard."]))
        for conn in connections:
            if conn.laddr and conn.laddr.port == RDP_PORT and conn.raddr and conn.status == psutil.CONN_ESTABLISHED:
                try:
                    ip = normalise(conn.raddr.ip)
                except ValueError:
                    continue
                key = "rdp:" + ip
                if key not in current:
                    event = Event(ip, conn.raddr.port, "Windows Remote Desktop", "", conn.pid or 0,
                                  geoip.country(ip, GEO_TABLE), level="danger", kind="rdp", tool="Remote Desktop",
                                  reasons=["Another computer is connected to this PC through Remote Desktop."])
                    online.append(event)
                    if key not in self.active:
                        events.append(event)
                current.add(key)
        with self.lock:
            self.active, self.connected = current, online
        return events


def matching_pids(name: str, path: str) -> list[int]:
    """Looked up again at the moment of closing, so a reused process number is never hit."""
    return [p.pid for p in psutil.process_iter(["name", "exe"])
            if (((p.info["exe"] or "").lower() == path.lower()) if path else p.info["name"] == name)]


def check_program_path(path: str) -> str:
    """Only an existing absolute file path that cannot change the meaning of the admin command."""
    if not os.path.isabs(path) or re.search(r'["%^!\r\n]', path) or not os.path.isfile(path):
        raise ValueError("this program path cannot be blocked safely")
    return path


def close_program(name: str, path: str, block: bool = False, wait: float = 20.0) -> tuple[bool, bool]:
    """Close every copy of the program and optionally cut its internet access. Returns (closed, blocked)."""
    if block:
        path = check_program_path(path)
    pids = matching_pids(name, path)
    for pid in pids:
        try:
            psutil.Process(pid).kill()
        except psutil.Error:
            pass  # belongs to Windows or another user: handled with the administrator prompt below
    time.sleep(0.5)
    left = matching_pids(name, path)
    commands = []
    if block and not rule_exists(PROGRAM_MARK + path):
        commands += [f'{SYSTEM32 / "netsh.exe"} advfirewall firewall add rule name="{RULE_PREFIX}{PROGRAM_MARK}{path}" '
                     f'dir={d} action=block program="{path}"' for d in ("out", "in")]
    if left:
        commands.append(f'{SYSTEM32 / "taskkill.exe"} /F ' + " ".join(f"/PID {int(pid)}" for pid in left))
    if commands and run_as_admin("/d /c " + " & ".join(commands)):
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            if not (set(left) & set(matching_pids(name, path))) and (not block or rule_exists(PROGRAM_MARK + path)):
                break
            time.sleep(0.5)
    # A service may restart itself; then the program is honestly reported as still running.
    return not matching_pids(name, path), block and rule_exists(PROGRAM_MARK + path)


# ------------------------------------------------------------------ Windows Firewall
def rule_name(ip: str) -> str:
    return RULE_PREFIX + normalise(ip)


def block_command(ip: str) -> str:
    """Arguments for cmd.exe: block the address in both directions, for every program."""
    ip = normalise(ip)  # raises on anything that is not a plain address, so nothing can be injected
    if not is_public(ip):
        raise ValueError("only public internet addresses can be blocked")
    netsh = str(SYSTEM32 / "netsh.exe")
    rules = [f'{netsh} advfirewall firewall add rule name="{rule_name(ip)}" dir={d} action=block remoteip={ip}'
             for d in ("out", "in")]
    return "/d /c " + " & ".join(rules)


def unblock_command(target: str) -> str:
    """`target` is an address, or "program <path>" as listed in the Blocked tab."""
    if target.startswith(PROGRAM_MARK):
        if re.search(r'["%^!\r\n]', target):
            raise ValueError("unexpected characters in the rule name")
        name = RULE_PREFIX + target
    else:
        name = rule_name(target)
    return f'/d /c {SYSTEM32 / "netsh.exe"} advfirewall firewall delete rule name="{name}"'


def run_as_admin(arguments: str, program: Path = SYSTEM32 / "cmd.exe") -> bool:
    """Windows shows its own administrator prompt. False when the user declines it."""
    return windll.shell32.ShellExecuteW(None, "runas", str(program), arguments, None, 0) > 32


def is_blocked(target: str) -> bool:
    return rule_exists(target if target.startswith(PROGRAM_MARK) else normalise(target))


def rule_exists(suffix: str) -> bool:
    result = subprocess.run([str(SYSTEM32 / "netsh.exe"), "advfirewall", "firewall", "show", "rule",
                             f"name={RULE_PREFIX}{suffix}"], capture_output=True, timeout=30, creationflags=NO_WINDOW)
    return result.returncode == 0


def blocked_addresses() -> list[str]:
    """Read back from Windows Firewall itself, so the list is right even after outside changes."""
    script = ("Get-NetFirewallRule -DisplayName ($env:GUARD_PREFIX + '*') -ErrorAction SilentlyContinue | "
              "ForEach-Object { $_.DisplayName }")
    env = {**os.environ, "GUARD_PREFIX": RULE_PREFIX}
    env.pop("PSModulePath", None)
    try:
        out = subprocess.run([str(SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"), "-NoProfile",
                              "-NonInteractive", "-Command", script], env=env, capture_output=True, text=True,
                             timeout=60, creationflags=NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return sorted({line.strip()[len(RULE_PREFIX):] for line in out.splitlines() if line.startswith(RULE_PREFIX)})


def change_block(ip: str, block: bool, wait: float = 20.0) -> bool:
    """Block or unblock, then confirm with the firewall. True only when the change really happened."""
    if is_blocked(ip) == block:
        return True
    if not run_as_admin(block_command(ip) if block else unblock_command(ip)):
        return False
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if is_blocked(ip) == block:
            return True
        time.sleep(0.5)
    return False
