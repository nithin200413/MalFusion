"""Ask before a tracking or shortened link is opened, for every browser that follows the Windows proxy settings.

Windows gets the address of a small rule file (PAC) that Guard serves on this PC. It sends only the sites listed in
guard_links.py through Guard; all other traffic never passes here. Guard holds such a connection until the user decides,
then closes it or passes the bytes on unchanged. HTTPS stays encrypted from the browser to the website: Guard sees the
name of the site, not the rest of the link. When Guard is not running, browsers find no rule file and connect directly.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import select
import socket
import socketserver
import threading
import time
from urllib.parse import urlsplit

from guard_links import known
from guard_os import windll, winreg

PAC_NAME = "/malfusion-guard.pac"
SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
GRANT_SECONDS = 120  # after "Allow this time": enough for the page to load, or to reload it
BLOCK_SECONDS = 5  # browsers try again at once after a refused connection: that is not a new click
WAIT_SECONDS = 180
IDLE_SECONDS = 15  # an allowed connection without traffic is closed after GRANT_SECONDS, so that the next click asks again
ESTABLISHED = b"HTTP/1.1 200 Connection established\r\n\r\n"


def site(host: str) -> str:
    """The listed name that `host` belongs to: cdn.grabify.org -> grabify.org. '' when it is not listed."""
    parts = host.lower().rstrip(".").split(".")
    names = (".".join(parts[i:]) for i in reversed(range(len(parts))))
    return next((name for name in names if name in known["loggers"] or name in known["shorteners"]), "")


def listed(host: str) -> str:
    """'logger', 'shortener' or ''"""
    name = site(host)
    return "logger" if name in known["loggers"] else "shortener" if name else ""


def pac(port: int) -> str:
    names = json.dumps(dict.fromkeys(sorted(known["loggers"] | known["shorteners"]), 1))
    return ("var names = " + names + """;
function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.$/, "");
  while (host) {
    if (names.hasOwnProperty(host)) return "PROXY 127.0.0.1:""" + str(port) + """";
    var dot = host.indexOf(".");
    host = dot < 0 ? "" : host.slice(dot + 1);
  }
  return "DIRECT";
}
""")


# ------------------------------------------------------------------ Windows setting (this user only, no administrator)
class ProxySetting:
    def __init__(self, key: str = SETTINGS):
        self.key = key

    def _read(self, name: str):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.key) as key:
                return winreg.QueryValueEx(key, name)[0]
        except OSError:
            return None

    def ours(self) -> bool:
        url = str(self._read("AutoConfigURL") or "")
        return url.startswith("http://127.0.0.1:") and PAC_NAME in url

    def taken(self) -> bool:
        """Another proxy is in use, for example at a company. Guard must not replace it."""
        return bool(self._read("ProxyEnable")) or bool(self._read("AutoConfigURL") and not self.ours())

    def set(self, port: int) -> bool:
        if self.taken():
            return False
        version = hashlib.sha256(pac(port).encode()).hexdigest()[:8]  # a new address makes browsers read new names
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.key) as key:
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, f"http://127.0.0.1:{port}{PAC_NAME}?{version}")
        self._announce()
        return True

    def clear(self):
        if self.ours():
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.key, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, "AutoConfigURL")
            self._announce()

    def _announce(self):
        if self.key == SETTINGS:
            for option in (39, 37):  # INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH
                windll.wininet.InternetSetOptionW(None, option, None, 0)


# ------------------------------------------------------------------ the question and the connection
class Question:
    def __init__(self, host: str, url: str):
        self.host, self.site, self.url, self.kind = host, site(host), url, listed(host)  # url is "" for HTTPS: only the site is visible
        self.allowed: bool | None = None
        self.done = threading.Event()


class LinkAsker:
    """`ask(question)` is called from a worker thread; the window answers with decide(). `over(question)`: nobody answered in time."""

    def __init__(self, ask, passes=lambda host: False, setting: ProxySetting | None = None, connect=socket.create_connection,
                 light=lambda: False, over=lambda question: None):
        self.ask, self.passes, self.setting, self.connect = ask, passes, setting or ProxySetting(), connect
        self.light, self.over = light, over  # light: does the window use the light theme?
        self.lock = threading.Lock()
        self.open: dict[str, Question] = {}
        self.until: dict[str, tuple[float, bool]] = {}
        self.server = None

    @property
    def port(self) -> int:
        return self.server.server_address[1] if self.server else 0

    def start(self) -> bool:
        """False when another proxy is in use now. keep() takes over as soon as that one is gone."""
        if not self.server:
            asker = self

            class Handler(socketserver.BaseRequestHandler):
                def handle(self):
                    try:
                        asker._handle(self.request)
                    except (OSError, ValueError):
                        pass

            class Server(socketserver.ThreadingTCPServer):
                daemon_threads, block_on_close = True, False

            self.server = Server(("127.0.0.1", 0), Handler)
            threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self.setting.set(self.port)

    def keep(self) -> str:
        """Called every few seconds: '' while switched off, "on", or "taken" while another proxy is in use. Other programs
        and VPNs change or delete this setting; without looking again, Guard would silently stop asking."""
        if not self.server:
            return ""
        if self.setting.taken():
            self.setting.clear()  # only if it is ours: the other proxy must get its traffic
            return "taken"
        return "on" if self.setting.ours() or self.setting.set(self.port) else "taken"

    def refresh(self):
        """Tell the browsers that there are new names."""
        if self.server and self.setting.ours():
            self.setting.set(self.port)

    def stop(self):
        self.setting.clear()
        if self.server:
            server, self.server = self.server, None
            server.shutdown()
            server.server_close()

    def decide(self, question: Question, allowed: bool):
        with self.lock:
            if question.done.is_set():
                late = question.allowed is not allowed
                if not (late and allowed):
                    return
            question.allowed = allowed
            self.until[question.site] = (time.monotonic() + (GRANT_SECONDS if allowed else BLOCK_SECONDS), allowed)
            self.open.pop(question.site, None)
            question.done.set()

    def _allowed(self, host: str, url: str) -> bool:
        if self.passes(host):
            return True
        name = site(host)  # one answer for the whole site: a page also loads parts from cdn.<site>
        with self.lock:
            until, answer = self.until.get(name, (0, False))
            if time.monotonic() < until:
                return answer
            question = self.open.get(name)
            new = question is None
            if new:
                question = self.open[name] = Question(host, url)
        if new:
            self.ask(question)
        if not question.done.wait(WAIT_SECONDS):
            self.decide(question, False)
            if new:
                self.over(question)
        return bool(question.allowed)

    def _handle(self, client: socket.socket):
        client.settimeout(15)
        head = b""
        while b"\r\n\r\n" not in head:
            part = client.recv(65536)
            if not part or len(head) > 65536:
                return
            head += part
        head, rest = head.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        if target.split("?")[0] == PAC_NAME:
            return self._answer(client, "200 OK", "application/x-ns-proxy-autoconfig", pac(self.port))
        tunnel = method == "CONNECT"
        parts = urlsplit("//" + target if tunnel else target)
        host, port = (parts.hostname or "").rstrip("."), parts.port or (443 if tunnel else 80)
        # Never a general proxy: only the listed sites, only the web ports.
        if not listed(host) or port not in (80, 443) or (not tunnel and parts.scheme != "http"):
            return self._answer(client, "403 Forbidden", "text/plain", "Not a site that MalFusion Guard asks about.")
        if not self._allowed(host, "" if tunnel else target):
            if tunnel:
                # Refused with TLS "access denied" by Guard itself. After a plain proxy error, browsers reload the page by
                # themselves after 1, 5 and 30 seconds, and each time would be a new question.
                client.sendall(ESTABLISHED)
                if rest or client.recv(65536):
                    client.sendall(bytes([21, 3, 3, 0, 2, 2, 49]))
                return
            colors = "background:#f3f8f7;color:#071413" if self.light() else "background:#050707;color:#f4fcfb"
            return self._answer(client, "403 Forbidden", "text/html", "<!doctype html><title>Blocked</title><body style='font:18px "
                                f"Segoe UI,sans-serif;{colors};padding:40px'><h1>Blocked by MalFusion Guard"
                                "</h1><p>The link was not opened. Nothing was sent to it.</p>")
        try:
            site = self.connect((host, port), timeout=15)
        except OSError:
            return self._answer(client, "502 Bad Gateway", "text/plain", "The website did not answer.")
        with site:
            if tunnel:
                client.sendall(ESTABLISHED)
                site.sendall(rest)
            else:
                path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                kept = [line for line in lines[1:] if not line.lower().startswith(("proxy-", "connection:"))]
                # One request per connection, so that a second one cannot slip past the question.
                site.sendall("\r\n".join([f"{method} {path} HTTP/1.1", *kept, "Connection: close", "", ""]).encode("latin-1") + rest)
            self._relay(client, site, lambda: self._granted(host))

    def _granted(self, host: str) -> bool:
        with self.lock:
            until, answer = self.until.get(site(host), (0, False))
        return answer and time.monotonic() < until or self.passes(host)

    @staticmethod
    def _answer(client, status: str, kind: str, text: str):
        body = text.encode()
        client.sendall(f"HTTP/1.1 {status}\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {len(body)}\r\n"
                       "Cache-Control: no-store\r\nConnection: close\r\n\r\n".encode() + body)

    @staticmethod
    def _relay(client, site, granted=lambda: True):
        last = [time.monotonic()]  # of any traffic, in either direction

        def copy(source, target):
            try:
                while True:
                    if not select.select([source], [], [], 5)[0]:
                        if time.monotonic() - last[0] >= (300 if granted() else IDLE_SECONDS):
                            break
                        continue
                    data = source.recv(65536)
                    if not data:
                        break
                    last[0] = time.monotonic()
                    target.sendall(data)
            except (OSError, ValueError):  # ValueError: closed by the other direction
                pass
            for end in (source, target):
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        client.settimeout(300)
        site.settimeout(300)
        up = threading.Thread(target=copy, args=(client, site), daemon=True)
        up.start()
        copy(site, client)
        up.join(5)
