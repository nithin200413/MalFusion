"""Connection to the MalFusion website: code sign-in, file scans and alert reports.

The password never enters this program. The website hands out a token for this PC, which is stored
encrypted for the current Windows user (DPAPI) and is only ever sent to the site it came from.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import http.server
import json
import os
import secrets
import socket
import threading
import urllib.error
import urllib.request
from ctypes import wintypes
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from guard_core import DATA_DIR, Event
from guard_os import windll

SCAN_TYPES = (".apk", ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv")


class CloudError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(function: str, data: bytes) -> bytes:
    source, result = _Blob(len(data), ctypes.create_string_buffer(data, len(data))), _Blob()
    if not getattr(windll.crypt32, function)(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise OSError("Windows could not protect the sign-in data")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        windll.kernel32.LocalFree(result.data)


def clean_server(text: str) -> str:
    """'https://host' for a usable site address. Plain http is accepted only for this PC itself."""
    text = text.strip()
    if "://" not in text:
        text = ("http://" if text.split(":")[0].split("/")[0] in ("localhost", "127.0.0.1") else "https://") + text
    parts = urlsplit(text)
    try:
        port = parts.port
    except ValueError:
        raise CloudError("That web address is not valid.") from None
    if not parts.hostname or parts.username or parts.scheme not in ("http", "https"):
        raise CloudError("That web address is not valid.")
    if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1"):
        raise CloudError("The web address must start with https://")
    return f"{parts.scheme}://{parts.hostname}" + (f":{port}" if port else "")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect must never carry the token to another site


class BrowserLogin:
    """Waits on this PC for the browser to bring the answer of the website's Allow page.

    Only an answer with this attempt's secret `state` counts. The code in it is useless to other programs, because the
    website gives the token only together with `verifier`, which stays in this process until then."""

    def __init__(self, server: str):
        self.server, self.state, self.verifier = server, secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        self.code, self.error, self.done = "", "", threading.Event()
        login = self

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                parts = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                if parts.path != "/signed-in" or not hmac.compare_digest(query.get("state", "").encode(), login.state.encode()):
                    self.send_error(404)
                    return
                if not login.done.is_set():
                    login.code = query.get("code", "")
                    login.error = "" if login.code else "Sign-in was denied on the website."
                    login.done.set()
                login.finished.wait(20)  # so that the page tells what really happened
                self.send_response(302)
                self.send_header("Location", f"{login.server}/device/connected?ok={int(login.ok)}")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass
        self.ok, self.finished = False, threading.Event()
        self._web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
        self._web.daemon_threads = True
        threading.Thread(target=self._web.serve_forever, daemon=True).start()
        self.page = f"{server}/device/connect?" + urlencode({
            "port": self._web.server_address[1], "state": self.state, "name": socket.gethostname(),
            "challenge": hashlib.sha256(self.verifier.encode()).hexdigest()})

    def close(self, ok: bool = False):
        self.ok = ok
        self.finished.set()
        self._web.shutdown()
        self._web.server_close()


class Cloud:
    def __init__(self, path: Path = DATA_DIR / "account.bin"):
        self.path = path
        self.server = self.username = self.token = ""
        self._opener = urllib.request.build_opener(_NoRedirect)
        try:
            saved = json.loads(_dpapi("CryptUnprotectData", path.read_bytes()))
            self.server, self.username, self.token = saved["server"], saved["username"], saved["token"]
        except (OSError, ValueError, KeyError, AttributeError):
            pass

    @property
    def signed_in(self) -> bool:
        return bool(self.token)

    def _call(self, path: str, body=None, server: str = "", timeout: float = 30) -> tuple[int, dict]:
        raw = isinstance(body, bytes)
        headers = {"Content-Type": "application/octet-stream" if raw else "application/json",
                   "User-Agent": "MalFusionGuard"}
        token = "" if server else self.token
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request((server or self.server) + path, method="POST", headers=headers,
                                         data=body if raw else json.dumps(body or {}).encode())
        try:
            with self._opener.open(request, timeout=timeout) as response:
                status, text = response.status, response.read(1024 * 1024)
        except urllib.error.HTTPError as exc:
            status, text = exc.code, exc.read(1024 * 1024)
        except OSError:
            raise CloudError("Could not reach the website. Check the address and your connection.") from None
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if status >= 400 or not isinstance(data, dict):
            if status == 401 and token and token == self.token:
                self.forget()
            message = data.get("error") if isinstance(data, dict) else None
            raise CloudError(str(message or f"The website did not answer as expected ({status})."), status)
        return status, data

    def info(self, server: str) -> dict:
        """Newest version of Guard and the lists of link sites. Public: no token and nothing about this PC is sent."""
        request = urllib.request.Request(clean_server(server) + "/api/v1/guard/info", headers={"User-Agent": "MalFusionGuard"})
        try:
            with self._opener.open(request, timeout=20) as response:
                data = json.loads(response.read(1024 * 1024))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    # -------------------------------------------------------------- sign-in
    def start(self, server: str) -> dict:
        server = clean_server(server)
        _, data = self._call("/api/v1/device/start", {"name": socket.gethostname()}, server=server)
        # The page address is built here, so a wrong server cannot make Guard open some other site. It does not
        # contain the code: typing it proves that the person at the website can see this PC.
        return {"server": server, "device_code": data["device_code"], "user_code": data["user_code"],
                "page": f"{server}/device",
                "interval": min(max(int(data.get("interval", 3)), 1), 30),
                "expires_in": min(int(data.get("expires_in", 600)), 1800)}

    def poll(self, login: dict) -> bool:
        """True once the code was approved. Raises CloudError when it was refused or has expired."""
        status, data = self._call("/api/v1/device/token", {"device_code": login["device_code"]}, server=login["server"])
        if status != 200:
            return False
        self._keep(login["server"], data)
        return True

    def finish(self, login: BrowserLogin):
        """Exchange the browser's answer for the token of this PC."""
        if login.error:
            raise CloudError(login.error)
        status, data = self._call("/api/v1/device/token", {"device_code": login.code, "verifier": login.verifier},
                                  server=login.server)
        if status != 200:
            raise CloudError("The website did not finish the sign-in. Try again.")
        self._keep(login.server, data)

    def _keep(self, server: str, data: dict):
        self.server, self.username, self.token = server, str(data["username"]), str(data["token"])
        blob = json.dumps({"server": self.server, "username": self.username, "token": self.token}).encode()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(_dpapi("CryptProtectData", blob))

    def forget(self):
        self.username = self.token = ""
        self.path.unlink(missing_ok=True)

    def sign_out(self):
        try:
            self._call("/api/v1/device/signout", timeout=8)
        except CloudError:
            pass  # still sign out here; the PC can also be removed on the website
        self.forget()

    def ended(self) -> str:
        """The website's reason when this PC is signed out there, else ''. Being offline does not lock the app."""
        try:
            self._call("/api/v1/device/check", timeout=10)
        except CloudError as exc:
            return str(exc) if exc.status == 401 else ""
        return ""

    # -------------------------------------------------------------- results
    def scan_file(self, path: str, progress=lambda fraction: None) -> dict:
        """Upload a file, wait for the verdict. The website deletes the file after the analysis."""
        if not path.lower().endswith(SCAN_TYPES):
            raise CloudError("Choose an .apk, .exe, .dll or .sys file.")
        base = "/api/v1/device/upload/"
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as handle:
                _, info = self._call(base + "init", {"file_name": os.path.basename(path), "size": size})
                upload = quote(str(info["upload_id"]), safe="")
                try:
                    for index in range(info["chunk_count"]):
                        self._call(f"{base}{upload}/chunk/{index}", handle.read(info["chunk_bytes"]), timeout=120)
                        progress((index + 1) / info["chunk_count"])
                except (CloudError, OSError):
                    try:
                        self._call(f"{base}{upload}/cancel")
                    except CloudError:
                        pass
                    raise
        except OSError as exc:
            raise CloudError(f"The file could not be read ({exc.strerror or 'error'}).") from None
        _, done = self._call(f"{base}{upload}/finish", timeout=300)
        return {"name": os.path.basename(path), "verdict": done["classification"], "risk": done["risk_score"],
                "url": f"{self.server}/scan/result/{quote(str(done['scan_id']), safe='')}"}

    def report(self, event: Event, action: str):
        self._call("/api/v1/device/alerts", {
            "event_id": event.event_id, "kind": {"share": "remote", "link": "address"}.get(event.kind, event.kind), "level": event.level, "action": action,
            "program": event.program, "tool": event.tool, "ip": event.ip, "country": event.country})
