"""Update Guard by itself. An update is a program that will run on this PC, so nothing is taken on trust:

- only MalFusion's own website is asked, also when the account is on another server;
- the file must come from the project's GitHub releases and have exactly the size and SHA-256 the website names;
- the new program must first show that it can open its window; only then does it take the place of the old one.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import urllib.request
from pathlib import Path

import guard_install as setup
from guard_core import DATA_DIR, SITE

RELEASES = "https://github.com/nithin200413/MalFusion/releases/"
FILE = DATA_DIR / "update" / "MalFusionGuard.exe"
MAX_BYTES = 200 * 1024 * 1024


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise OSError("the download was sent to an unsafe address")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def offered(info: dict) -> dict | None:
    """The update in the website's answer, when it is newer and complete."""
    version, url, digest, size = (info.get(k) for k in ("version", "url", "sha256", "size"))
    if not (isinstance(version, str) and setup.newer(version) and isinstance(url, str) and url.startswith(RELEASES) and ".." not in url
            and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) and type(size) is int and 0 < size <= MAX_BYTES):
        return None
    return {"version": version, "url": url, "sha256": digest, "size": size}


def download(update: dict, file: Path = FILE, opener=None, progress=lambda percent: None) -> bool:
    """True when the complete, correct file is in place."""
    opener = opener or urllib.request.build_opener(_HttpsOnly)
    file.parent.mkdir(parents=True, exist_ok=True)
    part, digest, size = file.with_suffix(".part"), hashlib.sha256(), 0
    try:
        with opener.open(urllib.request.Request(update["url"], headers={"User-Agent": "MalFusionGuard"}), timeout=60) as answer, \
                part.open("wb") as handle:
            while data := answer.read(1024 * 256):
                size += len(data)
                if size > update["size"]:
                    break
                digest.update(data)
                handle.write(data)
                progress(size * 100 // update["size"])
        if size != update["size"] or digest.hexdigest() != update["sha256"]:
            return False
        part.replace(file)
        return True
    except (OSError, ValueError):
        return False
    finally:
        part.unlink(missing_ok=True)


def intact(update: dict, file: Path = FILE) -> bool:
    try:
        return hashlib.sha256(file.read_bytes()).hexdigest() == update["sha256"]
    except OSError:
        return False


def works(file: Path = FILE, wait: float = 90) -> bool:
    """Start the new program once with --selfcheck: it opens a hidden window and ends with code 0."""
    try:
        process = subprocess.Popen([str(file), "--selfcheck"], env=setup.clean_environment(), cwd=str(file.parent))
    except OSError:
        return False
    try:
        return process.wait(wait) == 0
    except subprocess.TimeoutExpired:  # for example an error message that waits for a click
        subprocess.run([str(setup.SYSTEM32 / "taskkill.exe"), "/F", "/T", "/PID", str(process.pid)], capture_output=True,
                       creationflags=setup.NO_WINDOW)
        return False


def prepare(update: dict, progress=lambda percent: None) -> bool:
    return (intact(update) or download(update, progress=progress)) and works() and intact(update)


def start(hidden: bool):
    """The new program closes this one, copies itself into place and starts from there."""
    setup.launch(FILE, "--update", *(["--tray"] if hidden else []))
