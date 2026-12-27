"""python write_info.py dist/MalFusionGuard.exe   Tell the website about this build (used by build.ps1)."""
import hashlib
import json
import sys
from pathlib import Path

import guard_links as links
from guard_install import VERSION
from guard_update import RELEASES

INFO = Path(__file__).resolve().parent.parent / "malware_detection_platform" / "apps" / "devices" / "guard_info.json"

RELEASED = INFO.with_name("guard_releases.json")  # version -> SHA-256; the website never calls these files malware

if __name__ == "__main__":
    data = Path(sys.argv[1]).read_bytes()
    old = json.loads(INFO.read_text(encoding="utf-8")) if INFO.is_file() else {}
    # Names added directly in guard_info.json reach every Guard without a new build, so they are kept.
    INFO.write_text(json.dumps({
        "version": VERSION, "url": f"{RELEASES}download/guard-v{VERSION}/MalFusionGuard.exe",
        "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
        "loggers": sorted({*links.DOMAINS, *old.get("loggers", [])}),
        "shorteners": sorted({*links.SHORTENERS, *old.get("shorteners", [])})}, indent=1) + "\n", encoding="utf-8")
    released = json.loads(RELEASED.read_text(encoding="utf-8")) if RELEASED.is_file() else {}
    released[VERSION] = hashlib.sha256(data).hexdigest()
    RELEASED.write_text(json.dumps(released, indent=1) + "\n", encoding="utf-8")
    print(f"guard_info.json: version {VERSION}, {len(data)} bytes")
