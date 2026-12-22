"""Build the offline IP -> country table from the five regional internet registries' public files.

    python build_geo_table.py

The country is where the address block is REGISTERED, which can differ from where a server stands.
"""
import gzip
import ipaddress
import struct
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REGISTRIES = ("arin", "ripencc", "apnic", "lacnic", "afrinic")
# RIPE and APNIC both mirror every registry's file, so one unreachable server is not fatal.
MIRRORS = ("https://ftp.ripe.net/pub/stats/{0}/delegated-{0}-extended-latest",
           "https://ftp.apnic.net/stats/{1}/delegated-{0}-extended-latest")
OUT = Path(__file__).resolve().parent / "malware_detection_platform" / "apps" / "scanner" / "geo" / "countries.bin.gz"


def fetch(registry):
    folder = "ripe-ncc" if registry == "ripencc" else registry  # APNIC's folder name differs
    error = None
    for mirror in MIRRORS:
        try:
            with urllib.request.urlopen(mirror.format(registry, folder), timeout=15) as response:
                return response.read().decode("ascii", "replace")
        except OSError as exc:
            error = exc
    raise SystemExit(f"could not download the {registry} file: {error}")


def main():
    with ThreadPoolExecutor(5) as pool:
        texts = list(pool.map(fetch, REGISTRIES))
    v4, v6 = [], []
    for text in texts:
        for line in text.splitlines():
            p = line.split("|")
            if len(p) < 7 or p[6] not in ("allocated", "assigned") or len(p[1]) != 2:
                continue
            if p[2] == "ipv4":
                start = int(ipaddress.IPv4Address(p[3]))
                v4.append((start, start + int(p[4]), p[1]))
            elif p[2] == "ipv6":  # only the top 64 bits are kept: no registry block is smaller
                start = int(ipaddress.IPv6Address(p[3])) >> 64
                v6.append((start, start + (1 << max(0, 64 - int(p[4]))), p[1]))
    out = [b"GEO1"]
    for rows, fmt in ((v4, "<II2s"), (v6, "<QQ2s")):
        merged = []
        for start, end, cc in sorted(rows):
            if merged and merged[-1][2] == cc and merged[-1][1] == start:
                merged[-1][1] = end
            else:
                merged.append([start, end, cc])
        out.append(struct.pack("<I", len(merged)))
        # last address (end - 1) so that the top of the range still fits the integer size
        out.extend(struct.pack(fmt, s, e - 1, cc.encode()) for s, e, cc in merged)
        print(len(rows), "->", len(merged), "ranges")
    if len(v4) < 100_000:
        sys.exit("registry data looks incomplete; table not written")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(gzip.compress(b"".join(out), 9, mtime=0))
    print(OUT, OUT.stat().st_size)


if __name__ == "__main__":
    main()
