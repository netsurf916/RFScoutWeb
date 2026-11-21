#!/usr/bin/env python3
"""Refresh the analyzer's embedded copies of RFScout firmware reference data.

    python3 tools/sync_firmware_data.py --rfscout ../RFScout

Copies data/surveillance_signatures.csv from an RFScout checkout and
downloads the IEEE MA-L, MA-M, MA-S and IAB registries (the sources the
firmware's tools/update_oui.py uses) into internal/analysis/data/. Bump
analysis.Version afterwards so archived captures are reanalyzed.
"""

import argparse
import csv
import gzip
import io
import pathlib
import re
import shutil
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
DATA = ROOT / "internal" / "analysis" / "data"
REGISTRIES = [
    ("https://standards-oui.ieee.org/oui/oui.csv", 6, 24),
    ("https://standards-oui.ieee.org/oui28/mam.csv", 7, 28),
    ("https://standards-oui.ieee.org/iab/iab.csv", 9, 36),
    ("https://standards-oui.ieee.org/oui36/oui36.csv", 9, 36),  # MA-S wins over IAB
]
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) rfscoutweb-sync"


def clean(name: str) -> str:
    name = re.sub(r"[\t\r\n\"\\]", " ", name).strip()
    return re.sub(r"\s+", " ", name) or "Unknown"


def download(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8-sig")
        except Exception:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    raise RuntimeError("unreachable")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rfscout", required=True, help="path to an RFScout checkout")
    ap.add_argument("--skip-ieee", action="store_true")
    args = ap.parse_args()

    src = pathlib.Path(args.rfscout) / "data" / "surveillance_signatures.csv"
    shutil.copyfile(src, DATA / "surveillance_signatures.csv")
    print(f"copied {src}")

    if args.skip_ieee:
        return
    entries: dict[tuple[int, int], str] = {}
    for url, digits, bits in REGISTRIES:
        n = 0
        for row in csv.DictReader(io.StringIO(download(url))):
            a = row.get("Assignment", "").replace("-", "").strip()
            if len(a) != digits:
                continue
            entries[(bits, int(a, 16))] = clean(row.get("Organization Name", ""))
            n += 1
        print(f"{url}: {n}")
    with gzip.open(DATA / "ieee_oui.tsv.gz", "wt", encoding="utf-8", compresslevel=9) as out:
        for (bits, prefix), name in sorted(entries.items()):
            width = bits // 4
            out.write(f"{bits}\t{prefix:0{width}X}\t{name}\n")
    print(f"wrote {len(entries)} IEEE prefixes")


if __name__ == "__main__":
    main()
