"""Download the public source snapshots used by the ICS threat-intelligence project.

All sources are public.  The script downloads meta-data only; it never downloads
or executes exploit code.  Rerunning with --force refreshes the local snapshots.
"""
from __future__ import annotations

import argparse
import json
import shutil
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from config import DATA_RAW

SOURCES = {
    "csaf_develop.zip": "https://github.com/cisagov/CSAF/archive/refs/heads/develop.zip",
    "ics_advisory_project.zip": "https://github.com/icsadvprj/ICS-Advisory-Project/archive/refs/heads/master.zip",
    "kev.json": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "exploitdb.csv": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
    "msf.zip": "https://github.com/rapid7/metasploit-framework/archive/refs/heads/master.zip",
    "attack_stix.zip": "https://github.com/mitre-attack/attack-stix-data/archive/refs/heads/master.zip",
}
HEADERS = {"User-Agent": "ICS-Threat-Intelligence-Course-Project/1.0"}


def download(url: str, dest: Path, force: bool = False):
    if dest.exists() and not force and dest.stat().st_size > 0:
        print(f"skip {dest.name} ({dest.stat().st_size / 1024 / 1024:.1f} MB)")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"download {url} -> {dest.name}")
    req = urllib.request.Request(url, headers=HEADERS)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(req, timeout=120) as response, open(tmp, "wb") as fh:
        shutil.copyfileobj(response, fh, length=1024 * 1024)
    tmp.replace(dest)
    print(f"  {dest.stat().st_size / 1024 / 1024:.1f} MB")


def extract_advisory_csv(force: bool = False):
    """Copy the master advisory CSV out of the downloaded archive."""
    archive = DATA_RAW / "ics_advisory_project.zip"
    target = DATA_RAW / "ics_advisory_master.csv"
    if target.exists() and not force:
        print(f"skip {target.name}")
        return
    with zipfile.ZipFile(archive) as zf:
        names = [n for n in zf.namelist() if n.endswith("CISA_ICS_ADV_Master.csv")]
        if not names:
            raise RuntimeError("CISA_ICS_ADV_Master.csv not found in the archive")
        with zf.open(names[0]) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
    print(f"extracted {target.name}")


def main():
    parser = argparse.ArgumentParser(description="Download public ICS threat-intelligence sources")
    parser.add_argument("--download", action="store_true", help="download the raw snapshots")
    parser.add_argument("--force", action="store_true", help="overwrite existing files")
    args = parser.parse_args()
    DATA_RAW.mkdir(parents=True, exist_ok=True)
    if args.download:
        for name, url in SOURCES.items():
            download(url, DATA_RAW / name, force=args.force)
        extract_advisory_csv(force=args.force)
        meta = {
            "downloaded_at": datetime.now(timezone.utc).isoformat(),
            "sources": SOURCES,
            "notes": "Only public metadata is downloaded; exploit code is not executed.",
        }
        (DATA_RAW / "collection_meta.json").write_text(
            json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print("Download complete. Run: python src/preprocess.py")
    else:
        print("Nothing downloaded. Use --download to fetch the public snapshots.")


if __name__ == "__main__":
    main()
