"""Run the preprocessing, analysis, chart and dashboard stages in order."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--collect", action="store_true", help="download raw snapshots first")
    parser.add_argument("--force", action="store_true", help="force re-download")
    args = parser.parse_args()
    if args.collect:
        cmd = [sys.executable, str(SRC / "collect.py"), "--download"]
        if args.force:
            cmd.append("--force")
        subprocess.run(cmd, check=True, cwd=ROOT)
    raw_files = ["csaf_develop.zip", "ics_advisory_master.csv", "kev.json",
                 "exploitdb.csv", "msf.zip", "attack_stix.zip"]
    raw_ready = all((ROOT / "data/raw" / f).exists() for f in raw_files)
    stages = ["analysis.py", "charts.py", "dashboard.py"]
    if raw_ready:
        stages.insert(0, "preprocess.py")
    else:
        print("Raw snapshots not found; using the included data/processed files.", flush=True)
    for name in stages:
        print(f"\n=== running {name} ===", flush=True)
        subprocess.run([sys.executable, str(SRC / name)], check=True, cwd=ROOT)


if __name__ == "__main__":
    main()
