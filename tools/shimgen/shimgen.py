#!/usr/bin/env python3
"""Shim generator: emits Objective-C++ shims from an api-diff report."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="mosaic-shimgen", description=__doc__)
    parser.add_argument("--diff", required=True, help="api-diff report (JSON)")
    parser.add_argument("--out-dir", default="generated/shims", help="output directory")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    with open(args.diff, encoding="utf-8") as handle:
        report = json.load(handle)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    mismatches = report.get("signature_mismatches", [])
    print(f"{len(mismatches)} signature mismatches queued for shim generation")
    print("shim emission not implemented yet")
    return 0


if __name__ == "__main__":
    sys.exit(main())
