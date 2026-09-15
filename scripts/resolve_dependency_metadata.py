#!/usr/bin/env python3
"""Resolve verified on-demand metadata packs for a Dependency Engine report."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import dependency_metadata as metadata
from apple_bundle_metadata import read_provenance


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path,
                        help="JSON emitted by mosaic-deps inspect --json")
    parser.add_argument("--index", required=True,
                        help="local metadata index path or HTTPS URL")
    parser.add_argument("--cache", type=Path,
                        default=Path.home() / ".cache/mosaic/metadata")
    parser.add_argument("--allow-network", action="store_true",
                        help="allow HTTPS metadata index/pack downloads")
    parser.add_argument("--bundle", type=Path,
                        help="optional .app bundle for DTXcode/DTSDK provenance")
    args = parser.parse_args()

    report = json.loads(args.report.read_text(encoding="utf-8"))
    fingerprint = metadata.fingerprint_from_image(report["images"][0])
    provenance = read_provenance(args.bundle) if args.bundle else None
    if provenance is not None:
        fingerprint = metadata.enrich_fingerprint(fingerprint, provenance.as_dict())
    index, base = metadata.load_index(args.index, allow_network=args.allow_network)
    packs = [metadata.fetch_pack(pack, index_base=base, cache=args.cache,
                                 allow_network=args.allow_network)
             for pack in metadata.select_packs(index, fingerprint)]
    output = {
        "schemaVersion": 1,
        "fingerprint": {
            "platform": fingerprint.platform,
            "architecture": fingerprint.architecture,
            "sdk": fingerprint.sdk,
            "minimumOS": fingerprint.minimum_os,
            "tools": dict(fingerprint.tools),
            "sdkBuild": fingerprint.sdk_build,
            "xcodeBuild": fingerprint.xcode_build,
        },
        "bundleProvenance": provenance.as_dict() if provenance else None,
        "packs": [
            {
                "id": item.descriptor.identifier,
                "kind": item.descriptor.kind,
                "path": str(item.path),
                "cacheHit": item.cache_hit,
                "sha256": item.descriptor.sha256,
            }
            for item in packs
        ],
    }
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
