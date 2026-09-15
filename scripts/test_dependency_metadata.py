#!/usr/bin/env python3

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import dependency_metadata as metadata


def report(*, sdk="10.3.0", arch="armv7", tools=None):
    return {"images": [{
        "platform": "iOS",
        "architecture": arch,
        "build": {
            "sdk": sdk,
            "minimumOS": "5.0.0",
            "tools": tools or [],
        },
    }]}


class DependencyMetadataTests(unittest.TestCase):
    def test_fingerprint_preserves_sdk_architecture_and_tools(self):
        value = metadata.fingerprint_from_image(report(tools=[
            {"name": "clang", "version": "15.1.0"},
        ])["images"][0])
        self.assertEqual(value.platform, "iOS")
        self.assertEqual(value.architecture, "armv7")
        self.assertEqual(value.sdk, "10.3.0")
        self.assertEqual(value.tools, (("clang", "15.1.0"),))
    def test_exact_sdk_architecture_and_tool_constraints_select_pack(self):
        fingerprint = metadata.BuildFingerprint(
            "iOS", "armv7", "10.3.0", "5.0.0", (("clang", "8.1.0"),))
        packs = [
            metadata.PackDescriptor("exact", "objc-abi", "iOS", ("armv7",),
                                    "10.3.0", (("clang", "8.1.0"),),
                                    "pack", "0" * 64, 0),
            metadata.PackDescriptor("wrong-sdk", "objc-abi", "iOS", ("armv7",),
                                    "11.0.0", (), "pack", "1" * 64, 0),
            metadata.PackDescriptor("wrong-arch", "objc-abi", "iOS", ("arm64",),
                                    "10.3.0", (), "pack", "2" * 64, 0),
        ]
        self.assertEqual([item.identifier for item in metadata.select_packs(packs, fingerprint)],
                         ["exact"])

    def test_sdk_and_xcode_build_constraints_require_bundle_provenance(self):
        base = metadata.BuildFingerprint("iOS", "arm64", "18.4.0", "13.0.0", ())
        pack = metadata.PackDescriptor(
            "exact-build", "api-availability", "iOS", ("arm64",), "18.4.0", (),
            "pack", "0" * 64, 0, sdk_build="22E238", xcode_build="16E140")
        self.assertEqual(metadata.select_packs([pack], base), [])
        enriched = metadata.enrich_fingerprint(
            base, {"sdk_build": "22E238", "xcode_build": "16E140"})
        self.assertEqual(metadata.select_packs([pack], enriched), [pack])

    def test_local_pack_is_verified_and_reused_from_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pack = root / "ios-10.3.mosaicabi"
            pack.write_bytes(b"MOSAIC-OBJC-ABI\t1\n")
            digest = hashlib.sha256(pack.read_bytes()).hexdigest()
            index = root / "index.json"
            index.write_text(json.dumps({"schemaVersion": 1, "packs": [{
                "id": "ios-10.3-arm32-objc",
                "kind": "objc-abi",
                "platform": "iOS",
                "architectures": ["armv7", "armv7s"],
                "sdk": "10.3.0",
                "url": pack.name,
                "sha256": digest,
                "size": pack.stat().st_size,
            }]}))
            cache = root / "cache"
            fingerprint, first = metadata.resolve_packs(
                report(), str(index), cache)
            self.assertEqual(fingerprint.sdk, "10.3.0")
            self.assertEqual(len(first), 1)
            self.assertFalse(first[0].cache_hit)
            self.assertEqual(first[0].path.read_bytes(), pack.read_bytes())
            pack.unlink()
            _, second = metadata.resolve_packs(report(), str(index), cache)
            self.assertTrue(second[0].cache_hit)

    def test_corrupt_cached_pack_is_rejected_without_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = b"verified"
            digest = hashlib.sha256(expected).hexdigest()
            cache = root / "cache"
            cache.mkdir()
            (cache / digest).write_bytes(b"corrupt")
            descriptor = metadata.PackDescriptor(
                "pack", "objc-abi", "iOS", ("armv7",), "10.3.0", (),
                str(root / "missing"), digest, len(expected))
            with self.assertRaises(FileNotFoundError):
                metadata.fetch_pack(descriptor, index_base=None, cache=cache)
            self.assertFalse((cache / digest).exists())

    def test_network_is_opt_in_and_https_only(self):
        with self.assertRaisesRegex(ValueError, "disabled"):
            metadata.load_index("https://example.invalid/index.json")
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            metadata.load_index("http://example.invalid/index.json", allow_network=True)

    def test_duplicate_pack_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "index.json"
            descriptor = {
                "id": "duplicate", "kind": "objc-abi", "platform": "iOS",
                "architectures": ["armv7"], "sdk": "10.3.0", "url": "p",
                "sha256": "0" * 64, "size": 0,
            }
            path.write_text(json.dumps({"schemaVersion": 1,
                                        "packs": [descriptor, descriptor]}))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                metadata.load_index(str(path))


if __name__ == "__main__":
    unittest.main()
