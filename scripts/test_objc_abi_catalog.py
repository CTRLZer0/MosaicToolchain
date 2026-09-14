#!/usr/bin/env python3
"""Contracts for ARM32 Objective-C ABI catalog authoring."""

import pathlib
import struct
import tempfile
import unittest

import generate_objc_abi_catalog as generator
import objc_abi_catalog as catalog
import objc_abi_store as store


class FakeOracle:
    seen_headers: list[pathlib.Path] = []
    encoded_batches: list[list[str]] = []

    def __init__(self, sdk: pathlib.Path, headers: list[pathlib.Path]) -> None:
        del sdk
        self.__class__.seen_headers = list(headers)

    def encode_classes(self, classes: list[str]):
        self.__class__.encoded_batches.append(list(classes))
        records = [catalog.ABIRecord(False, name, "value", "@8@0:4")
                   for name in classes if name != "Missing"]
        return records, [name for name in classes if name == "Missing"], []


def _thin_arm(subtype: int) -> bytes:
    return struct.pack("<IIIIIII", 0xfeedface, 12, subtype, 2, 0, 0, 0)


class CatalogAuthoringTests(unittest.TestCase):
    def test_class_extraction_deduplicates_class_and_metaclass(self):
        report = {"imports": [
            {"symbol": "_OBJC_CLASS_$_UIView", "provider": "UIKit"},
            {"symbol": "_OBJC_METACLASS_$_UIView", "provider": "UIKit"},
            {"symbol": "_OBJC_CLASS_$_NSString", "provider": "Foundation"},
            {"symbol": "_printf", "provider": "libSystem"},
        ]}
        self.assertEqual(generator.objective_c_classes(report), ["NSString", "UIView"])

    def test_headers_use_registry_and_framework_provider_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = pathlib.Path(directory)
            for component in ("UIKit", "Foundation"):
                header = (sdk / "System/Library/Frameworks" /
                          f"{component}.framework/Headers/{component}.h")
                header.parent.mkdir(parents=True)
                header.write_text("// fixture\n")
            report = {"imports": [
                {"symbol": "_OBJC_CLASS_$_UIView", "provider": "UIKit"},
                {"symbol": "_OBJC_CLASS_$_NSString", "provider": "FoundationCompat"},
            ]}
            registry = {"FoundationCompat": {"component": "Foundation"}}
            headers = generator.sdk_headers(report, sdk, registry)
            self.assertEqual([path.name for path in headers], ["Foundation.h", "UIKit.h"])

    def test_generate_writes_canonical_catalog_and_reports_unresolved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            sdk = root / "SDK"
            header = sdk / "System/Library/Frameworks/UIKit.framework/Headers/UIKit.h"
            header.parent.mkdir(parents=True)
            header.write_text("// fixture\n")
            output = root / "objc-abi.mosaicabi"
            report = {"imports": [
                {"symbol": "_OBJC_CLASS_$_UIView", "provider": "UIKit"},
                {"symbol": "_OBJC_CLASS_$_Missing", "provider": "UIKit"},
            ]}
            summary = generator.generate(report, sdk, {}, output, FakeOracle)
            self.assertEqual(summary["classCount"], 2)
            self.assertEqual(summary["recordCount"], 1)
            self.assertEqual(summary["unresolvedClasses"], ["Missing"])
            text = output.read_text()
            self.assertTrue(text.startswith(catalog.HEADER + "\n"))
            self.assertIn("I\tUIView\tvalue\t@8@0:4\n", text)

    def test_codec_is_deterministic_escaped_and_conflict_safe(self):
        first = catalog.ABIRecord(False, "UIView", "setValue:\t", "v12@0:4@8")
        second = catalog.ABIRecord(True, "UIView", "new", "@8@0:4")
        text = catalog.encode([second, first, first])
        self.assertEqual(text.count("setValue:"), 1)
        self.assertIn("setValue:\\t", text)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            catalog.encode([first, catalog.ABIRecord(False, "UIView", "setValue:\t", "v8@0:4")])
        with self.assertRaisesRegex(ValueError, "class name exceeds"):
            catalog.encode([catalog.ABIRecord(False, "X" * 257, "value", "@8@0:4")])

    def test_codec_decodes_round_trip_and_rejects_bad_escapes(self):
        records = [
            catalog.ABIRecord(False, "UIView", "setValue:\t", "v12@0:4@8"),
            catalog.ABIRecord(True, "UIView", "new", "@8@0:4"),
        ]
        self.assertEqual(catalog.decode(catalog.encode(records)), sorted(records))
        with self.assertRaisesRegex(ValueError, "invalid escape"):
            catalog.decode(catalog.HEADER + "\nI\tUIView\tbad\\x\t@8@0:4\n")

    def test_generation_reuses_class_shards_across_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            sdk = root / "SDK"
            header = sdk / "System/Library/Frameworks/UIKit.framework/Headers/UIKit.h"
            header.parent.mkdir(parents=True)
            header.write_text("// fixture\n")
            cache = root / "cache"
            environment = store.environment_from_components(
                "armv7-apple-ios10.0", "clang fixture", [("sdk/UIKit.h", "1" * 64)])
            environment_factory = lambda *_: environment
            report = {"imports": [
                {"symbol": "_OBJC_CLASS_$_UIView", "provider": "UIKit"},
                {"symbol": "_OBJC_CLASS_$_UILabel", "provider": "UIKit"},
            ]}
            FakeOracle.encoded_batches = []
            first = generator.generate(
                report, sdk, {}, root / "first.mosaicabi", FakeOracle,
                cache=cache, environment_factory=environment_factory)
            second = generator.generate(
                report, sdk, {}, root / "second.mosaicabi", FakeOracle,
                cache=cache, environment_factory=environment_factory)
            self.assertEqual(first["cache"]["hits"], 0)
            self.assertEqual(second["cache"]["hits"], 2)
            self.assertEqual(second["cache"]["misses"], 0)
            self.assertEqual(FakeOracle.encoded_batches, [["UILabel", "UIView"]])
            self.assertEqual((root / "first.mosaicabi").read_bytes(),
                             (root / "second.mosaicabi").read_bytes())

    def test_arm32_guest_detection_is_header_only_and_exact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            armv7 = root / "armv7"
            armv7.write_bytes(_thin_arm(9))
            armv6 = root / "armv6"
            armv6.write_bytes(_thin_arm(6))
            self.assertTrue(generator.is_arm32_guest(armv7))
            with self.assertRaisesRegex(ValueError, "unsupported Mach-O CPU"):
                generator.is_arm32_guest(armv6)


if __name__ == "__main__":
    unittest.main()
