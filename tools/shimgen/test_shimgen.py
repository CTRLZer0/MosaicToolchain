#!/usr/bin/env python3
"""Tests for the ABI-safe compatibility source generator."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("shimgen.py")
SPEC = importlib.util.spec_from_file_location("mosaic_shimgen", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
shimgen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shimgen)


class ShimgenTests(unittest.TestCase):
    def test_darwin_identifiers_strip_only_macho_prefix(self) -> None:
        self.assertEqual(shimgen.source_identifier("_kTISPropertyLocalizedName"), "kTISPropertyLocalizedName")
        self.assertEqual(shimgen.source_identifier("__NSAppendToKillRing"), "_NSAppendToKillRing")
        self.assertIsNone(shimgen.source_identifier("_$s7SwiftUI4TextVMn"))
        self.assertEqual(
            shimgen.data_declaration("kTISPropertyLocalizedName"),
            "CFStringRef const kTISPropertyLocalizedName",
        )

    def test_generation_keeps_functions_out_of_source(self) -> None:
        report = {
            "schemaVersion": 1,
            "imports": [
                {
                    "symbol": "_OBJC_CLASS_$_NSBox",
                    "provider": "AppKit",
                    "shim": "MosaicAppKitCompat",
                    "category": "appkit",
                    "kind": "objc-class",
                    "status": "required-missing",
                    "binaries": ["QtGui"],
                },
                {
                    "symbol": "_NSAccessibilityHandleRole",
                    "provider": "AppKit",
                    "shim": "MosaicAppKitCompat",
                    "category": "appkit",
                    "kind": "data-or-constant",
                    "status": "required-missing",
                    "binaries": ["libqcocoa.dylib"],
                },
                {
                    "symbol": "_NSAccessibilityPostNotification",
                    "provider": "AppKit",
                    "shim": "MosaicAppKitCompat",
                    "category": "appkit",
                    "kind": "function-or-unknown",
                    "status": "required-missing",
                    "binaries": ["libqcocoa.dylib"],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            total, generated, review = shimgen.generate(report, output)
            source = (output / "MosaicAppKitCompat.generated.m").read_text(encoding="utf-8")
            manifest = (output / "UNRESOLVED.md").read_text(encoding="utf-8")

        self.assertEqual((total, generated, review), (3, 2, 1))
        self.assertIn("@interface NSBox : NSObject", source)
        self.assertIn("const void* const NSAccessibilityHandleRole", source)
        self.assertNotIn("NSAccessibilityPostNotification(void)", source)
        self.assertIn("_NSAccessibilityPostNotification", manifest)

    def test_legacy_api_diff_is_accepted(self) -> None:
        report = {
            "schema": "mosaic.api-diff/1",
            "missing_on_ios": ["_kExample"],
        }
        records = shimgen.missing_records(report)
        self.assertEqual(records[0]["symbol"], "_kExample")
        self.assertEqual(records[0]["kind"], "function-or-unknown")

    def test_existing_shim_declarations_are_not_repeated(self) -> None:
        report = {
            "imports": [
                {
                    "symbol": "_OBJC_CLASS_$_NSBox",
                    "kind": "objc-class",
                    "shim": "MosaicAppKitCompat",
                    "status": "required-missing",
                },
                {
                    "symbol": "_NSAccessibilityHandleRole",
                    "kind": "data-or-constant",
                    "shim": "MosaicAppKitCompat",
                    "status": "required-missing",
                },
            ]
        }
        with tempfile.TemporaryDirectory() as temporary:
            existing = Path(temporary) / "Existing.m"
            existing.write_text(
                "MOSAIC_APPKIT_STUB(NSBox)\n"
                "void* const NSAccessibilityHandleRole = 0;\n",
                encoding="utf-8",
            )
            output = Path(temporary) / "generated"
            total, generated, review = shimgen.generate(report, output, [existing])
            source = (output / "MosaicAppKitCompat.generated.m").read_text(encoding="utf-8")

        self.assertEqual((total, generated, review), (2, 0, 0))
        self.assertNotIn("@interface NSBox", source)
        self.assertNotIn("NSAccessibilityHandleRole", source)


if __name__ == "__main__":
    unittest.main()
