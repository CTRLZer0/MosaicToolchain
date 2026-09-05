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
        self.assertEqual(
            shimgen.data_declaration("NSMetadataQueryLocalComputerScope"),
            "NSString* const NSMetadataQueryLocalComputerScope",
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
        self.assertIn("NSString* const NSAccessibilityHandleRole", source)
        self.assertNotIn("NSAccessibilityPostNotification(void)", source)
        self.assertIn("_NSAccessibilityPostNotification", manifest)

    def test_runtime_provider_takes_precedence_over_legacy_shim_field(self) -> None:
        report = {
            "imports": [
                {
                    "symbol": "__kLSOpenOptionArgumentsKey",
                    "provider": "CoreServices",
                    "runtimeProvider": "MJ",
                    "shim": "WRONG",
                    "kind": "data-or-constant",
                    "status": "required-missing",
                }
            ]
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            shimgen.generate(report, output)
            provider_source = (output / "MJ.generated.m").read_text(encoding="utf-8")
            providers = (output / "providers.json").read_text(encoding="utf-8")

        self.assertIn("_kLSOpenOptionArgumentsKey", provider_source)
        self.assertIn('"runtimeProvider": "MJ"', providers)
        self.assertNotIn('"runtimeProvider": "WRONG"', providers)

    def test_generation_removes_stale_guest_provider_sources(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            stale = output / "OldGuestProvider.generated.m"
            stale.write_text("stale", encoding="utf-8")
            shimgen.generate({"imports": []}, output)
            self.assertFalse(stale.exists())

    def test_fixed_provider_slots_exist_even_when_guest_needs_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            shimgen.generate({"imports": []}, output)
            for provider in ("MSys", "MSUI", "M2", "MVK", "MWG"):
                source = output / f"{provider}.generated.m"
                self.assertTrue(source.exists(), provider)
                self.assertIn("No ABI-safe generated symbols", source.read_text(encoding="utf-8"))

    def test_legacy_api_diff_is_accepted(self) -> None:
        report = {
            "schema": "mosaic.api-diff/1",
            "missing_on_ios": ["_kExample"],
        }
        records = shimgen.missing_records(report)
        self.assertEqual(records[0]["symbol"], "_kExample")
        self.assertEqual(records[0]["kind"], "function-or-unknown")

    def test_existing_symbol_macros_are_classified_by_export_kind(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            existing = Path(temporary) / "Existing.m"
            existing.write_text(
                "MOSAIC_STUB_CLASS(CWWiFiClient)\n"
                "MOSAIC_APPKIT_VIEW_STUB(NSVisualEffectView)\n"
                "MOSAIC_STUB_CONSTANT(kDADiskDescriptionVolumePathKey)\n"
                "MOSAIC_STUB_FUNCTION(NotAClassOrData)\n"
                "MOSAIC_GL_STUB(AlsoNotAClassOrData)\n",
                encoding="utf-8",
            )
            classes, data, functions = shimgen.existing_symbols([existing])

        self.assertIn("CWWiFiClient", classes)
        self.assertIn("NSVisualEffectView", classes)
        self.assertIn("kDADiskDescriptionVolumePathKey", data)
        self.assertIn("NotAClassOrData", functions)
        self.assertIn("AlsoNotAClassOrData", functions)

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
                {
                    "symbol": "_kSecOIDX509V1SubjectName",
                    "kind": "data-or-constant",
                    "runtimeProvider": "MU",
                    "status": "required-missing",
                },
            ]
        }
        with tempfile.TemporaryDirectory() as temporary:
            existing = Path(temporary) / "Existing.m"
            existing.write_text(
                "MOSAIC_APPKIT_STUB(NSBox)\n"
                "void* const NSAccessibilityHandleRole = 0;\n"
                "const CFStringRef kSecOIDX509V1SubjectName = CFSTR(\"1.2.3\");\n",
                encoding="utf-8",
            )
            output = Path(temporary) / "generated"
            total, generated, review = shimgen.generate(report, output, [existing])
            source = (output / "MosaicAppKitCompat.generated.m").read_text(encoding="utf-8")

        self.assertEqual((total, generated, review), (3, 0, 0))
        self.assertNotIn("@interface NSBox", source)
        self.assertNotIn("NSAccessibilityHandleRole", source)
        mu_source = output / "MU.generated.m"
        self.assertTrue(not mu_source.exists() or "kSecOIDX509V1SubjectName" not in mu_source.read_text(encoding="utf-8"))

    def test_abi_safe_function_is_logged_and_kept_semantically_pending(self) -> None:
        report = {
            "imports": [{
                "symbol": "_QueryThing",
                "provider": "AppKit",
                "runtimeProvider": "MosaicAppKitCompat",
                "kind": "function-or-unknown",
                "status": "required-missing",
                "abi": {
                    "declarationKind": "function",
                    "type": "BOOL (id)",
                    "returnABI": "integer",
                },
                "semanticProfile": {
                    "behaviorClass": "query-or-factory",
                    "risk": "medium",
                    "requiresContract": True,
                    "reason": "ABI does not define the returned value.",
                },
            }]
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            total, generated, review = shimgen.generate(report, output)
            source = (output / "MosaicAppKitCompat.generated.m").read_text()
            semantic = (output / "SEMANTIC_REVIEW.md").read_text()
            providers = (output / "providers.json").read_text()
        self.assertEqual((total, generated, review), (1, 1, 0))
        self.assertIn("[MosaicGeneratedFallback] provider=MosaicAppKitCompat symbol=_QueryThing", source)
        self.assertIn("_Atomic int", source)
        self.assertIn("`_QueryThing`", semantic)
        self.assertIn('"semanticPendingCount": 1', providers)

    def test_manual_function_suppresses_loader_and_semantic_generation(self) -> None:
        report = {
            "imports": [{
                "symbol": "_QueryThing",
                "runtimeProvider": "MosaicAppKitCompat",
                "kind": "function-or-unknown",
                "status": "required-missing",
                "abi": {"declarationKind": "function", "type": "BOOL (void)", "returnABI": "integer"},
                "semanticProfile": {"requiresContract": True, "risk": "medium"},
            }]
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            existing = root / "manual.m"
            existing.write_text("int QueryThing(void) { return 1; }\n")
            output = root / "generated"
            total, generated, review = shimgen.generate(report, output, [existing])
            semantic = (output / "SEMANTIC_REVIEW.md").read_text()
        self.assertEqual((total, generated, review), (1, 0, 0))
        self.assertNotIn("_QueryThing", semantic)


    def test_optional_imports_are_not_generated_unless_explicitly_requested(self) -> None:
        report = {"imports": [{
            "symbol": "_kOptionalFeature",
            "runtimeProvider": "MZ",
            "kind": "data-or-constant",
            "status": "optional-missing",
        }]}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            default_out = root / "default"
            explicit_out = root / "explicit"
            self.assertEqual(shimgen.generate(report, default_out), (0, 0, 0))
            self.assertNotIn(
                "kOptionalFeature", (default_out / "MZ.generated.m").read_text())
            self.assertEqual(
                shimgen.generate(report, explicit_out, include_optional=True), (1, 1, 0))
            self.assertIn(
                "kOptionalFeature", (explicit_out / "MZ.generated.m").read_text())


    def test_status_function_fallback_fails_closed(self) -> None:
        record = {
            "symbol": "_DoThing",
            "runtimeProvider": "MJ",
            "kind": "function-or-unknown",
            "status": "required-missing",
            "abi": {
                "declarationKind": "function",
                "type": "OSStatus (CFTypeRef, void **)",
                "returnABI": "integer",
                "hasOutputPointer": True,
            },
            "semanticProfile": {"requiresContract": True, "risk": "high"},
        }
        self.assertEqual(shimgen.function_fallback_policy(record)[0], "fail-closed")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            shimgen.generate({"imports": [record]}, output)
            source = (output / "MJ.generated.m").read_text()
        self.assertIn("policy=fail-closed", source)
        self.assertIn("(intptr_t)-4", source)
        self.assertNotIn("return (uintptr_t)0;", source)

    def test_semantic_candidate_is_abi_only_and_non_executable(self) -> None:
        record = {
            "symbol": "_QueryThing",
            "provider": "CoreServices",
            "runtimeProvider": "MJ",
            "kind": "function-or-unknown",
            "status": "required-missing",
            "abi": {
                "declarationKind": "function",
                "type": "CFTypeRef (void)",
                "returnABI": "pointer",
            },
            "semanticProfile": {
                "behaviorClass": "query-or-factory",
                "risk": "medium",
                "requiresContract": True,
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            shimgen.generate({"imports": [record]}, output)
            import json
            candidate = json.loads(
                (output / "semantic-candidates.json").read_text())["candidates"][0]
        self.assertEqual(candidate["trust"], "abi-only")
        self.assertEqual(candidate["strategy"], "unsupported")
        self.assertFalse(candidate["executableSemanticContract"])
        self.assertEqual(candidate["fallbackPolicy"], "null")



if __name__ == "__main__":
    unittest.main()
