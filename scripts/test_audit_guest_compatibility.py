#!/usr/bin/env python3
"""Portable parser tests for the guest compatibility audit."""

from __future__ import annotations

import importlib.util
import plistlib
import struct
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).with_name("audit_guest_compatibility.py")
SPEC = importlib.util.spec_from_file_location("mosaic_guest_audit", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class GuestAuditTests(unittest.TestCase):
    def test_arm64e_image_is_scanned_using_its_actual_subtype(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "image"
            binary.write_bytes(struct.pack("<IIIIIIII", 0xfeedfacf, 0x100000c, 0x80000002,
                                           6, 0, 0, 0, 0))
            self.assertEqual(audit.macho_architecture(binary), "arm64e")
            with patch.object(audit, "run", return_value="    -imports:\n") as run:
                audit.parse_imports(binary)
            self.assertEqual(run.call_args[0][0][2], "arm64e")

    def test_export_trie_ignores_annotations_and_accepts_reexported_symbols(self) -> None:
        output = """image [arm64]:
    -exports:
        offset      symbol
        0x00000010  _Function [weak-def]
        0x00000020  _OBJC_CLASS_$_Example
        [re-export] _Alias (from Original)
"""
        with patch.object(audit, "run", return_value=output):
            self.assertEqual(audit.parse_exports(Path("image")),
                             {"_Function", "_OBJC_CLASS_$_Example", "_Alias"})
        with patch.object(audit, "run", side_effect=RuntimeError("invalid export trie")):
            with self.assertRaisesRegex(RuntimeError, "invalid export trie"):
                audit.parse_exports(Path("image"))

    def test_framework_reexports_follow_external_sdk_documents(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frameworks = root / "System/Library/Frameworks"
            for name, exports, links in (
                ("SwiftUI", "_OwnView", "'/System/Library/Frameworks/SwiftUICore.framework/SwiftUICore'"),
                ("SwiftUICore", "_ViewProtocol", ""),
                ("Unrelated", "_OtherView", ""),
            ):
                path = frameworks / f"{name}.framework" / f"{name}.tbd"
                path.parent.mkdir(parents=True)
                path.write_text(f"""--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: '/System/Library/Frameworks/{name}.framework/{name}'
reexported-libraries:
  - targets: [ arm64-ios ]
    libraries: [ {links} ]
exports:
  - targets: [ arm64-ios ]
    symbols: [ {exports} ]
""")
            exports = audit.sdk_tapi_exports(root)
            self.assertEqual(exports["SwiftUI"], {"_OwnView", "_ViewProtocol"})
            self.assertNotIn("_OtherView", exports["SwiftUI"])

    def test_lazy_tapi_resolver_reads_only_requested_reexport_closure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frameworks = root / "System/Library/Frameworks"
            swiftui = frameworks / "SwiftUI.framework/SwiftUI.tbd"
            swiftcore = frameworks / "SwiftUICore.framework/SwiftUICore.tbd"
            broken = frameworks / "Unrelated.framework/Unrelated.tbd"
            for path in (swiftui, swiftcore, broken):
                path.parent.mkdir(parents=True)
            swiftui.write_text("""--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: '/System/Library/Frameworks/SwiftUI.framework/SwiftUI'
reexported-libraries:
  - targets: [ arm64-ios ]
    libraries: [ '/System/Library/Frameworks/SwiftUICore.framework/SwiftUICore' ]
exports:
  - targets: [ arm64-ios ]
    symbols: [ _OwnView ]
""")
            swiftcore.write_text("""--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: '/System/Library/Frameworks/SwiftUICore.framework/SwiftUICore'
exports:
  - targets: [ arm64-ios ]
    symbols: [ _ViewProtocol ]
""")
            broken.write_text('{"tapi_tbd_version": 5}')

            exports = audit.sdk_tapi_exports(root, providers={"SwiftUI"})
            self.assertEqual(exports["SwiftUI"], {"_OwnView", "_ViewProtocol"})
            self.assertNotIn("Unrelated", exports)

    def test_tapi_previous_directive_exposes_migrated_logical_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            framework = root / "System/Library/Frameworks/Foundation.framework/Foundation.tbd"
            framework.parent.mkdir(parents=True)
            migrated = "_$s10Foundation10CocoaErrorVMa"
            directive = (
                "$ld$previous$/usr/lib/swift/libswiftFoundation.dylib$1.0.0$2$12.2$16.0$"
                + migrated + "$"
            )
            framework.write_text(f"""--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: '/System/Library/Frameworks/Foundation.framework/Foundation'
exports:
  - targets: [ arm64-ios ]
    symbols: [ '{directive}' ]
""")
            exports = audit.sdk_tapi_exports(root)
            self.assertIn(directive, exports["Foundation"])
            self.assertIn(migrated, exports["Foundation"])

    def test_system_dylib_reexports_use_only_linked_arm64_ios_exports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lib = root / "usr/lib"
            lib.mkdir(parents=True)
            (lib / "libSystem.B.tbd").write_text("""--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios, x86_64-ios-simulator ]
install-name: '/usr/lib/libSystem.B.dylib'
reexported-libraries:
  - targets: [ arm64-ios ]
    libraries: [ '/usr/lib/system/libsystem_c.dylib' ]
exports:
  - targets: [ arm64-ios ]
    symbols: [ _umbrella ]
  - targets: [ x86_64-ios-simulator ]
    symbols: [ _simulatorOnly ]
undefineds:
  - targets: [ arm64-ios ]
    symbols: [ _notAnExport ]
--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: '/usr/lib/system/libsystem_c.dylib'
reexported-libraries:
  - targets: [ arm64-ios ]
    libraries: [ '/usr/lib/libSystem.B.dylib' ]
exports:
  - targets: [ arm64-ios ]
    symbols: [ _memset, __Unwind_Resume ]
    weak-symbols: [ _weakAvailable ]
--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: '/usr/lib/unrelated.dylib'
exports:
  - targets: [ arm64-ios ]
    symbols: [ _unrelated ]
...
""")
            exports = audit.sdk_dylib_exports(root)
            self.assertEqual(exports["libSystem.B"],
                             {"_umbrella", "_memset", "__Unwind_Resume", "_weakAvailable"})
            self.assertEqual(exports["libSystem.B.dylib"], exports["libSystem.B"])
            self.assertNotIn("_unrelated", exports["libSystem.B"])

    def test_unknown_dylib_tapi_format_fails_explicitly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "usr/lib").mkdir(parents=True)
            (root / "usr/lib/new.tbd").write_text('{"tapi_tbd_version": 5}')
            with self.assertRaisesRegex(ValueError, "unsupported dylib TAPI"):
                audit.sdk_dylib_exports(root)

    def test_sparse_closure_checks_cold_nodes_and_edge_only_images(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapping = root / "map.plist"
            mapping.write_bytes(plistlib.dumps({
                "images": ["Contents/MacOS/App"], "bootstrapOnly": True,
                "dependencyGraph": {"Contents/MacOS/App": [],
                                    "Contents/Cold": ["Contents/EdgeOnly"]},
            }))
            result = audit.closure_coverage(root, [root / "Contents/MacOS/App"], mapping)
            self.assertFalse(result["complete"])
            self.assertEqual(result["expectedImages"], 3)
            self.assertEqual(result["missingImages"], ["Contents/Cold", "Contents/EdgeOnly"])

    def test_missing_graph_image_makes_successful_import_scan_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "System/Library/Frameworks").mkdir(parents=True)
            (root / "guest").write_bytes(b"\xcf\xfa\xed\xfe")
            mapping = root / "map.plist"
            mapping.write_bytes(plistlib.dumps({"dependencyGraph": {"guest": ["missing"]}}))
            with patch.object(audit, "parse_exports", return_value=set()), patch.object(
                audit, "parse_imports", return_value=[]
            ):
                report = audit.audit(root, None, root, dependency_map=mapping)
            self.assertFalse(report["scanComplete"])
            self.assertEqual(report["scanErrors"], [])
            self.assertEqual(report["closureCoverage"]["missingImages"], ["missing"])

    def test_complete_map_and_unverified_inventory_are_distinct(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapping = root / "map.plist"
            mapping.write_bytes(plistlib.dumps({"dependencyGraph": {"guest": []}}))
            self.assertTrue(audit.closure_coverage(root, [root / "guest"], mapping)["complete"])
            self.assertIsNone(audit.closure_coverage(root, [root / "guest"], None)["complete"])

    def test_hot_set_only_and_invalid_graph_paths_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapping = root / "map.plist"
            for content in ({"images": ["guest"]},
                            {"dependencyGraph": {"guest": ["../outside"]}},
                            {"dependencyGraph": {"guest": ["/outside"]}}):
                mapping.write_bytes(plistlib.dumps(content))
                with self.assertRaises(ValueError):
                    audit.closure_coverage(root, [], mapping)

    def test_failed_import_scan_is_not_empty_success(self) -> None:
        with patch.object(audit, "run", side_effect=RuntimeError("bad Mach-O")):
            with self.assertRaisesRegex(RuntimeError, "bad Mach-O"):
                audit.parse_imports(Path("broken"))
        with patch.object(audit, "run", return_value="no architecture arm64"):
            with self.assertRaisesRegex(RuntimeError, "no arm64 import table"):
                audit.parse_imports(Path("intel-only"))

    def test_audit_records_partial_import_scan(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "System/Library/Frameworks").mkdir(parents=True)
            (root / "guest").write_bytes(b"\xcf\xfa\xed\xfe")
            with patch.object(audit, "parse_exports", return_value=set()), patch.object(
                audit, "parse_imports", side_effect=RuntimeError("malformed image")
            ):
                report = audit.audit(root / "guest", None, root)
            self.assertFalse(report["scanComplete"])
            self.assertEqual(report["requiredMissing"], 0)
            self.assertEqual(len(report["scanErrors"]), 1)

    def test_strong_import_dominates_weak_duplicate_across_closure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "System/Library/Frameworks").mkdir(parents=True)
            first = root / "first"
            second = root / "second"
            first.write_bytes(b"\xcf\xfa\xed\xfe")
            second.write_bytes(b"\xcf\xfa\xed\xfe")

            def imports(path: Path):
                return [{"symbol": "_Needed", "provider": "Unknown", "weak": path == first}]

            with patch.object(audit, "parse_exports", return_value=set()), patch.object(
                audit, "parse_imports", side_effect=imports
            ):
                report = audit.audit(root, None, root)
            rows = [row for row in report["imports"] if row["symbol"] == "_Needed"]
            self.assertEqual(len(rows), 1)
            self.assertFalse(rows[0]["weak"])
            self.assertEqual(rows[0]["status"], "required-missing")
            self.assertEqual(rows[0]["binaries"], ["first", "second"])
            self.assertEqual(report["requiredMissing"], 1)
            self.assertEqual(report["optionalMissing"], 0)

    def test_missing_or_empty_guest_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "System/Library/Frameworks").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "no Mach-O"):
                audit.audit(root, None, root)
            with self.assertRaisesRegex(ValueError, "does not exist"):
                audit.audit(root / "absent", None, root)

    def test_reexports_follow_load_commands_not_ordinary_dependencies(self) -> None:
        output = """Load command 0
          cmd LC_LOAD_DYLIB
         name @rpath/MC.framework/MC (offset 24)
Load command 1
          cmd LC_REEXPORT_DYLIB
         name @rpath/MZ.framework/MZ (offset 24)
Load command 2
          cmd LC_REEXPORT_DYLIB
         name /usr/lib/swift/libswiftCore.dylib (offset 24)
"""
        with patch.object(audit, "run", return_value=output):
            self.assertEqual(audit.parse_reexports(Path("MU")), {"MZ", "libswiftCore.dylib"})

    def test_registry_requires_actual_facade_export(self) -> None:
        descriptor = {"runtimeProvider": "MJ", "implementation": "Native augmented"}
        registry = {"CoreServices": descriptor}
        self.assertEqual(
            audit.classify("_Private", "CoreServices", False, set(),
                           {"MC": {"_Private"}}, {}, registry),
            ("required-missing", "MJ"),
        )
        self.assertEqual(
            audit.classify("_Private", "CoreServices", False, set(),
                           {"MJ": {"_Private"}}, {}, registry),
            ("mosaic", "MJ"),
        )

    def test_parses_legacy_dyld_info_import_line(self) -> None:
        match = audit.IMPORT_RE.match(
            "    0x0000000100000000 _NSAccessibilityMenuButtonRole (from AppKit)"
        )
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.groups(), ("_NSAccessibilityMenuButtonRole", None, "AppKit"))

    def test_parses_current_dyld_info_import_line(self) -> None:
        match = audit.IMPORT_RE.match(
            "      _NSAccessibilityMenuButtonRole  (from AppKit)"
        )
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.groups(), ("_NSAccessibilityMenuButtonRole", None, "AppKit"))

    def test_sdk_declaration_beats_name_heuristics(self) -> None:
        function_names = {"NSBeep", "NSRectFill"}
        self.assertEqual(audit.symbol_kind("_NSBeep", function_names), "function-or-unknown")
        self.assertEqual(audit.symbol_kind("_NSAccessibilityHandleRole", function_names), "function-or-unknown")
        self.assertEqual(
            audit.symbol_kind("_NSAccessibilityHandleRole", declaration={"declarationKind": "data"}),
            "data-or-constant",
        )
        self.assertEqual(
            audit.symbol_kind("_NSFrameRect", declaration={"declarationKind": "function"}),
            "function-or-unknown",
        )

    def test_function_return_abi_is_conservative(self) -> None:
        self.assertEqual(audit.function_return_abi("void (NSRect)"), "void")
        self.assertEqual(audit.function_return_abi("NSString * _Nullable (id _Nonnull)"), "pointer")
        self.assertEqual(audit.function_return_abi("BOOL (id _Nullable)"), "integer")
        self.assertEqual(audit.function_return_abi("double (CGEventRef, int)"), "floating")
        self.assertEqual(audit.function_return_abi("NSPoint (NSView *, NSPoint)"), "aggregate")
        self.assertEqual(audit.function_return_abi("MysteryType (void)"), "unknown")

    def test_guest_export_wins_over_external_provider_name(self) -> None:
        self.assertEqual(
            audit.classify("_qt_internal", "QtCore", False, {"_qt_internal"}, {}, {}, {}),
            ("guest", None),
        )

    def test_engine_runtime_provider_routes_rewritten_imports_without_static_table(self) -> None:
        descriptor = {
            "component": "CoreServices",
            "runtimeInstallName": "@rpath/MJ.framework/MJ",
            "runtimeProvider": "MJ",
            "implementation": "Native augmented",
            "category": "desktop-services",
        }
        registry = {"CoreServices": descriptor, "MJ": descriptor}
        self.assertEqual(
            audit.classify("__LSPrivate", "MJ", False, set(), {}, {}, registry),
            ("required-missing", "MJ"),
        )

    def test_rewritten_native_augmented_provider_uses_declared_native_component(self) -> None:
        descriptor = {
            "component": "Foundation",
            "runtimeInstallName": "@rpath/MY.framework/MY",
            "runtimeProvider": "MY",
            "implementation": "Native augmented",
        }
        registry = {"Foundation": descriptor, "MY": descriptor}
        native = {"Foundation": {"_$sNativeFoundationSymbol"}}
        self.assertEqual(
            audit.classify("_$sNativeFoundationSymbol", "MY", False, set(), {}, native, registry),
            ("native-augmented", "MY"),
        )
        self.assertEqual(
            audit.classify("_$sMacOSOnlyFoundationSymbol", "MY", False, set(), {}, native, registry),
            ("required-missing", "MY"),
        )

    def test_native_augmented_route_never_borrows_unrelated_native_exports(self) -> None:
        descriptor = {
            "component": "Foundation",
            "runtimeInstallName": "@rpath/MY.framework/MY",
            "runtimeProvider": "MY",
            "implementation": "Native augmented",
        }
        registry = {"MY": descriptor}
        native = {"OtherFramework": {"_Private"}}
        self.assertEqual(
            audit.classify("_Private", "MY", False, set(), {}, native, registry),
            ("required-missing", "MY"),
        )

    def test_swift_runtime_requires_export_level_match(self) -> None:
        descriptor = {
            "component": "libswiftCore",
            "runtimeInstallName": "@rpath/MSR.framework/MSR",
            "runtimeProvider": "MSR",
            "implementation": "Native augmented",
        }
        registry = {"libswiftCore": descriptor, "MSSwiftRuntime": descriptor}
        native = {"libswiftCore": {"_$sNativeSwiftSymbol"}}
        self.assertEqual(
            audit.classify("_$sNativeSwiftSymbol", "libswiftCore", False, set(), {}, native, registry),
            ("native", None),
        )
        self.assertEqual(
            audit.classify("_$sMacOSOnlySwiftSymbol", "libswiftCore", False, set(), {}, native, registry),
            ("required-missing", "MSR"),
        )

    def test_registry_disables_stale_static_provider_fallbacks(self) -> None:
        descriptor = {
            "component": "CoreServices",
            "runtimeInstallName": "@rpath/MJ.framework/MJ",
            "runtimeProvider": "MJ",
            "implementation": "Native augmented",
        }
        # AppKit exists in the legacy Python table, but an authoritative engine
        # registry that does not contain it must not silently invent a route.
        self.assertEqual(
            audit.classify("_NSMadeUp", "AppKit", False, set(), {}, {}, {"MJ": descriptor}),
            ("required-missing", None),
        )

    def test_function_abi_profile_tracks_parameters_callbacks_and_variadics(self) -> None:
        profile = audit.function_abi_profile(
            "OSStatus (CFTypeRef, void (^ _Nullable)(int), char **, ...)"
        )
        self.assertEqual(profile["returnABI"], "integer")
        self.assertEqual(profile["parameterCount"], 3)
        self.assertTrue(profile["variadic"])
        self.assertTrue(profile["hasCallback"])
        self.assertTrue(profile["hasOutputPointer"])
        self.assertEqual(profile["parameterABI"], ["pointer", "pointer", "pointer"])

    def test_semantic_profile_never_confuses_abi_with_behavior(self) -> None:
        declaration = {
            "declarationKind": "function",
            "returnABI": "pointer",
            "hasCallback": False,
            "hasOutputPointer": False,
        }
        profile = audit.semantic_profile("_CreateWidget", declaration)
        self.assertEqual(profile["ownership"], "retained")
        self.assertEqual(profile["behaviorClass"], "query-or-factory")
        self.assertTrue(profile["requiresContract"])
        self.assertEqual(profile["risk"], "high")

    def test_dynamic_load_candidates_and_runtime_trace_are_reconciled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "guest"
            binary.write_bytes(
                b"\xcf\xfa\xed\xfe"
                b"@rpath/PlugIns/Optional.framework/Optional\x00"
                b"/usr/lib/libAlreadyLinked.dylib\x00"
            )
            log = root / "run.log"
            log.write_text(
                "[MosaicDynamicLoad] event=request path=@rpath/PlugIns/Optional.framework/Optional "
                "resolved=/Guest/Optional.framework/Optional mode=0x2\n"
                "[MosaicDynamicLoad] event=loaded path=@rpath/PlugIns/Optional.framework/Optional "
                "resolved=/Guest/Optional.framework/Optional mode=0x2\n"
            )
            coverage = audit.dynamic_load_coverage(
                [binary], root, {"libAlreadyLinked.dylib", "libAlreadyLinked"}, log
            )
        self.assertEqual(len(coverage["staticCandidates"]), 1)
        self.assertEqual(coverage["unobservedCandidates"], [])
        self.assertEqual(coverage["runtimeEvents"], 2)
        self.assertEqual(coverage["candidateObservationRatio"], 1.0)


    def test_swift_demangle_classifies_metadata_descriptors_and_functions(self) -> None:
        self.assertEqual(
            audit.swift_symbol_class("type metadata accessor for SwiftUI.NSHostingView"),
            "swift-metadata-accessor",
        )
        self.assertEqual(
            audit.swift_symbol_class("nominal type descriptor for SwiftUI.NSHostingView"),
            "swift-descriptor",
        )
        self.assertEqual(
            audit.swift_symbol_class(
                "SwiftUI.NSHostingView.__allocating_init(rootView: A) -> SwiftUI.NSHostingView<A>"),
            "swift-function",
        )
        self.assertEqual(audit.symbol_kind("_$s7SwiftUI4TextVMn"), "swift-mangled")



if __name__ == "__main__":
    unittest.main()
