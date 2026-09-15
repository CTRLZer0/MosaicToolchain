import json
import pathlib
import tempfile
import unittest
from unittest import mock

from c_abi_catalog import CABIRecord, decode, encode
from generate_c_abi_catalog import (SYSTEM_PROVIDER_HEADERS, _scan_component, compiler_prefix,
                                    imported_symbols, load_builtin_contracts, load_recipes,
                                    provider_component, target_family)


class CAbiCatalogTests(unittest.TestCase):
    def test_round_trip_is_deterministic_and_escaped(self) -> None:
        records = [
            CABIRecord("F", "libSystem", "_probe", "int (const char *)",
                       "integer", ("pointer",), False, "unspecified", "probe-recipe"),
            CABIRecord("D", "UIKit", "_ProbeKey", "const char\t*", ownership="n/a"),
        ]
        text = encode(list(reversed(records)))
        self.assertEqual(decode(text), sorted(records))
        self.assertIn(r"const char\t*", text)
        self.assertEqual(encode(decode(text)), text)

    def test_conflicting_duplicate_is_rejected(self) -> None:
        first = CABIRecord("F", "libSystem", "_probe", "int (void)", "integer")
        second = CABIRecord("F", "libSystem", "_probe", "void (void)", "void")
        with self.assertRaisesRegex(ValueError, "conflicting C ABI records"):
            encode([first, second])

    def test_builtin_contract_registry_matches_recipe_registry(self) -> None:
        builtins = load_builtin_contracts()
        recipes = load_recipes()
        for name in ("__memcpy_chk", "__memset_chk", "__udivdi3", "__divdi3",
                     "__modsi3", "__moddi3", "__umoddi3", "__dynamic_cast"):
            self.assertIn(name, builtins)
            self.assertEqual(builtins[name]["recipe"], recipes[name])
        self.assertEqual(builtins["__memcpy_chk"]["parameterABI"],
                         ["pointer", "pointer", "integer", "integer"])
        self.assertEqual(builtins["__udivdi3"]["returnABI"], "integer")

    def test_historical_cxx_provider_is_preserved(self) -> None:
        self.assertEqual(provider_component("libstdc++", {}), "libstdc++")
        self.assertEqual(provider_component("libc++", {}), "libc++")

    def test_target_and_provider_normalization_are_portable(self) -> None:
        self.assertEqual(target_family("armv7-apple-ios10.0"), "armv7-apple-ios")
        self.assertEqual(target_family("aarch64-linux-android24"), "android")
        self.assertEqual(target_family("x86_64-pc-windows-msvc"), "windows")
        self.assertEqual(compiler_prefix("arm64-apple-ios17.0"), ["xcrun", "clang"])
        self.assertEqual(compiler_prefix("aarch64-linux-gnu"), ["clang"])
        self.assertEqual(provider_component("/usr/lib/libc.so.6", {}), "libc")
        self.assertEqual(provider_component("/usr/lib/libSystem.B.dylib", {}), "libSystem")
        self.assertEqual(provider_component("/usr/lib/libobjc.A.dylib", {}), "libobjc")
        self.assertEqual(provider_component("/usr/lib/libsqlite3.dylib", {}), "libsqlite3")
        self.assertEqual(provider_component("KERNEL32.dll", {}), "kernel32")
        self.assertEqual(load_builtin_contracts(expected_target_family="linux", allow_mismatch=True), {})

    def test_dependency_engine_inspection_report_is_accepted(self) -> None:
        report = {
            "images": [{
                "imports": [
                    {"name": "___modsi3", "provider": "/usr/lib/libSystem.B.dylib"},
                    {"name": "_memchr", "provider": "/usr/lib/libSystem.B.dylib"},
                ]
            }]
        }
        registry = {
            "/usr/lib/libSystem.B.dylib": {"component": "libSystem"}
        }
        grouped = imported_symbols(report, registry)
        self.assertEqual(grouped["libSystem"]["__modsi3"], "___modsi3")
        self.assertEqual(grouped["libSystem"]["memchr"], "_memchr")

    def test_header_probe_degrades_to_individual_headers(self) -> None:
        wanted = {"strlen": "_strlen"}
        calls: list[tuple[str, ...]] = []

        def fake_probe(sdk, component, requested, target, compiler, headers, framework):
            del sdk, component, requested, target, compiler, framework
            calls.append(headers)
            if headers == ("string.h",):
                return True, {"strlen": {"kind": "F", "type": "unsigned long (const char *)"}}, {}
            return False, {}, {}

        with mock.patch.dict(SYSTEM_PROVIDER_HEADERS, {"libc": ("missing.h", "string.h")}), \
             mock.patch("generate_c_abi_catalog._run_header_probe", side_effect=fake_probe):
            declarations, _ = _scan_component(None, "libc", wanted,
                                                "x86_64-unknown-linux-gnu", "clang")
        self.assertIn(("missing.h", "string.h"), calls)
        self.assertIn(("string.h",), calls)
        self.assertIn("strlen", declarations)

    def test_registry_validation_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "builtins.json"
            path.write_text(json.dumps({
                "schemaVersion": 1,
                "targetFamily": "arm64-apple-ios",
                "contracts": {},
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "wrong ABI family"):
                load_builtin_contracts(path)


if __name__ == "__main__":
    unittest.main()
