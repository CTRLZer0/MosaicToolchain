#!/usr/bin/env python3
"""Portable parser tests for the guest compatibility audit."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("audit_guest_compatibility.py")
SPEC = importlib.util.spec_from_file_location("mosaic_guest_audit", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class GuestAuditTests(unittest.TestCase):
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

    def test_sdk_headers_override_name_heuristic_for_functions(self) -> None:
        function_names = {"NSBeep", "NSRectFill"}
        self.assertEqual(audit.symbol_kind("_NSBeep", function_names), "function-or-unknown")
        self.assertEqual(audit.symbol_kind("_NSAccessibilityHandleRole", function_names), "data-or-constant")

    def test_guest_export_wins_over_external_provider_name(self) -> None:
        self.assertEqual(
            audit.classify("_qt_internal", "QtCore", False, {"_qt_internal"}, {}, {}),
            ("guest", None),
        )


if __name__ == "__main__":
    unittest.main()
