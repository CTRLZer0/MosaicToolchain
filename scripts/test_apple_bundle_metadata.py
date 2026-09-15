#!/usr/bin/env python3

from pathlib import Path
import plistlib
import tempfile
import unittest

import apple_bundle_metadata as bundle


class AppleBundleMetadataTests(unittest.TestCase):
    def test_decodes_xcode_version(self):
        self.assertEqual(bundle.decode_dtxcode("0830"), "8.3.0")
        self.assertEqual(bundle.decode_dtxcode("1431"), "14.3.1")
        self.assertEqual(bundle.decode_dtxcode("1600"), "16.0.0")
        self.assertIsNone(bundle.decode_dtxcode("Xcode"))

    def test_reads_ios_build_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory) / "Example.app"
            app.mkdir()
            payload = {
                "DTXcode": "1431",
                "DTXcodeBuild": "14C18",
                "DTSDKName": "iphoneos16.2",
                "DTSDKBuild": "20C52",
                "DTCompiler": "com.apple.compilers.llvm.clang.1_0",
                "DTPlatformVersion": "16.2",
                "DTPlatformBuild": "20C52",
                "BuildMachineOSBuild": "22D68",
                "MinimumOSVersion": "13.0",
            }
            (app / "Info.plist").write_bytes(plistlib.dumps(payload,
                                                             fmt=plistlib.FMT_BINARY))
            value = bundle.read_provenance(app)
            self.assertEqual(value.xcode_version, "14.3.1")
            self.assertEqual(value.xcode_build, "14C18")
            self.assertEqual(value.sdk_name, "iphoneos16.2")
            self.assertEqual(value.sdk_build, "20C52")
            self.assertEqual(value.compiler, "com.apple.compilers.llvm.clang.1_0")
            self.assertEqual(value.platform_version, "16.2")
            self.assertEqual(value.build_machine_os, "22D68")
            self.assertEqual(value.minimum_os, "13.0")

    def test_missing_bundle_info_is_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileNotFoundError):
                bundle.read_provenance(Path(directory) / "Missing.app")


if __name__ == "__main__":
    unittest.main()
