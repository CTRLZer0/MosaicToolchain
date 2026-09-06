import importlib.util
import pathlib
import plistlib
import tempfile
import unittest

MODULE_PATH = pathlib.Path(__file__).with_name("build_initialization_corpus.py")
SPEC = importlib.util.spec_from_file_location("build_initialization_corpus", MODULE_PATH)
assert SPEC and SPEC.loader
corpus = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(corpus)


class BlockerClassificationTests(unittest.TestCase):
    def test_legacy_dyld_failures_share_one_engineering_action(self):
        overflow = corpus.classify_blocker("mosaic-run: legacy dyld fixup address overflows")
        rebase = corpus.classify_blocker("mosaic-run: legacy rebase opcode stream is unterminated")
        bind = corpus.classify_blocker("mosaic-run: legacy bind opcode stream is unterminated")
        self.assertEqual(overflow["action"], "loader:legacy-dyld-fixups")
        self.assertEqual(rebase["action"], overflow["action"])
        self.assertEqual(bind["action"], overflow["action"])

    def test_package_export_turns_host_missing_symbol_into_probe_limitation(self):
        blocker = corpus.classify_blocker(
            "mosaic-run: unable to resolve required symbol: _NSApplicationMain")
        scoped = corpus.annotate_blocker_scope(blocker, {"_NSApplicationMain"})
        self.assertFalse(scoped["productBlocker"])
        self.assertEqual(scoped["scope"], "probe-host-covered-by-package")
        self.assertEqual(scoped["action"], "probe:host-fidelity")

    def test_arm64e_host_probe_is_not_product_blocker(self):
        blocker = corpus.classify_blocker(
            "mosaic-run: authenticated ARM64e fixup requires a location-aware pointer signer")
        scoped = corpus.annotate_blocker_scope(blocker, set())
        self.assertFalse(scoped["productBlocker"])
        self.assertEqual(scoped["action"], "probe:arm64e-fidelity")

    def test_noncanonical_bundle_is_excluded_from_product_queue(self):
        blocker = corpus.classify_blocker(
            "mosaic-run: bundle executable resolves outside the application bundle")
        scoped = corpus.annotate_blocker_scope(blocker, set(), "com.example.wrapper")
        self.assertFalse(scoped["productBlocker"])
        self.assertEqual(scoped["scope"], "corpus-noncanonical-bundle")


    def test_script_bundle_executable_is_probe_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            app = pathlib.Path(temporary) / "Script.app"
            executable_dir = app / "Contents/MacOS"
            executable_dir.mkdir(parents=True)
            (app / "Contents/Info.plist").write_bytes(plistlib.dumps({
                "CFBundleIdentifier": "com.example.script",
                "CFBundleExecutable": "Script",
            }))
            (executable_dir / "Script").write_text("#!/usr/bin/env python3\nprint('ok')\n")
            blocker = corpus.classify_blocker(
                "mosaic-run: only little-endian 64-bit Mach-O images are supported", app)
            self.assertEqual(blocker["key"], "script-bundle-executable")
            scoped = corpus.annotate_blocker_scope(blocker, set(), "com.example.script")
            self.assertFalse(scoped["productBlocker"])
            self.assertEqual(scoped["scope"], "corpus-noncanonical-bundle")

    def test_crossover_helper_image_limit_is_probe_only(self):
        blocker = corpus.classify_blocker(
            "mosaic-run: Mach-O materialized image exceeds the 1 GiB safety limit")
        scoped = corpus.annotate_blocker_scope(
            blocker, set(), "com.codeweavers.CrossOverHelper.example")
        self.assertFalse(scoped["productBlocker"])
        self.assertEqual(scoped["scope"], "corpus-non-native-wrapper")

    def test_action_queue_aggregates_related_blockers(self):
        items = [
            {"blockerKey": "legacy-dyld-overflow", "action": "loader:legacy-dyld-fixups",
             "impact": 20, "applications": ["a"], "bundleIds": ["a"]},
            {"blockerKey": "legacy-rebase-unterminated", "action": "loader:legacy-dyld-fixups",
             "impact": 6, "applications": ["b"], "bundleIds": ["b"]},
        ]
        queue = corpus.action_queue(items)
        self.assertEqual(len(queue), 1)
        self.assertEqual(queue[0]["impact"], 26)
        self.assertEqual(queue[0]["blockers"],
                         ["legacy-dyld-overflow", "legacy-rebase-unterminated"])


if __name__ == "__main__":
    unittest.main()
