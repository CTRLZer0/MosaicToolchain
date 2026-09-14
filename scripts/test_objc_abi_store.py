"""Contracts for reusable Objective-C ABI knowledge storage."""

import json
from pathlib import Path
import tempfile
import unittest

import objc_abi_catalog as catalog
import objc_abi_store as store


class ObjCABIKnowledgeStoreTests(unittest.TestCase):
    def environment(self, suffix: str = "") -> store.ABIEnvironment:
        return store.environment_from_components(
            "armv7-apple-ios10.0", "clang fixture" + suffix,
            [("sdk/Foundation.h", "1" * 64), ("sdk/UIKit.h", "2" * 64)],
        )

    def test_environment_key_is_order_independent_and_content_sensitive(self):
        first = self.environment()
        reordered = store.environment_from_components(
            "armv7-apple-ios10.0", "clang fixture",
            [("sdk/UIKit.h", "2" * 64), ("sdk/Foundation.h", "1" * 64)],
        )
        changed = self.environment(" changed")
        self.assertEqual(first.key, reordered.key)
        self.assertNotEqual(first.key, changed.key)

    def test_class_shards_are_content_addressed_and_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = store.ObjCABIKnowledgeStore(Path(directory), self.environment())
            records = [catalog.ABIRecord(False, "NSString", "length", "I8@0:4")]
            cache.put_many({"NSString": (records, False, [])})
            value = cache.lookup("NSString")
            self.assertIsNotNone(value)
            assert value is not None
            self.assertEqual(list(value.records), records)
            self.assertIsNotNone(value.object_digest)
            object_path = cache._object_path(value.object_digest)
            before = object_path.stat().st_mtime_ns
            cache.put_many({"NSString": (records, False, [])})
            self.assertEqual(object_path.stat().st_mtime_ns, before)

    def test_unresolved_class_is_cached_without_object(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = store.ObjCABIKnowledgeStore(Path(directory), self.environment())
            cache.put_many({"Missing": ([], True, ["Missing -value"])})
            value = cache.lookup("Missing")
            self.assertIsNotNone(value)
            assert value is not None
            self.assertTrue(value.unresolved)
            self.assertEqual(value.records, ())
            self.assertEqual(value.unresolved_methods, ("Missing -value",))
            self.assertIsNone(value.object_digest)

    def test_corrupt_object_becomes_cache_miss(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = store.ObjCABIKnowledgeStore(Path(directory), self.environment())
            records = [catalog.ABIRecord(False, "UIView", "frame", "{CGRect=ffff}8@0:4")]
            cache.put_many({"UIView": (records, False, [])})
            value = cache.lookup("UIView")
            assert value is not None and value.object_digest is not None
            cache._object_path(value.object_digest).write_text("corrupt", encoding="utf-8")
            self.assertIsNone(cache.lookup("UIView"))

    def test_manifest_records_environment_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = store.ObjCABIKnowledgeStore(Path(directory), self.environment())
            cache.put_many({"NSObject": ([catalog.ABIRecord(False, "NSObject", "self", "@8@0:4")],
                                          False, [])})
            payload = json.loads(cache.manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["schemaVersion"], store.SCHEMA_VERSION)
            self.assertEqual(payload["environment"]["key"], self.environment().key)
            self.assertIn("NSObject", payload["classes"])

    def test_make_dependency_parser_handles_continuations_and_escaped_spaces(self):
        parsed = store._parse_make_dependencies(
            "probe.o: /SDK/A.h \\\n /SDK/Path\\ With\\ Space/B.h\n")
        self.assertEqual(parsed, [Path("/SDK/A.h"), Path("/SDK/Path With Space/B.h")])


if __name__ == "__main__":
    unittest.main()
