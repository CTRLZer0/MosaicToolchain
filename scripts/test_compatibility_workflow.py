#!/usr/bin/env python3
"""Regression tests for cross-app planning and evidence boundaries."""

import json
from pathlib import Path
import tempfile
import unittest

import compatibility_workflow as workflow


def record(symbol="_Shared", provider="MC", status="required-missing"):
    return {"symbol": symbol, "provider": "Desktop", "runtimeProvider": provider,
            "kind": "function-or-unknown", "status": status, "binaries": ["libPlugin"]}


class WorkflowTests(unittest.TestCase):
    def test_prioritizes_shared_work_and_excludes_weak_imports(self):
        apps = [{"id": "a", "audit": {"imports": [record(), record("_Weak", status="optional-missing")]}},
                {"id": "b", "audit": {"imports": [record(), record("_Other", "MU")]}}]
        merged = workflow.aggregate(apps)
        self.assertEqual(len(merged["imports"]), 2)
        self.assertEqual(merged["priorities"][0]["runtimeProvider"], "MC")
        self.assertEqual(merged["priorities"][0]["affectedApps"], 2)
        shared = merged["imports"][0]
        self.assertEqual(shared["apps"], ["a", "b"])
        self.assertEqual(shared["binaries"], ["a:libPlugin", "b:libPlugin"])

    def test_unrouted_symbols_remain_visible_without_inventing_provider(self):
        merged = workflow.aggregate([{"id": "a", "audit": {"imports": [record(provider=None)]}}])
        self.assertIsNone(merged["priorities"][0]["runtimeProvider"])
        self.assertIsNone(merged["imports"][0]["runtimeProvider"])

    def test_incomplete_baseline_is_not_a_verified_reduction(self):
        before = {"imports": [record()], "binaries": ["main"], "scanComplete": False}
        after = {"imports": [], "binaries": ["main"], "scanComplete": True}
        delta = workflow.compare(after, before)
        self.assertEqual(delta["reduction"], 1)
        self.assertFalse(delta["comparable"])

    def test_changed_binary_inventory_invalidates_comparison(self):
        before = {"imports": [record()], "binaries": ["main", "plugin"], "scanComplete": True}
        after = {"imports": [], "binaries": ["main"], "scanComplete": True}
        self.assertFalse(workflow.compare(after, before)["comparable"])

    def test_runtime_crash_keeps_earlier_fault_in_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "run.log"
            path.write_text("[Mosaic] run-id=1234-abcd\n"
                            "[MosaicBootstrap] static graph header-only: 623 Mach-O\n"
                            "[MosaicFaultIn] failed loader.dylib in 0.025s\n"
                            "*** Terminating app due to uncaught exception 'NULL cString'\n"
                            "14   ExampleApp 0x1037b8b58 main + 224\n"
                            "[MosaicRunner] guest fatal signal: SIGABRT\n")
            evidence = workflow.runtime_evidence(path, {"ExampleApp"})
            self.assertEqual(evidence["phase"], "guest-runtime-crash")
            self.assertEqual(evidence["firstDiagnostic"]["line"], 3)
            self.assertEqual(evidence["runtimeGraphImages"], 623)
            self.assertFalse(evidence["uiVerified"])

    def test_host_main_frame_does_not_prove_guest_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "run.log"
            path.write_text("*** Terminating app due to uncaught exception\n"
                            "14   MosaicMobile 0x1234 main + 224\n")
            evidence = workflow.runtime_evidence(path, {"ExampleApp"})
            self.assertFalse(evidence["guestMainObserved"])
            self.assertEqual(evidence["phase"], "crash-entry-unverified")

    def test_runner_running_does_not_prove_entry_or_ui(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "run.log"
            path.write_text("[MosaicStartupTiming] runner-running=0.679s\n")
            evidence = workflow.runtime_evidence(path)
            self.assertEqual(evidence["phase"], "inconclusive")
            self.assertFalse(evidence["guestMainObserved"])
            self.assertFalse(evidence["uiVerified"])

    def test_merged_log_history_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "run.log"
            path.write_text("run-id=1111-aaaa\nrun-id=2222-bbbb\n")
            with self.assertRaisesRegex(ValueError, "run-scoped"):
                workflow.runtime_evidence(path)

    def test_manifest_resolves_paths_and_rejects_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Guest.app").mkdir()
            path = root / "manifest.json"
            app = {"id": "example", "guest": "Guest.app"}
            path.write_text(json.dumps({"apps": [app]}))
            self.assertEqual(workflow.load_apps(path)[0]["guest"], (root / "Guest.app").resolve())
            path.write_text(json.dumps({"apps": [app, app]}))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                workflow.load_apps(path)

    def test_runtime_ui_evidence_requires_health_and_surface(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "run.log"
            path.write_text(
                "14   ExampleApp 0x1037b8b58 main + 224\n"
                "[MosaicRunner] ui-health-ack token=7\n"
                "[MosaicHost] guest frame received: /tmp/frame.png\n"
            )
            evidence = workflow.runtime_evidence(path, {"ExampleApp"})
        self.assertTrue(evidence["guestMainObserved"])
        self.assertTrue(evidence["uiVerified"])
        self.assertEqual(evidence["phase"], "guest-ui-observed")

    def test_prediction_blocks_known_strong_gaps(self):
        scan = {
            "scanComplete": True,
            "scanErrors": [],
            "requiredMissing": 4,
            "optionalMissing": 0,
            "closureCoverage": {"verified": True, "complete": True},
            "dynamicLoadCoverage": {"runtimeFailures": [], "unobservedCandidates": [], "runtimeEvents": 0},
        }
        runtime = {"phase": "unobserved", "guestMainObserved": False, "uiVerified": False}
        prediction = workflow.end_to_end_prediction(scan, runtime)
        self.assertEqual(prediction["outcome"], "blocked")
        self.assertTrue(any("strong symbol" in value for value in prediction["blockers"]))

    def test_prediction_promotes_observed_healthy_ui_without_calling_it_probability(self):
        scan = {
            "scanComplete": True,
            "scanErrors": [],
            "requiredMissing": 0,
            "optionalMissing": 0,
            "closureCoverage": {"verified": True, "complete": True},
            "dynamicLoadCoverage": {"runtimeFailures": [], "unobservedCandidates": [], "runtimeEvents": 3},
        }
        runtime = {
            "phase": "guest-ui-observed", "path": "/tmp/run.log",
            "guestMainObserved": True, "uiVerified": True,
            "semanticFaults": 0, "semanticMissing": 0, "generatedFallbacks": [],
        }
        prediction = workflow.end_to_end_prediction(scan, runtime)
        self.assertEqual(prediction["outcome"], "end-to-end-observed")
        self.assertEqual(prediction["readinessScore"], 100)
        self.assertLessEqual(prediction["confidence"], 0.98)
        self.assertIn("not a calibrated probability", prediction["meaning"])



if __name__ == "__main__":
    unittest.main()
