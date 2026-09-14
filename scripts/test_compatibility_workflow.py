#!/usr/bin/env python3
"""Regression tests for cross-app planning and evidence boundaries."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import compatibility_workflow as workflow


def record(symbol="_Shared", provider="MC", status="required-missing"):
    return {"symbol": symbol, "provider": "Desktop", "runtimeProvider": provider,
            "kind": "function-or-unknown", "status": status, "binaries": ["libPlugin"]}


class WorkflowTests(unittest.TestCase):
    def test_arm32_workflow_authors_objective_c_abi_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            guest = root / "Guest.app"
            guest.mkdir()
            folder = root / "out"
            folder.mkdir()
            summary = {"recordCount": 7, "unresolvedClasses": [], "unresolvedMethods": []}
            with mock.patch.object(workflow.objc_abi, "is_arm32_guest", return_value=True), \
                 mock.patch.object(workflow.objc_abi, "generate", return_value=summary) as generate:
                result = workflow.generate_objective_c_abi_artifact(
                    guest, {"imports": []}, root / "SDK", {}, folder)
            self.assertEqual(result, summary)
            generate.assert_called_once()
            self.assertEqual(json.loads((folder / "objc-abi.json").read_text()), summary)

    def test_non_arm32_workflow_does_not_author_objective_c_abi_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / "out"
            folder.mkdir()
            with mock.patch.object(workflow.objc_abi, "is_arm32_guest", return_value=False), \
                 mock.patch.object(workflow.objc_abi, "generate") as generate:
                result = workflow.generate_objective_c_abi_artifact(
                    root / "Guest.app", {"imports": []}, root / "SDK", {}, folder)
            self.assertIsNone(result)
            generate.assert_not_called()
            self.assertFalse((folder / "objc-abi.json").exists())

    def test_runtime_failure_reuses_static_queue_without_inventing_abi(self):
        scan = {"imports": [record("_Missing")]}
        failure = workflow.reconcile_runtime_symbols(scan, {"missingSymbols": ["_Missing"]})[0]
        self.assertTrue(failure["predictedByAudit"])
        self.assertFalse(failure["requiresEngineReview"])
        self.assertEqual(failure["auditMatches"][0]["kind"], "function-or-unknown")
        for status in ("native", "mosaic", "optional-missing"):
            failure = workflow.reconcile_runtime_symbols(
                {"imports": [record("_Missing", status=status)]},
                {"missingSymbols": ["_Missing"]})[0]
            self.assertTrue(failure["requiresEngineReview"])
        failure = workflow.reconcile_runtime_symbols(scan, {"missingSymbols": ["_Dynamic"]})[0]
        self.assertEqual(failure["auditMatches"], [])
        self.assertTrue(failure["requiresEngineReview"])

    def test_runtime_symbol_provider_ambiguity_is_preserved(self):
        other = {**record("_Missing"), "provider": "Other"}
        failure = workflow.reconcile_runtime_symbols(
            {"imports": [record("_Missing"), other]}, {"missingSymbols": ["_Missing"]})[0]
        self.assertTrue(failure["providerAmbiguous"])
        self.assertTrue(failure["requiresEngineReview"])
        self.assertEqual(len(failure["auditMatches"]), 2)

    def test_runtime_missing_symbol_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "run.log"
            log.write_text("dlopen failed: Symbol not found: _Missing\n"
                           "Symbol not found: _Missing\n")
            self.assertEqual(workflow.runtime_evidence(log)["missingSymbols"], ["_Missing"])

    def test_runtime_xpc_failure_extraction_is_deduplicated(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "run.log"
            log.write_text(
                "[MosaicXPC] lookup kind=xpc-mach-service service=com.apple.dt.Xcode.LicenseAgreement "
                "resolved=com.apple.dt.Xcode.LicenseAgreement result=missing "
                "reason=no-virtual-endpoint-or-host-contract\n"
                "[MosaicXPC] lookup kind=xpc-mach-service service=com.apple.dt.Xcode.LicenseAgreement "
                "resolved=com.apple.dt.Xcode.LicenseAgreement result=missing "
                "reason=no-virtual-endpoint-or-host-contract\n"
                "[MosaicXPC] lookup kind=bootstrap service=com.apple.other resolved=- "
                "result=missing reason=unresolved-name\n"
            )
            evidence = workflow.runtime_evidence(log)
        self.assertEqual(evidence["missingServices"], [
            "com.apple.dt.Xcode.LicenseAgreement", "com.apple.other"])
        self.assertEqual(len(evidence["xpcFailures"]), 2)
        self.assertEqual(evidence["xpcFailures"][0]["kind"], "xpc-mach-service")
        self.assertIsNone(evidence["xpcFailures"][1]["resolved"])

    def test_direct_guest_preserves_paths_and_optional_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            guest = Path(directory) / "An Editor.app"
            guest.mkdir()
            dependency_map = Path(directory) / "dependency-map.plist"
            dependency_map.write_bytes(b"map")
            apps, provenance = workflow.workflow_input(guest, dependency_map)
            self.assertEqual(apps, [{"id": "An-Editor", "guest": guest.resolve(),
                                     "dependencyMap": dependency_map.resolve()}])
            self.assertEqual(provenance["inputKind"], "guest")
            self.assertIsNone(provenance["manifestSHA256"])
            self.assertNotIn("dependencyMap", workflow.workflow_input(guest)[0][0])
            with self.assertRaisesRegex(ValueError, "missing runtimeLog"):
                workflow.workflow_input(guest, runtime_log=guest / "absent")

    def test_corpus_rejects_global_guest_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "corpus.json"
            source.write_text('{"apps": []}')
            with self.assertRaisesRegex(ValueError, "only to a direct guest"):
                workflow.workflow_input(source, dependency_map=source)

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
