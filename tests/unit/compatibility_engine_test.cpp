/*
 * Mosaic — compatibility engine contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Changelog:
 * - 2026-08-30 — cover trust-gated semantic contract ownership.
 */
#include <mosaic/compatibility/CompatibilityEngine.h>

#include <iostream>

using namespace mosaic::compatibility;

namespace {
int fail(const char* message) {
    std::cerr << "compatibility_engine_test: " << message << '\n';
    return 1;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) return fail("expected one application bundle path");

    CompatibilityEngineOptions options;
    options.cacheCapacity = 4;
    options.enableCache = true;
    CompatibilityEngine engine(options);
    const auto initialized = engine.initialize();
    if (!initialized) return fail(initialized.message.c_str());

    CompatibilityEngineResult first;
    const auto firstStatus = engine.analyze(argv[1], first);
    if (!firstStatus) return fail(firstStatus.message.c_str());
    if (first.cacheHit || first.fingerprint == 0) {
        return fail("first analysis should be an uncached fingerprinted result");
    }

    CompatibilityEngineResult second;
    const auto secondStatus = engine.analyze(argv[1], second);
    if (!secondStatus) return fail(secondStatus.message.c_str());
    if (!second.cacheHit || second.fingerprint != first.fingerprint) {
        return fail("unchanged bundle did not reuse the cached report");
    }
    if (second.report.identity.bundleIdentifier != first.report.identity.bundleIdentifier ||
        second.report.dependencies != first.report.dependencies) {
        return fail("cached report changed analysis data");
    }

    if (second.prediction.readinessScore > 100 || second.prediction.confidence > 1.0) {
        return fail("engine prediction escaped bounded readiness/confidence ranges");
    }

    const auto stats = engine.stats();
    if (stats.analyses != 2 || stats.cacheHits != 1 || stats.cacheMisses != 1 ||
        stats.cacheEntries != 1) {
        return fail("cache statistics do not match the analysis sequence");
    }

    if (!engine.ingestLogLine(
            "[MosaicSemantic] missing semantic contract -[NSOpenGLPixelFormat getValues:forParameter:] unrecognized selector abi=ret=v args=@,:,^i,q")) {
        return fail("engine did not ingest structured semantic runtime evidence");
    }
    if (engine.totalEvidence() != 1 || engine.knowledgeSuggestions().empty()) {
        return fail("engine did not expose learned compatibility suggestions");
    }
    if (!engine.ingestLogLine(
            "[MosaicDynamicLoad] event=loaded path=@rpath/Test.framework/Test "
            "resolved=/Guest/Test.framework/Test mode=0x2") ||
        !engine.ingestLogLine("guest launched")) {
        return fail("engine did not ingest dynamic-load/success evidence");
    }
    CompatibilityEngineResult evidenced;
    const auto evidencedStatus = engine.analyze(argv[1], evidenced);
    if (!evidencedStatus || evidenced.prediction.runtimeSuccessEvidence == 0 ||
        evidenced.prediction.confidence < second.prediction.confidence) {
        return fail("runtime evidence did not strengthen engine prediction confidence");
    }

    SemanticContract observed;
    observed.key.kind = SemanticTargetKind::ObjectiveCInstanceMethod;
    observed.key.framework = "AppKit";
    observed.key.className = "NSOpenGLPixelFormat";
    observed.key.member = "getValues:forParameter:";
    observed.abiEncoding = "v@:^iq";
    observed.strategy = SemanticStrategy::NativeExact;
    observed.trust = SemanticTrust::Observed;
    observed.origin = SemanticOrigin::RuntimeTrace;
    std::string semanticError;
    if (!engine.installSemanticContract(observed, &semanticError)) {
        return fail("engine rejected valid observed semantic evidence");
    }
    auto semanticSnapshot = engine.semanticRegistrySnapshot();
    if (semanticSnapshot.size() != 1 || semanticSnapshot.executable(observed.key)) {
        return fail("observed semantic evidence was missing or incorrectly executable");
    }

    SemanticContract verified = observed;
    verified.strategy = SemanticStrategy::CustomBridge;
    verified.trust = SemanticTrust::DifferentiallyVerified;
    verified.origin = SemanticOrigin::MacOracle;
    verified.implementationId = "appkit.opengl.pixel-format.get-values.v1";
    if (!engine.installSemanticContract(verified, &semanticError)) {
        return fail("engine did not promote a stronger verified semantic contract");
    }
    semanticSnapshot = engine.semanticRegistrySnapshot();
    if (!semanticSnapshot.executable(verified.key) || engine.stats().semanticContracts != 1) {
        return fail("verified semantic contract did not become executable engine state");
    }

    engine.clearSemanticContracts();
    if (engine.stats().semanticContracts != 0) {
        return fail("semantic contract clear did not empty the registry");
    }

    engine.beginInitializationRun("fixture.headless", true);
    engine.ingestLogLine(
        "[MosaicInit] event=image-load path=@rpath/Foundation.framework/Foundation");
    engine.ingestLogLine(
        "[MosaicInit] event=provider-first-bind provider=MY symbol=_NSHomeDirectory");
    engine.ingestLogLine("[MosaicInit] event=guest-main path=/Guest/Fixture");
    engine.ingestLogLine("[MosaicInit] event=main-return path=/Guest/Fixture");
    InitializationRun completed;
    if (!engine.finishInitializationRun(std::nullopt, &completed) ||
        completed.outcome != InitializationOutcome::HeadlessReady ||
        engine.stats().initializationModelRuns != 1) {
        return fail("engine did not consolidate a headless initialization run");
    }

    engine.beginInitializationRun("fixture.query", true);
    engine.ingestLogLine(
        "[MosaicInit] event=image-load path=@rpath/Foundation.framework/Foundation");
    const auto initMatches = engine.initializationMatches();
    const auto initPredictions = engine.initializationPredictions();
    if (initMatches.empty() || initMatches.front().applicationId != "fixture.headless" ||
        initPredictions.empty()) {
        return fail("engine initialization oracle did not reuse the learned model");
    }
    engine.clearInitializationModels();
    if (engine.stats().initializationModelRuns != 0 ||
        engine.stats().initializationModelApplications != 0) {
        return fail("initialization model clear did not empty oracle state");
    }

    engine.clearCache();
    if (engine.stats().cacheEntries != 0) return fail("cache clear did not empty the cache");

    std::cout << "compatibility engine contracts: ok\n";
    return 0;
}
