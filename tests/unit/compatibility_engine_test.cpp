/*
 * Mosaic — compatibility engine contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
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

    const auto stats = engine.stats();
    if (stats.analyses != 2 || stats.cacheHits != 1 || stats.cacheMisses != 1 ||
        stats.cacheEntries != 1) {
        return fail("cache statistics do not match the analysis sequence");
    }

    if (!engine.ingestLogLine(
            "*** -[NSOpenGLPixelFormat getValues:forParameter:]: unrecognized selector sent to instance")) {
        return fail("engine did not ingest runtime evidence");
    }
    if (engine.totalEvidence() != 1 || engine.knowledgeSuggestions().empty()) {
        return fail("engine did not expose learned compatibility suggestions");
    }

    engine.clearCache();
    if (engine.stats().cacheEntries != 0) return fail("cache clear did not empty the cache");

    std::cout << "compatibility engine contracts: ok\n";
    return 0;
}
