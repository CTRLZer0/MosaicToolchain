/*
 * Mosaic — Swift runtime compatibility inspection.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: derives reusable Swift/SwiftUI runtime requirements from the same
 * Mach-O ImageInfo already produced by Mosaic's loader.
 * Changelog:
 * - 2026-08-30: initial Swift runtime profile inspection.
 */
#pragma once

#include <string>
#include <vector>

#include <mosaic/loader/MachOLoader.h>

namespace mosaic::compatibility {

struct SwiftRuntimeProfile {
    bool usesSwift = false;
    bool usesSwiftUI = false;
    bool usesConcurrency = false;
    bool usesObservation = false;
    bool usesAppKitInterop = false;
    bool requiresStrictVersionGate = false;

    std::vector<std::string> runtimeLibraries;
    std::vector<std::string> metadataSections;
    std::vector<std::string> privateFrameworkDependencies;

    void merge(const SwiftRuntimeProfile& other);
};

/// Cold-path inspector only. It does not parse or emulate Swift metadata and it
/// does not invent ABI compatibility from section presence. The resulting
/// profile is input for preparation/version gates and semantic routing.
class SwiftRuntimeInspector {
public:
    SwiftRuntimeProfile inspect(const loader::ImageInfo& image) const;
};

}  // namespace mosaic::compatibility
